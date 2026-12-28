package httpd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pki"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
	"github.com/sentinel-communications/minirmm-open/internal/server/tunnel"
)

const (
	maxAgentBody = 1 << 20
	// A job's output is at most 224 KiB, but JSON writes many characters as
	// six (\u0000, \u003c).
	maxResultBody = 2 << 20
	maxHostname   = 253
	maxScanBody   = 8 << 20 // a scan of a big host lists thousands of packages
)

func bodyLimit(r *http.Request) int64 {
	switch r.URL.Path {
	case "/api/agent/scan":
		return maxScanBody
	case "/api/agent/inventory":
		return maxInventoryBody
	}
	if strings.HasPrefix(r.URL.Path, "/api/agent/jobs/") {
		return maxResultBody
	}
	return maxAgentBody
}

// AgentHandler serves /api/agent/* and nothing else, with mutual TLS.
func (s *Server) AgentHandler() http.Handler {
	return forServer(s.agentMux(s.requireAgent))
}

// TunnelHandler serves /api/agent/* for cloudflared, plain HTTP on loopback.
// Every request must carry a valid Cloudflare Access token (unless that check
// is turned off); agent calls then authenticate with the agent token alone,
// since no client certificate survives Cloudflare.
func (s *Server) TunnelHandler() http.Handler {
	return forServer(s.requireAccess(s.agentMux(s.requireAgentToken)))
}

// forServer: what agents send is the server's work. Which host an agent is,
// its certificate or token says (requireAgent).
func forServer(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(store.AsServer(r.Context())))
	})
}

func (s *Server) agentMux(guard func(http.HandlerFunc) http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/agent/enroll", s.handleEnroll)
	mux.Handle("POST /api/agent/checkin", guard(s.limited(s.checkins, s.handleCheckin)))
	mux.Handle("POST /api/agent/jobs/{id}/result", guard(s.limited(s.reports, s.handleJobResult)))
	mux.Handle("POST /api/agent/renew", guard(s.limited(s.renewals, s.handleRenew)))
	mux.Handle("POST /api/agent/scan", guard(s.limited(s.reports, s.handleScan)))
	mux.Handle("POST /api/agent/progress", guard(s.limited(s.reports, s.handleProgress)))
	mux.Handle("POST /api/agent/inventory", guard(s.limited(s.reports, s.handleAgentInventory)))
	mux.Handle("POST /api/agent/update", guard(s.limited(s.reports, s.handleAgentUpdate)))
	mux.Handle("POST "+api.SignalPath, guard(s.limited(s.signals, s.handleSignal)))
	mux.Handle("GET "+api.ConsolePath+"{id}", guard(s.handleAgentConsole))
	return protocolGate(mux)
}

// Protocol range this server serves (tests change it): serverProtocol and
// the one before in full; older agents only get update-agent jobs.
var serverProtocol = api.ProtocolVersion

func minFullProtocol() int { return serverProtocol - 1 }

type protocolKey struct{}

// protocolOf reads the agent's protocol header. Every agent has sent it
// since milestone 1; a missing or bad header counts as protocol 1.
func protocolOf(r *http.Request) int {
	v, err := strconv.Atoi(r.Header.Get(api.HeaderProtocol))
	if err != nil || v <= 0 {
		return 1
	}
	return v
}

// protocolGate refuses agents on a newer protocol than the server's: the
// server is always upgraded first.
func protocolGate(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := protocolOf(r)
		if p > serverProtocol {
			agentError(w, http.StatusUpgradeRequired, fmt.Sprintf("this agent speaks protocol %d, but this MiniRMM server only knows up to %d: upgrade the server first", p, serverProtocol), api.CodeServerTooOld)
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), protocolKey{}, p)))
	})
}

func requestProtocol(ctx context.Context) int {
	if p, ok := ctx.Value(protocolKey{}).(int); ok {
		return p
	}
	return 1
}

// requireAccess checks the Cloudflare Access token on the tunnel listener.
func (s *Server) requireAccess(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.access != nil {
			if _, err := s.access.Verify(r.Context(), r.Header.Get(tunnel.Header)); err != nil {
				s.log.Warn("tunnel request refused", "err", err, "ip", remoteIP(r), "path", r.URL.Path)
				agentError(w, http.StatusForbidden, "Cloudflare Access token missing or invalid", "")
				return
			}
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), viaTunnelKey{}, true)))
	})
}

type viaTunnelKey struct{}

// agentIP is the agent's address: the TCP peer on the LAN, or the address
// Cloudflare reports for requests that came through the tunnel (the peer
// there is cloudflared on loopback).
func agentIP(r *http.Request) string {
	if via, _ := r.Context().Value(viaTunnelKey{}).(bool); via {
		if cf := r.Header.Get("Cf-Connecting-Ip"); net.ParseIP(cf) != nil {
			return cf
		}
	}
	return remoteIP(r)
}

type agentCtxKey struct{}

// agentIdentity is what requireAgent established about the caller.
type agentIdentity struct {
	ID        string
	Serial    string // certificate serial used on this connection ("" on the tunnel)
	Transport string // lan or tunnel: the path this request came in on
	// As stored: the protocol it last spoke, and the path it should take.
	Protocol      int
	TransportWant string
}

func agentFrom(ctx context.Context) agentIdentity {
	return ctx.Value(agentCtxKey{}).(agentIdentity)
}

// requireAgent authenticates an agent request on the mTLS listener:
//  1. a client certificate that verified against the root and was issued by
//     the agent intermediate (TLS already checked expiry and key usage);
//  2. its serial is not on the deny list and is the agent's current or
//     previous certificate;
//  3. the X-MiniRMM-Agent header names the same agent as the certificate;
//  4. the bearer token matches the stored hash and the agent is not revoked.
func (s *Server) requireAgent(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !s.ca.IsAgentChain(r.TLS.VerifiedChains[0]) {
			agentError(w, http.StatusUnauthorized, "client certificate required", "")
			return
		}
		leaf := r.TLS.VerifiedChains[0][0]
		id := leaf.Subject.CommonName
		serial := pki.SerialHex(leaf.SerialNumber)

		if hdr := r.Header.Get(api.HeaderAgentID); hdr != id {
			agentError(w, http.StatusUnauthorized, "agent ID does not match certificate", "")
			return
		}
		ctx := r.Context()
		if revoked, err := s.st.SerialRevoked(ctx, serial); err != nil {
			s.internalError(w, err)
			return
		} else if revoked {
			agentError(w, http.StatusForbidden, "certificate revoked", api.CodeRevoked)
			return
		}
		auth, err := s.st.GetAgentAuth(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			agentError(w, http.StatusForbidden, "unknown agent; enroll again", api.CodeReenroll)
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		if auth.Revoked {
			agentError(w, http.StatusForbidden, "agent revoked", api.CodeRevoked)
			return
		}
		if serial != auth.CertSerial && serial != auth.PrevCertSerial {
			agentError(w, http.StatusForbidden, "certificate superseded; enroll again", api.CodeReenroll)
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !auth.TokenMatches(token) {
			agentError(w, http.StatusUnauthorized, "bad agent token", api.CodeBadToken)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit(r))
		h(w, r.WithContext(context.WithValue(ctx, agentCtxKey{}, agentIdentity{id, serial, api.TransportLAN, auth.Protocol, auth.TransportWant})))
	})
}

// requireAgentToken authenticates an agent on the tunnel listener: the
// X-MiniRMM-Agent header names the agent, the bearer token matches, and the
// agent is not revoked. The Cloudflare Access check has already run.
func (s *Server) requireAgentToken(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(api.HeaderAgentID)
		if !validID(id) {
			agentError(w, http.StatusUnauthorized, "missing agent ID", "")
			return
		}
		ctx := r.Context()
		auth, err := s.st.GetAgentAuth(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			agentError(w, http.StatusForbidden, "unknown agent; enroll again", api.CodeReenroll)
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !auth.TokenMatches(token) {
			agentError(w, http.StatusUnauthorized, "bad agent token", api.CodeBadToken)
			return
		}
		if auth.Revoked {
			agentError(w, http.StatusForbidden, "agent revoked", api.CodeRevoked)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit(r))
		h(w, r.WithContext(context.WithValue(ctx, agentCtxKey{}, agentIdentity{id, auth.CertSerial, api.TransportTunnel, auth.Protocol, auth.TransportWant})))
	})
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	ip := agentIP(r)
	g := take(budget{s.enrollLimit, networkOf(ip)}) // many hosts can share an address: only wrong tokens count
	if g == nil {
		agentError(w, http.StatusTooManyRequests, "too many enrollment attempts", "")
		return
	}
	defer g.done()
	var req api.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAgentBody)).Decode(&req); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body", "")
		return
	}
	req.Facts.Hostname = printable(req.Facts.Hostname, maxHostname)
	ctx := r.Context()
	tenant, groupID, err := s.st.ConsumeEnrollToken(ctx, req.Token)
	if errors.Is(err, store.ErrTokenInvalid) {
		g.wrong = true
		s.log.Warn("enrollment refused: bad token", "ip", ip, "hostname", req.Facts.Hostname)
		s.auditStranger(ctx, "agent", "agent.enroll-refused", "hostname="+req.Facts.Hostname, ip)
		agentError(w, http.StatusForbidden, "enrollment token invalid or expired", api.CodeBadToken)
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if req.AgentID != "" && !validID(req.AgentID) {
		req.AgentID = ""
	}

	agentToken := store.NewSecret(store.AgentTokenPrefix)
	var issued *pki.IssuedAgentCert
	agentID, reenrolled, err := s.st.EnrollAgent(ctx, store.Enrollment{
		RequestedID: req.AgentID,
		OldToken:    req.AgentToken,
		Tenant:      tenant,
		GroupID:     groupID,
		TokenHash:   store.HashSecret(agentToken),
		Facts:       req.Facts,
		RemoteIP:    ip,
		Transport:   transportOf(r),
	}, func(id string) (string, time.Time, error) {
		var err error
		issued, err = s.ca.SignAgentCSR([]byte(req.CSR), id, s.cfg.AgentCertLifetime)
		if err != nil {
			return "", time.Time{}, err
		}
		return issued.Serial, issued.NotAfter, nil
	})
	if err != nil {
		s.log.Warn("enrollment failed", "ip", ip, "err", err)
		agentError(w, http.StatusBadRequest, "enrollment failed: "+err.Error(), "")
		return
	}
	action := "agent.enroll"
	if reenrolled {
		action = "agent.reenroll"
	} else if req.AgentID != "" {
		s.log.Warn("re-enrollment asked to keep an agent ID without that agent's token; enrolled under a new ID", "asked", req.AgentID, "agent", agentID, "ip", ip)
		_ = s.st.Audit(ctx, "agent:"+agentID, "agent.reenroll-refused", req.AgentID, "new_id="+agentID+" hostname="+req.Facts.Hostname, ip)
	}
	s.log.Info("agent enrolled", "agent", agentID, "hostname", req.Facts.Hostname, "ip", ip, "reenrolled", reenrolled)
	_ = s.st.Audit(ctx, "agent:"+agentID, action, agentID, "hostname="+req.Facts.Hostname, ip)

	writeJSON(w, http.StatusOK, api.EnrollResponse{
		AgentID:    agentID,
		AgentToken: agentToken,
		Cert:       string(issued.PEM),
		Chain:      string(s.ca.AgentCAPEM()),
		RootCA:     string(s.ca.RootPEM()),
	})
}

func (s *Server) handleCheckin(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	var req api.CheckinRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body", "")
		return
	}
	req.Facts.Hostname = printable(req.Facts.Hostname, maxHostname)
	ctx := r.Context()
	if err := s.st.RecordCheckin(ctx, a.ID, req.Facts, agentIP(r), a.Transport); err != nil {
		s.internalError(w, err)
		return
	}
	// Proxmox node facts: only from agents that report the node role.
	if req.PVE != nil && req.Facts.Role == api.RolePVENode && req.PVE.Node != "" {
		if err := s.saveNodeFacts(ctx, a.ID, req.PVE); err != nil {
			s.log.Error("saving node facts", "agent", a.ID, "err", err)
		}
	}
	proto := requestProtocol(ctx)
	if proto != a.Protocol {
		if err := s.st.SetAgentProtocol(ctx, a.ID, proto); err != nil {
			s.internalError(w, err)
			return
		}
	}
	var only []string
	if proto < minFullProtocol() {
		// Update required: only the update path, which is frozen.
		only = []string{typeUpdateAgent}
		s.raise(ctx, alertIn{Type: alertUpdateRequired, Key: fmt.Sprintf("%s:%d", a.ID, proto), AgentID: a.ID, Path: "/hosts/" + a.ID, Once: true,
			Title: "Agent update required on " + req.Facts.Hostname,
			Body: fmt.Sprintf("%s runs an agent on protocol %d; this server serves %d and %d in full. It gets only agent updates until it is updated (Agent updates page).",
				req.Facts.Hostname, proto, minFullProtocol(), serverProtocol)})
	}
	jobs, err := s.st.DeliverJobs(ctx, a.ID, only...)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if jobs == nil {
		jobs = []api.Job{}
	}
	resp := api.CheckinResponse{
		Jobs:            jobs,
		NextCheckinSec:  int(s.cfg.CheckinInterval / time.Second),
		ServerTime:      time.Now().UTC(),
		ScanIntervalSec: int(s.cfg.ScanInterval / time.Second),
		Transport:       a.TransportWant,
	}
	if cc, err := s.consoleSettings(ctx); err != nil {
		s.log.Error("console settings", "err", err)
	} else {
		resp.ConsoleAllHosts = cc.Enabled && cc.AllHosts
	}
	if sc, err := s.scriptSettings(ctx); err != nil {
		s.log.Error("script settings", "err", err)
	} else {
		resp.ScriptsAllHosts = sc.Enabled && sc.AllHosts
	}
	// Faster check-ins while the host is in a running patch run, so batches
	// move on promptly (plan: 5 seconds during a run).
	if busy, err := s.st.InActiveRun(ctx, a.ID); err == nil && busy {
		resp.NextCheckinSec = min(resp.NextCheckinSec, 5)
	}
	ts, err := s.tunnelSettings(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	switch {
	case ts.Enabled && req.TunnelVersion != ts.Version:
		pushed, err := ts.forAgent(s.box)
		if err != nil {
			s.internalError(w, err)
			return
		}
		resp.Tunnel = pushed
	case !ts.Enabled && req.TunnelVersion != 0:
		resp.TunnelCleared = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleJobResult(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	var res api.JobResult
	if err := json.NewDecoder(r.Body).Decode(&res); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body", "")
		return
	}
	if res.JobID != r.PathValue("id") {
		agentError(w, http.StatusBadRequest, "job ID mismatch", "")
		return
	}
	before, _ := s.st.GetJob(r.Context(), res.JobID)
	err := s.st.RecordJobResult(r.Context(), a.ID, res, time.Now())
	if errors.Is(err, store.ErrStaleResult) {
		// Tell the agent to stop resending: 410 is final.
		agentError(w, http.StatusGone, "no such job for this agent", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.st.TouchAgent(a.ID, time.Now())
	// Alert once per outcome: not for a resent result, nor for a late
	// failure after the server had already timed the job out.
	if before != nil && before.AgentID == a.ID && (before.Open() || before.ClosedByServer && before.Status != api.JobFailed) {
		s.jobFinished(r.Context(), res.JobID)
	}
	// A snapshot deleted by a node agent (retention, agent method).
	if before != nil && before.Type == "pve-snapshot" && before.Params[api.ParamAction] == "delete" && res.Status == api.JobDone {
		if vmid, err := strconv.Atoi(before.Params[api.ParamVMID]); err == nil {
			if cluster, err := s.st.NodeCluster(r.Context(), a.ID); err == nil {
				_ = s.st.MarkSnapshotDeleted(r.Context(), cluster, vmid, before.Params[api.ParamName])
			}
		}
	}
	// A precheck brings fresh node facts, but not a health check: it leaves
	// out the guests' settings, and with them what hosts are matched by.
	if before != nil && before.Type == "pve-precheck" && before.Params[api.ParamScope] != "health" && res.Status == api.JobDone {
		if ag, err := s.st.GetAgent(r.Context(), a.ID); err == nil && ag.Role == api.RolePVENode {
			if f := factsFromOutput(res.Output); f != nil && f.Node != "" {
				if err := s.saveNodeFacts(r.Context(), a.ID, f); err != nil {
					s.log.Error("saving node facts", "agent", a.ID, "err", err)
				}
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleScan stores a package scan report.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	var rep api.ScanReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body", "")
		return
	}
	if rep.ScannedAt.IsZero() || len(rep.Packages) > store.MaxScanPackages {
		agentError(w, http.StatusBadRequest, "invalid scan report", "")
		return
	}
	oldSec, err := s.st.SecurityPackages(r.Context(), a.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	err = s.st.SaveScan(r.Context(), a.ID, &rep, time.Now())
	if errors.Is(err, store.ErrStaleScan) {
		w.WriteHeader(http.StatusNoContent) // a delayed resend; the newer one is stored
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if rep.Error == "" {
		var added []string
		for _, p := range rep.Packages {
			if p.Security && p.Action != api.ActionRemove && !oldSec[p.Name+" "+p.Arch+" "+p.Available] {
				added = append(added, p.Name+" "+p.Available)
			}
		}
		if len(added) > 0 {
			if ag, err := s.st.GetAgent(r.Context(), a.ID); err == nil {
				s.newSecurityUpdates(r.Context(), ag, added)
			}
		}
	}
	for _, n := range rep.Notes {
		if strings.HasPrefix(n, api.NoteWUConflict) {
			s.wuConflict(r.Context(), a.ID, n)
		}
	}
	pend, sec := rep.Counts()
	s.log.Debug("scan received", "agent", a.ID, "manager", rep.Manager, "pending", pend, "security", sec, "error", rep.Error)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	var req api.RenewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body", "")
		return
	}
	issued, err := s.ca.SignAgentCSR([]byte(req.CSR), a.ID, s.cfg.AgentCertLifetime)
	if err != nil {
		agentError(w, http.StatusBadRequest, err.Error(), "")
		return
	}
	ctx := r.Context()
	if err := s.st.SetAgentCert(ctx, a.ID, a.Serial, issued.Serial, issued.NotAfter); err != nil {
		s.internalError(w, err)
		return
	}
	s.log.Info("agent certificate renewed", "agent", a.ID, "not_after", issued.NotAfter)
	_ = s.st.Audit(ctx, "agent:"+a.ID, "agent.cert-renew", a.ID, "serial="+issued.Serial+" via="+a.Transport, agentIP(r))
	writeJSON(w, http.StatusOK, api.RenewResponse{Cert: string(issued.PEM), Chain: string(s.ca.AgentCAPEM())})
}

func transportOf(r *http.Request) string {
	if via, _ := r.Context().Value(viaTunnelKey{}).(bool); via {
		return api.TransportTunnel
	}
	return api.TransportLAN
}

var idRE = regexp.MustCompile(`^[a-z2-7]{26}$`)

func validID(s string) bool { return idRE.MatchString(s) }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func agentError(w http.ResponseWriter, code int, msg, errCode string) {
	writeJSON(w, code, api.Error{Error: msg, Code: errCode})
}

func (s *Server) internalError(w http.ResponseWriter, err error) {
	s.log.Error("internal error", "err", err)
	agentError(w, http.StatusInternalServerError, "internal error", "")
}
