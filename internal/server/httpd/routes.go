package httpd

import (
	"context"
	"net/http"
	"slices"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// right is what somebody has to have to open a page or press a button. A
// login has a right at some tenants or at all of them, by its roles
// (roles.go).
type right string

const (
	rightOpen    right = "open"    // nobody is logged in: no session needed
	rightPending right = "pending" // the password was right, the second step isn't done
	rightOwn     right = "own"     // the login's own account; every login has it

	rightSee     right = "see"     // hosts, updates, jobs, alerts, reports
	rightPatch   right = "patch"   // scan, approve, patch, reboot, runs, containers
	rightConsole right = "console" // remote consoles and their recordings: root on the host
	rightScripts right = "scripts" // scripts and their output: root on the host
	rightManage  right = "manage"  // enroll and remove hosts; groups, policies, devices, maintenance, clusters
	rightUpgrade right = "upgrade" // release upgrades, node updates
	rightUsers   right = "users"   // the tenant's users and audit log
	rightServer  right = "server"  // the server itself, and everything that is one for all tenants
)

// adminRoute is a page or a button of the dashboard.
type adminRoute struct {
	pattern string
	right   right
	handler http.HandlerFunc
}

// adminRoutes lists all of them. There is no other way to add one, so none
// can forget to say who may use it.
//
// Alert settings, users and the limits for health are the server's until
// every tenant has its own (steps 4 and 5 of the plan). Buttons that need
// more than their route says: startNodeRuns by a policy, handleStopRun,
// handleBulk, handleHostAction, handleJob and handleCancelJob look again.
func (s *Server) adminRoutes() []adminRoute {
	return []adminRoute{
		{"GET /static/", rightOpen, s.ui.Static().ServeHTTP},
		{"GET /ca.crt", rightOpen, s.handleCACert},
		{"GET /dl/{name}", rightOpen, s.handleDownload},
		{"GET /login", rightOpen, s.handleLoginPage},
		{"POST /login", rightOpen, s.handleLogin},
		{"GET /setup/{token}", rightOpen, s.handleSetupPage},
		{"POST /setup/{token}", rightOpen, s.handleSetup},
		{"GET /login/totp", rightPending, s.handleTOTPPage},
		{"POST /login/totp", rightPending, s.handleTOTP},
		{"POST /login/totp/setup", rightPending, s.handleTOTPSetup},
		{"POST /login/cancel", rightPending, s.handleLogout},
		{"GET /account", rightOwn, s.handleAccount},
		{"POST /account/password", rightOwn, s.handleChangePassword},
		{"POST /account/recovery-codes", rightOwn, s.handleNewRecoveryCodes},
		{"GET /users", rightServer, s.handleUsers},
		{"POST /users/links", rightServer, s.handleCreateSetupLink},
		{"GET /users/{name}", rightServer, s.handleUser},
		{"POST /users/{name}/role", rightServer, s.handleSetRole},
		{"POST /users/{name}/delete", rightServer, s.handleDeleteUser},
		{"GET /settings", rightServer, s.handleSettings},
		{"POST /settings/tunnel", rightServer, s.handleSaveTunnel},
		{"GET /settings/alerts", rightServer, s.handleAlertSettings},
		{"POST /settings/alerts", rightServer, s.handleSaveAlertSettings},
		{"POST /settings/alerts/test", rightServer, s.handleTestChannel},
		{"GET /settings/tenants", rightServer, s.handleTenants},
		{"POST /settings/tenants", rightServer, s.handleAddTenant},
		{"GET /settings/tenants/{tid}", rightServer, s.handleTenant},
		{"POST /settings/tenants/{tid}", rightServer, s.handleRenameTenant},
		{"POST /settings/tenants/{tid}/delete", rightServer, s.handleDeleteTenant},
		{"POST /hosts/{id}/tenant", rightServer, s.handleHostTenant},
		{"POST /cluster/{id}/tenants", rightServer, s.handleOpenCluster},
		{"POST /settings/alerts/own", rightServer, s.handleOwnAlertSettings},
		{"GET /settings/alerts/channels/new", rightServer, s.handleNewChannel},
		{"POST /settings/alerts/channels", rightServer, s.handleSaveChannel},
		{"GET /settings/alerts/channels/{id}", rightServer, s.handleChannel},
		{"POST /settings/alerts/channels/{id}", rightServer, s.handleSaveChannel},
		{"POST /settings/alerts/channels/{id}/delete", rightServer, s.handleDeleteChannel},
		{"POST /settings/alerts/channels/{id}/test", rightServer, s.handleTestChannel},
		{"GET /settings/alerts/rules/new", rightServer, s.handleRule},
		{"POST /settings/alerts/rules", rightServer, s.handleSaveRule},
		{"GET /settings/alerts/rules/{id}", rightServer, s.handleRule},
		{"POST /settings/alerts/rules/{id}", rightServer, s.handleSaveRule},
		{"POST /settings/alerts/rules/{id}/delete", rightServer, s.handleDeleteRule},
		{"POST /settings/alerts/rules/{id}/move", rightServer, s.handleMoveRule},
		{"GET /alerts", rightSee, s.handleAlerts},
		{"GET /maintenance", rightSee, s.handleMaintenanceList},
		{"POST /maintenance", rightManage, s.handleSaveMaintenance},
		{"GET /maintenance/new", rightManage, s.handleMaintenanceForm},
		{"POST /maintenance/now", rightManage, s.handleStartMaintenance},
		{"GET /maintenance/{id}", rightManage, s.handleMaintenanceForm},
		{"POST /maintenance/{id}", rightManage, s.handleSaveMaintenance},
		{"POST /maintenance/{id}/end", rightManage, s.handleEndMaintenance},
		{"POST /maintenance/{id}/delete", rightManage, s.handleDeleteMaintenance},
		{"GET /settings/proxmox", rightManage, s.handlePVESettings},
		{"POST /settings/proxmox", rightManage, s.handleAddCluster},
		{"GET /proxmox", rightSee, s.handlePVE},
		{"GET /cluster", rightSee, s.handleClusters},
		{"GET /cluster/{id}", rightSee, s.handleCluster},
		{"GET /cluster/{id}/settings", rightManage, s.handleClusterSettings},
		{"POST /cluster/{id}/settings", rightManage, s.handleSaveCluster},
		{"POST /cluster/{id}/test", rightManage, s.handleTestCluster},
		{"POST /cluster/{id}/refresh", rightPatch, s.handleClusterRefresh},
		{"POST /cluster/{id}/update", rightUpgrade, s.handleClusterUpdate},
		{"POST /cluster/{id}/remove", rightManage, s.handleRemoveCluster},
		{"POST /hosts/{id}/node/confirm", rightManage, s.handleConfirmNode},
		{"POST /hosts/{id}/node/maintenance", rightUpgrade, s.handleNodeMaintenance},
		{"POST /proxmox/sync", rightPatch, s.handlePVESync},
		{"POST /hosts/{id}/pve", rightManage, s.handleHostPVE},
		{"POST /hosts/{id}/transport", rightManage, s.handleSetTransport},
		{"GET /audit.csv", rightUsers, s.handleAuditCSV},
		{"POST /logout", rightOwn, s.handleLogout},
		{"GET /hosts", rightSee, s.handleHosts},
		{"GET /hosts/table", rightSee, s.handleHostsTable},
		{"GET /hosts/{id}", rightSee, s.handleHost},
		{"GET /hosts/{id}/release", rightUpgrade, s.handleRelupPage},
		{"POST /hosts/{id}/release/precheck", rightUpgrade, s.handleRelupPrecheck},
		{"POST /hosts/{id}/release/upgrade", rightUpgrade, s.handleRelupStart},
		{"POST /hosts/{id}/release/{rid}/clear", rightUpgrade, s.handleRelupClear},
		{"POST /hosts/{id}/revoke", rightManage, s.handleRevoke},
		{"POST /hosts/{id}/delete", rightManage, s.handleDeleteHost},
		{"POST /hosts/{id}/scan", rightPatch, s.handleHostAction},
		{"POST /hosts/{id}/jobs", rightPatch, s.handleHostAction},
		{"POST /hosts/bulk", rightPatch, s.handleBulk},
		{"POST /hosts/{id}/group", rightManage, s.handleHostGroup},
		{"POST /hosts/{id}/order", rightManage, s.handleHostOrder},
		{"POST /hosts/{id}/programs", rightPatch, s.handleHostPrograms},
		{"POST /hosts/{id}/console", rightConsole, s.handleOpenConsole},
		{"GET /console/{id}", rightConsole, s.handleConsolePage},
		{"GET /console/{id}/ws", rightConsole, s.handleConsoleSocket},
		{"GET /consoles", rightConsole, s.handleConsoles},
		{"GET /consoles/{id}", rightConsole, s.handleConsoleSession},
		{"GET /consoles/{id}/recording", rightConsole, s.handleConsoleRecording},
		{"POST /consoles/{id}/end", rightConsole, s.handleEndConsole},
		{"GET /settings/console", rightServer, s.handleConsoleSettings},
		{"POST /settings/console", rightServer, s.handleSaveConsoleSettings},
		{"GET /settings/health", rightServer, s.handleHealthSettings},
		{"POST /settings/health", rightServer, s.handleSaveHealthSettings},
		{"POST /hosts/{id}/health-ignore", rightManage, s.handleHealthIgnore},
		{"POST /hosts/{id}/inventory", rightPatch, s.handleRefreshInventory},
		{"GET /inventory", rightSee, s.handleInventory},
		{"GET /containers", rightSee, s.handleContainers},
		{"POST /containers", rightServer, s.handleContainerSettings},
		{"POST /hosts/{id}/containers", rightPatch, s.handleUpdateContainers},
		{"GET /vulns", rightSee, s.handleVulns},
		{"POST /vulns", rightServer, s.handleVulnSettings},
		{"GET /vulns/{cve}", rightSee, s.handleVuln},
		{"GET /scripts", rightScripts, s.handleScripts},
		{"GET /scripts/new", rightScripts, s.handleScript},
		{"POST /scripts/new", rightScripts, s.handleSaveScript},
		{"GET /scripts/{sid}", rightScripts, s.handleScript},
		{"POST /scripts/{sid}", rightScripts, s.handleSaveScript},
		{"POST /scripts/{sid}/delete", rightScripts, s.handleDeleteScript},
		{"POST /scripts/{sid}/run", rightScripts, s.handleRunScript},
		{"GET /scripts/runs/{rid}", rightScripts, s.handleScriptRun},
		{"GET /settings/scripts", rightServer, s.handleScriptSettings},
		{"POST /settings/scripts", rightServer, s.handleSaveScriptSettings},
		{"GET /devices", rightSee, s.handleDevices},
		{"GET /devices/new", rightManage, s.handleDeviceForm},
		{"POST /devices", rightManage, s.handleSaveDevice},
		{"GET /devices/{id}", rightSee, s.handleDevice},
		{"GET /devices/{id}/edit", rightManage, s.handleDeviceForm},
		{"POST /devices/{id}", rightManage, s.handleSaveDevice},
		{"POST /devices/{id}/ports", rightManage, s.handleDevicePorts},
		{"POST /devices/{id}/check", rightPatch, s.handleCheckDevice},
		{"POST /devices/{id}/delete", rightManage, s.handleDeleteDevice},
		{"GET /policies", rightSee, s.handlePolicies},
		{"GET /policies/{gid}", rightSee, s.handlePolicy},
		{"POST /policies/{gid}", rightManage, s.handleSavePolicy},
		{"POST /policies/{gid}/run", rightPatch, s.handleRunNow},
		{"POST /groups", rightManage, s.handleCreateGroup},
		{"POST /groups/{gid}/delete", rightManage, s.handleDeleteGroup},
		{"GET /approvals", rightSee, s.handleApprovals},
		{"POST /approvals/{id}", rightPatch, s.handleDecide},
		{"POST /approvals/group/{gid}/security", rightPatch, s.handleApproveGroupSecurity},
		{"GET /runs", rightSee, s.handleRuns},
		{"GET /runs/{id}", rightSee, s.handleRun},
		{"POST /runs/{id}/stop", rightPatch, s.handleStopRun},
		{"POST /runs/{id}/continue", rightUpgrade, s.handleRollingAction("continue")},
		{"POST /runs/{id}/resume", rightUpgrade, s.handleRollingAction("resume")},
		{"GET /updates", rightServer, s.handleUpdates},
		{"POST /updates/upload", rightServer, s.handleUploadRelease},
		{"POST /updates/all", rightServer, s.handleUpdateAll},
		{"POST /updates/rollout", rightServer, s.handleStartRollout},
		{"POST /updates/policy", rightServer, s.handleSaveUpdatePolicy},
		{"POST /updates/github", rightServer, s.handleSaveGitHub},
		{"POST /updates/server", rightServer, s.handleUpgradeServer},
		{"POST /updates/{version}/withdraw", rightServer, s.handleWithdrawRelease},
		{"GET /jobs", rightSee, s.handleJobs},
		{"GET /jobs/{id}", rightSee, s.handleJob},
		{"POST /jobs/{id}/cancel", rightPatch, s.handleCancelJob},
		{"GET /enroll", rightManage, s.handleEnrollPage},
		{"POST /enroll/tokens", rightManage, s.handleCreateToken},
		{"POST /enroll/tokens/{id}/expire", rightManage, s.handleExpireToken},
		{"GET /audit", rightUsers, s.handleAudit},
		{"GET /{$}", rightOwn, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/hosts", http.StatusSeeOther) }},
	}
}

// AdminHandler serves the dashboard. Every account has a password and TOTP;
// a session counts as logged in only after both (see auth.go).
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	for _, x := range s.adminRoutes() {
		h := s.require(x.right, x.handler)
		if x.pattern == uploadRoute {
			h = limitBody(maxReleaseUpload, h)
		}
		mux.Handle(x.pattern, h)
	}
	return securityHeaders(sameOrigin(capBodies(mux)))
}

const uploadRoute = "POST /updates/upload"

// require lets in who has a right. The handler sees and changes only the
// tenants at which that is so; to it, the others' things don't exist.
func (s *Server) require(want right, h http.HandlerFunc) http.Handler {
	switch want {
	case rightOpen:
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h(w, r.WithContext(store.AsServer(r.Context())))
		})
	case rightPending:
		return s.guard(h, func(ss *store.Session) bool { return !ss.MFAOK }, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/hosts", http.StatusSeeOther)
		})
	}
	return s.guard(func(w http.ResponseWriter, r *http.Request) {
		if r = s.limit(w, r, want); r != nil {
			h(w, r)
		}
	}, func(ss *store.Session) bool { return ss.MFAOK }, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/login/totp", http.StatusSeeOther)
			return
		}
		http.Error(w, "second login step not done", http.StatusUnauthorized)
	})
}

// limit limits a request to the tenants at which the login has a right, and
// to the one that it is about (tenants.go). If there are none, or something
// new doesn't say for whom it is, it answers and returns nil. For a form
// with buttons that need different rights, a handler uses it once more.
func (s *Server) limit(w http.ResponseWriter, r *http.Request, want right) *http.Request {
	si := sessionFrom(r)
	si.right, si.tenants, si.one = want, nil, 0
	if want == rightOwn {
		r = withSession(r, si)
		return r.WithContext(store.AsServer(r.Context()))
	}
	all, ids := reach(si.Roles, want)
	if all && s.asTenant != 0 && want != rightServer {
		all, ids = false, []int64{s.asTenant}
	}
	if !all && len(ids) == 0 {
		s.forbidden(w, r)
		return nil
	}
	list, err := s.st.ListTenants(store.AsServer(r.Context()))
	if err != nil {
		s.pageError(w, r, err)
		return nil
	}
	si.tenants = slices.DeleteFunc(list, func(t store.Tenant) bool { return !all && !slices.Contains(ids, t.ID) })
	if want != rightServer {
		var answered bool
		if si.one, answered = s.about(w, r, &si); answered {
			return nil
		}
	}
	r = withSession(r, si)
	switch {
	case si.one != 0:
		return r.WithContext(store.AsTenants(r.Context(), si.one))
	case all:
		return r.WithContext(store.AsServer(r.Context()))
	}
	return r.WithContext(store.AsTenants(r.Context(), ids...))
}

// reach is where these roles give a right: at every tenant, or at some.
func reach(have []store.Role, want right) (all bool, ids []int64) {
	for _, x := range have {
		switch {
		case !gives(x, want):
		case x.Tenant == 0:
			if x.Name == store.RoleAdmin { // nobody else sees what is the server's
				return true, nil
			}
		case want != rightServer:
			ids = append(ids, x.Tenant)
		}
	}
	return false, ids
}

// serverWork is a context for what the server does on its own because of a
// request, such as sorting all node agents. tenancy_test.go lists where.
func serverWork(ctx context.Context) context.Context { return store.AsServer(ctx) }
