package httpd

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Login has two steps. The password step creates a short "pending" session
// (mfa_ok = 0) that can only reach /login/totp. The TOTP step (a code or a
// recovery code) replaces it with a full session under a new ID. A user who
// has no TOTP yet (new account, or after a reset) must set it up in the
// pending session before getting a full one: TOTP is not optional.

const (
	sessionCookie  = "__Host-minirmm"
	pendingTTL     = 10 * time.Minute
	setupLinkTTL   = 24 * time.Hour
	totpIssuer     = "MiniRMM"
	minPasswordLen = 12
)

type sessCtxKey struct{}

type sessInfo struct {
	*store.Session
	cookie string
}

func sessionFrom(r *http.Request) sessInfo { return r.Context().Value(sessCtxKey{}).(sessInfo) }

func (s *Server) loadSession(r *http.Request) (*store.Session, string, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, "", err
	}
	sess, err := s.st.GetSession(r.Context(), c.Value)
	if err != nil {
		return nil, "", err
	}
	return sess, c.Value, nil
}

func (s *Server) notLoggedIn(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && !strings.HasSuffix(r.URL.Path, "/table") && !strings.HasSuffix(r.URL.Path, ".csv") {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
	} else {
		http.Error(w, "not logged in", http.StatusUnauthorized)
	}
}

// guard loads the session, checks CSRF on POST, and runs h if want(sess).
func (s *Server) guard(h http.HandlerFunc, want func(*store.Session) bool, otherwise func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, cookie, err := s.loadSession(r)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) && !errors.Is(err, http.ErrNoCookie) {
				s.log.Error("session lookup", "err", err)
			}
			s.notLoggedIn(w, r)
			return
		}
		if !want(sess) {
			otherwise(w, r)
			return
		}
		if r.Method == http.MethodPost && subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
			http.Error(w, "bad CSRF token; reload the page and try again", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), sessCtxKey{}, sessInfo{Session: sess, cookie: cookie})
		if r.Method == http.MethodPost {
			// A change runs to its end when the browser goes away: hanging
			// up at the right moment must not lose its audit entry or alert.
			ctx = context.WithoutCancel(ctx)
		}
		h(w, r.WithContext(ctx))
	})
}

// requireSession admits fully logged-in sessions (password and TOTP).
func (s *Server) requireSession(h http.HandlerFunc) http.Handler {
	return s.guard(h, func(ss *store.Session) bool { return ss.MFAOK }, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/login/totp", http.StatusSeeOther)
			return
		}
		http.Error(w, "second login step not done", http.StatusUnauthorized)
	})
}

// requirePending admits sessions between the password and TOTP steps.
func (s *Server) requirePending(h http.HandlerFunc) http.Handler {
	return s.guard(h, func(ss *store.Session) bool { return !ss.MFAOK }, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/hosts", http.StatusSeeOther)
	})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, id string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(ttl / time.Second),
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// safeNext keeps redirects on this site. Browsers drop tabs and newlines
// from URLs and read a backslash as a slash, so "/\t/evil.example" would
// become "//evil.example": any control character, space or backslash is
// refused, as is anything that parses with a scheme or host.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/login") ||
		strings.ContainsFunc(next, func(r rune) bool { return r <= ' ' || r == 0x7f || r == '\\' }) {
		return "/hosts"
	}
	if u, err := url.Parse(next); err != nil || u.Scheme != "" || u.Host != "" {
		return "/hosts"
	}
	return next
}

// --- password step ---

type loginData struct {
	page
	NoUsers bool
	Next    string
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	n, _ := s.st.CountUsers(r.Context())
	p := s.basePage(r, "")
	p.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "login", "", loginData{p, n == 0, r.URL.Query().Get("next")})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	ctx := r.Context()
	next := r.URL.Query().Get("next")
	fail := func(msg string) {
		p := s.basePage(r, "")
		p.Error = msg
		s.ui.Render(w, http.StatusUnauthorized, "login", "", loginData{p, false, next})
	}
	if !s.loginLimit.Allow(addressKey(r)) {
		fail("Too many login attempts. Wait a minute and try again.")
		return
	}
	username := printable(strings.TrimSpace(r.PostFormValue("username")), 64) // it goes into the logs
	password := r.PostFormValue("password")
	// Guesses at one user from many addresses. Someone who guesses must not
	// lock the admin out: an address the user logged in from may go on.
	g := take(budget{s.loginUser, strings.ToLower(username)})
	if g == nil {
		if known, err := s.st.LoggedInFrom(ctx, username, ip); err != nil || !known {
			s.log.Warn("login refused: too many wrong passwords for this user", "user", username, "ip", ip)
			fail("Too many failed logins for this user. Try again in an hour, or from an address you logged in from before.")
			return
		}
		g = &guess{}
	}
	defer g.done()
	u, err := s.st.GetUser(ctx, username)
	if err != nil {
		if auth.CheckDummy(password) != nil {
			fail(busyLogin)
			return
		}
		g.wrong = true
		s.log.Warn("login failed", "user", username, "ip", ip)
		s.auditStranger(ctx, username, "login.fail", "step=password", ip)
		fail("Wrong username or password.")
		return
	}
	switch ok, err := auth.CheckPassword(u.PasswordHash, password); {
	case errors.Is(err, auth.ErrBusy):
		fail(busyLogin)
		return
	case err != nil || !ok:
		g.wrong = true
		s.log.Warn("login failed", "user", username, "ip", ip)
		s.auditStranger(ctx, u.Username, "login.fail", "step=password", ip)
		fail("Wrong username or password.")
		return
	}
	id, _, err := s.st.CreateSession(ctx, u.ID, ip, pendingTTL, false)
	if err != nil {
		s.log.Error("create session", "err", err)
		fail("Internal error.")
		return
	}
	s.setSessionCookie(w, id, pendingTTL)
	http.Redirect(w, r, "/login/totp?next="+url.QueryEscape(safeNext(next)), http.StatusSeeOther)
}

const busyLogin = "The server is busy with other logins. Try again in a moment."

// --- TOTP step ---

type totpData struct {
	page
	Next string
	// Setup (user has no TOTP yet):
	Setup       bool
	Secret      string // formatted for manual entry
	SealedSetup string
	QR          template.URL // data: URL of a PNG we generated (safe by construction)
	URI         string
}

const totpSetupAAD = "totp-setup:"

func (s *Server) totpPage(w http.ResponseWriter, r *http.Request, code int, errMsg string) {
	si := sessionFrom(r)
	d := totpData{page: s.basePage(r, ""), Next: safeNext(r.URL.Query().Get("next"))}
	d.User = "" // no navigation until fully logged in
	d.Error = errMsg
	if !si.TOTPEnabled {
		// A fresh secret on every render: it only counts once confirmed with
		// a code. It round-trips sealed, bound to this user, so the browser
		// cannot swap in a secret of its own choosing for another account.
		secret := auth.NewTOTPSecret()
		sealed, err := s.box.Seal(secret, fmt.Sprintf("%s%d", totpSetupAAD, si.UserID))
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		uri := auth.TOTPURI(totpIssuer, si.Username, secret)
		png, err := auth.QRPNG(uri)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		d.Setup, d.Secret, d.SealedSetup, d.URI = true, auth.FormatSecret(secret), sealed, uri
		d.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
	}
	s.ui.Render(w, code, "totp", "", d)
}

func (s *Server) handleTOTPPage(w http.ResponseWriter, r *http.Request) {
	s.totpPage(w, r, http.StatusOK, "")
}

// finishLogin swaps the pending session for a full one under a new ID.
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, method string) bool {
	si := sessionFrom(r)
	ctx := r.Context()
	id, _, err := s.st.CreateSession(ctx, si.UserID, remoteIP(r), s.cfg.SessionLifetime, true)
	if err != nil {
		s.pageError(w, r, err)
		return false
	}
	_ = s.st.DeleteSession(ctx, si.cookie)
	s.setSessionCookie(w, id, s.cfg.SessionLifetime)
	_ = s.st.Audit(ctx, si.Username, "login", "", "method="+method, remoteIP(r))
	return true
}

// mfaFailed notes a wrong code that used up the user's budget for the hour.
func (s *Server) mfaFailed(r *http.Request, user string) {
	if s.mfaUserHour.Blocked(user) {
		s.log.Warn("TOTP locked for an hour after repeated failures: someone may have this user's password", "user", user, "ip", remoteIP(r))
		_ = s.st.Audit(r.Context(), user, "login.totp-locked", "", "", remoteIP(r))
	}
}

// mfaTake counts a code of the login; nil (and the answer is given) when
// there were too many. Limits are per user as well as per address, so
// spreading guesses over addresses does not help.
func (s *Server) mfaTake(w http.ResponseWriter, r *http.Request) *guess {
	user := sessionFrom(r).Username
	g := take(budget{s.mfaUserMin, user}, budget{s.mfaUserHour, user}, budget{s.mfaIP, addressKey(r)})
	if g == nil {
		s.totpPage(w, r, http.StatusTooManyRequests, "Too many wrong codes. Wait and try again later.")
	}
	return g
}

func (s *Server) handleTOTP(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	if !si.TOTPEnabled {
		s.totpPage(w, r, http.StatusBadRequest, "Set up your authenticator first.")
		return
	}
	g := s.mfaTake(w, r)
	if g == nil {
		return
	}
	defer g.done()
	u, err := s.st.GetUserByID(ctx, si.UserID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	method := ""
	if len(auth.NormalizeRecoveryCode(code)) == 16 {
		ok, err := s.st.UseRecoveryCode(ctx, u.ID, auth.HashRecoveryCode(code))
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if ok {
			method = "recovery-code"
		}
	} else {
		secret, err := s.box.Open(u.TOTPSealed, "totp:"+u.Username)
		if err != nil {
			s.log.Error("cannot decrypt TOTP secret: was secret.key replaced? reset the user with `minirmm-server admin reset`", "user", u.Username)
			s.pageError(w, r, err)
			return
		}
		if step, ok := auth.VerifyTOTP(secret, code, time.Now(), u.TOTPLastStep); ok {
			// Claim the step atomically: the same code cannot log in twice.
			if won, err := s.st.UseTOTPStep(ctx, u.ID, step); err != nil {
				s.pageError(w, r, err)
				return
			} else if won {
				method = "totp"
			}
		}
	}
	if method == "" {
		g.wrong = true
		s.log.Warn("login failed", "user", u.Username, "ip", remoteIP(r), "step", "totp")
		_ = s.st.Audit(ctx, u.Username, "login.fail", "", "step=totp", remoteIP(r))
		s.mfaFailed(r, u.Username)
		s.totpPage(w, r, http.StatusUnauthorized, "Wrong or already used code.")
		return
	}
	if !s.finishLogin(w, r, method) {
		return
	}
	next := safeNext(r.URL.Query().Get("next"))
	if method == "recovery-code" {
		left, _ := s.st.UnusedRecoveryCodes(ctx, u.ID)
		s.log.Warn("recovery code used", "user", u.Username, "left", left)
		next = "/account?flash=" + url.QueryEscape(fmt.Sprintf("You logged in with a recovery code; %d left. Make new ones below if you are running low.", left))
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

type recoveryData struct {
	page
	Codes []string
	Next  string
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	if si.TOTPEnabled {
		s.totpPage(w, r, http.StatusBadRequest, "TOTP is already set up.")
		return
	}
	g := s.mfaTake(w, r)
	if g == nil {
		return
	}
	defer g.done()
	secret, err := s.box.Open(r.PostFormValue("setup"), fmt.Sprintf("%s%d", totpSetupAAD, si.UserID))
	if err != nil {
		s.totpPage(w, r, http.StatusBadRequest, "The setup form expired. Scan the new code below.")
		return
	}
	step, ok := auth.VerifyTOTP(secret, r.PostFormValue("code"), time.Now(), 0)
	if !ok {
		g.wrong = true
		s.mfaFailed(r, si.Username)
		s.totpPage(w, r, http.StatusUnauthorized, "That code did not match. Check the time on your phone and scan the new code below.")
		return
	}
	sealed, err := s.box.Seal(secret, "totp:"+si.Username)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	codes := auth.NewRecoveryCodes()
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashRecoveryCode(c)
	}
	if err := s.st.EnableTOTP(ctx, si.UserID, sealed, step, hashes); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "user.totp-enable", "", "", remoteIP(r))
	if !s.finishLogin(w, r, "totp-setup") {
		return
	}
	p := s.basePage(r, "")
	p.Flash = "Authenticator set up."
	s.ui.Render(w, http.StatusOK, "recovery", "", recoveryData{p, codes, safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	_ = s.st.DeleteSession(r.Context(), si.cookie)
	if si.MFAOK {
		_ = s.st.Audit(r.Context(), si.Username, "logout", "", "", remoteIP(r))
	}
	clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- setup links ---

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

type setupData struct {
	page
	Link     *store.SetupLink
	Token    string
	Username string
}

func (s *Server) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	l, err := s.st.GetSetupLink(r.Context(), tok)
	if err != nil {
		s.setupDead(w, r)
		return
	}
	s.ui.Render(w, http.StatusOK, "setup", "", setupData{page: s.basePage(r, ""), Link: l, Token: tok, Username: l.Username})
}

func (s *Server) setupDead(w http.ResponseWriter, r *http.Request) {
	s.ui.Render(w, http.StatusNotFound, "error", "", struct {
		page
		Title, Message string
	}{s.basePage(r, ""), "Link not valid", "This setup link is unknown, already used, or expired. Ask an admin for a new one, or run `minirmm-server admin setup-link` on the server."})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := remoteIP(r)
	tok := r.PathValue("token")
	// Setup tokens are 256-bit secrets; this only bounds password hashing.
	if !s.setupLimit.Allow(addressKey(r)) {
		http.Error(w, "too many attempts; wait a minute", http.StatusTooManyRequests)
		return
	}
	l, err := s.st.GetSetupLink(ctx, tok)
	if err != nil {
		s.setupDead(w, r)
		return
	}
	username := l.Username
	if l.Purpose == store.SetupFirstAdmin {
		username = strings.TrimSpace(r.PostFormValue("username"))
	}
	again := func(msg string) {
		p := s.basePage(r, "")
		p.Error = msg
		s.ui.Render(w, http.StatusBadRequest, "setup", "", setupData{page: p, Link: l, Token: tok, Username: username})
	}
	if !usernameRE.MatchString(username) {
		again("Username: 1 to 32 letters, digits, dots, dashes or underscores.")
		return
	}
	pw := r.PostFormValue("password")
	if pw != r.PostFormValue("password2") {
		again("The passwords do not match.")
		return
	}
	if len(pw) < minPasswordLen {
		again(fmt.Sprintf("Use at least %d characters.", minPasswordLen))
		return
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		again(err.Error())
		return
	}
	if _, err := s.st.CompleteSetupLink(ctx, tok, username, hash); errors.Is(err, store.ErrUserExists) {
		again("That username is taken.")
		return
	} else if errors.Is(err, store.ErrSetupLinkInvalid) || errors.Is(err, store.ErrNotFound) {
		s.setupDead(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.log.Info("setup link used", "user", username, "purpose", l.Purpose, "ip", ip)
	_ = s.st.Audit(ctx, username, "user.setup", "", "purpose="+l.Purpose+" created_by="+l.CreatedBy, ip)
	if l.Purpose == store.SetupFirstAdmin {
		_ = s.st.ExpireFirstAdminLinks(ctx)
	}
	http.Redirect(w, r, "/login?flash="+url.QueryEscape("Password set. Log in to set up your authenticator app."), http.StatusSeeOther)
}

// SetupURL is the full link for a setup token on the admin listener.
func (s *Server) SetupURL(host, tok string) string {
	return "https://" + host + "/setup/" + tok
}

// --- account ---

type accountData struct {
	page
	U             *store.User
	CodesLeft     int
	NewCodes      []string
	MinPassLength int
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, code int, flash, errMsg string, newCodes []string) {
	si := sessionFrom(r)
	u, err := s.st.GetUserByID(r.Context(), si.UserID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	left, _ := s.st.UnusedRecoveryCodes(r.Context(), u.ID)
	p := s.basePage(r, "account")
	p.Flash, p.Error = flash, errMsg
	s.ui.Render(w, code, "account", "", accountData{p, u, left, newCodes, minPasswordLen})
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	s.accountPage(w, r, http.StatusOK, r.URL.Query().Get("flash"), "", nil)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	if !s.loginLimit.Allow(addressKey(r)) {
		s.accountPage(w, r, http.StatusTooManyRequests, "", "Too many attempts. Wait a minute.", nil)
		return
	}
	// A stolen session must not find out the password.
	g := s.sessionTake(r)
	if g == nil {
		s.accountPage(w, r, http.StatusTooManyRequests, "", "Too many wrong passwords or codes in this session. Wait, or log out and in again.", nil)
		return
	}
	defer g.done()
	u, err := s.st.GetUserByID(ctx, si.UserID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	switch ok, err := auth.CheckPassword(u.PasswordHash, r.PostFormValue("current")); {
	case errors.Is(err, auth.ErrBusy):
		s.accountPage(w, r, http.StatusServiceUnavailable, "", busyLogin, nil)
		return
	case !ok:
		g.wrong = true
		s.sessionFailed(r)
		s.accountPage(w, r, http.StatusUnauthorized, "", "Current password is wrong.", nil)
		return
	}
	pw := r.PostFormValue("password")
	if pw != r.PostFormValue("password2") {
		s.accountPage(w, r, http.StatusBadRequest, "", "The new passwords do not match.", nil)
		return
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.accountPage(w, r, http.StatusBadRequest, "", err.Error(), nil)
		return
	}
	// SetPassword ends every session of the user; start a fresh one here.
	if err := s.st.SetPassword(ctx, u.Username, hash); err != nil {
		s.pageError(w, r, err)
		return
	}
	id, _, err := s.st.CreateSession(ctx, u.ID, remoteIP(r), s.cfg.SessionLifetime, true)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.setSessionCookie(w, id, s.cfg.SessionLifetime)
	_ = s.st.Audit(ctx, u.Username, "user.password-change", "", "", remoteIP(r))
	http.Redirect(w, r, "/account?flash="+url.QueryEscape("Password changed. Your other sessions were logged out."), http.StatusSeeOther)
}

func (s *Server) handleNewRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	// Needs a current TOTP code: a hijacked session alone cannot mint codes.
	if problem, err := s.freshCode(r); err != nil {
		s.pageError(w, r, err)
		return
	} else if problem != "" {
		s.accountPage(w, r, http.StatusUnauthorized, "", problem, nil)
		return
	}
	codes := auth.NewRecoveryCodes()
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashRecoveryCode(c)
	}
	if err := s.st.ReplaceRecoveryCodes(ctx, si.UserID, hashes); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "user.recovery-codes", "", "", remoteIP(r))
	s.accountPage(w, r, http.StatusOK, "New recovery codes made. The old ones no longer work.", "", codes)
}

// --- admin users ---

type usersData struct {
	page
	Users    []*store.User
	NewLink  string
	LinkFor  string
	LinkKind string
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request, code int, d usersData) {
	users, err := s.st.ListUsers(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d.page = s.basePage(r, "users")
	if d.Flash == "" {
		d.Flash = r.URL.Query().Get("flash")
	}
	d.Users = users
	s.ui.Render(w, code, "users", "", d)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	s.usersPage(w, r, http.StatusOK, usersData{})
}

// handleCreateSetupLink makes a link for a new admin, or a reset link for an
// existing one. The admin never sees or sets another admin's password.
func (s *Server) handleCreateSetupLink(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	username := strings.TrimSpace(r.PostFormValue("username"))
	kind := r.PostFormValue("kind")
	fail := func(msg string) {
		d := usersData{}
		d.Error = msg
		s.usersPage(w, r, http.StatusBadRequest, d)
	}
	if !usernameRE.MatchString(username) {
		fail("Username: 1 to 32 letters, digits, dots, dashes or underscores.")
		return
	}
	_, err := s.st.GetUser(ctx, username)
	exists := err == nil
	twin, terr := s.st.UserLike(ctx, username)
	switch {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		s.pageError(w, r, err)
		return
	case terr != nil:
		s.pageError(w, r, terr)
		return
	case kind == store.SetupNewUser && exists:
		fail("That user already exists. Use Reset instead.")
		return
	case kind == store.SetupNewUser && twin != "":
		fail("The user " + twin + " already exists, and names that differ only in upper and lower case get mixed up.")
		return
	case kind == store.SetupReset && !exists:
		fail("No such user.")
		return
	case kind != store.SetupNewUser && kind != store.SetupReset:
		fail("Unknown link type.")
		return
	}
	if !s.needCode(w, r, "user.setup-link", "", "/users") {
		return
	}
	tok, err := s.st.CreateSetupLink(ctx, username, kind, si.Username, setupLinkTTL)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "user.setup-link", "", "kind="+kind+" user="+username, remoteIP(r))
	verb := "a setup link for a new admin, "
	if kind == store.SetupReset {
		verb = "a reset link for the admin "
	}
	s.adminChanged(r, "/users", si.Username+" made "+verb+username, si.Username+" made "+verb+username+", from "+remoteIP(r)+".")
	what := "Send this link to " + username + " over a channel you trust. It works once, for 24 hours."
	if kind == store.SetupReset {
		what += " Using it sets a new password and removes their authenticator and recovery codes; their current password keeps working until then."
	}
	d := usersData{NewLink: s.SetupURL(r.Host, tok), LinkFor: username, LinkKind: kind}
	d.Flash = what
	s.usersPage(w, r, http.StatusOK, d)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	name := r.PathValue("name")
	if name == si.Username {
		d := usersData{}
		d.Error = "You cannot delete your own account."
		s.usersPage(w, r, http.StatusBadRequest, d)
		return
	}
	if !s.needCode(w, r, "user.delete", "", "/users") {
		return
	}
	err := s.st.DeleteUser(r.Context(), name)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case errors.Is(err, store.ErrLastUser):
		d := usersData{}
		d.Error = "That is the last admin account."
		s.usersPage(w, r, http.StatusBadRequest, d)
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	s.log.Info("admin user deleted", "user", name, "by", si.Username)
	_ = s.st.Audit(r.Context(), si.Username, "user.delete", "", "user="+name, remoteIP(r))
	s.adminChanged(r, "/users", "Admin "+name+" deleted by "+si.Username, si.Username+" deleted the admin "+name+", from "+remoteIP(r)+".")
	http.Redirect(w, r, "/users?flash="+url.QueryEscape("Deleted "+name+"."), http.StatusSeeOther)
}
