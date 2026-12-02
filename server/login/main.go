package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	flowCookie    = "__Host-onelog-flow"
	sessionCookie = "__Host-onelog-session"
	codeLifetime  = 5 * time.Minute
	sessionTTL    = 8 * time.Hour
)

//go:embed page.html
var pageHTML string

//go:embed assets/*
var loginAssets embed.FS

var pageTemplate = template.Must(template.New("onelog").Parse(pageHTML))
var itcodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
var codePattern = regexp.MustCompile(`^[0-9]{4}$`)

type challenge struct {
	itcode   string
	next     string
	digest   []byte
	expires  time.Time
	attempts int
}

type session struct {
	itcode  string
	csrf    string
	expires time.Time
	ctx     context.Context
	cancel  context.CancelFunc
}

type admission struct {
	Role  string `json:"role"`
	Admin bool   `json:"admission_admin"`
}

func validRole(role string) bool {
	return role == "Viewer" || role == "Editor" || role == "Admin"
}

type gateway struct {
	origin, host, allowFile string
	secret                  []byte
	send                    func(context.Context, string, string) error
	proxy                   *httputil.ReverseProxy
	mu                      sync.Mutex
	users                   map[string]admission
	codes                   map[string]challenge
	sessions                map[string]session
	requests                map[string][]time.Time
}

type page struct {
	Mode, CSRF, Next, Message, ITCode string
}

type identity struct{ user, role string }
type identityKey struct{}

func newGateway(origin *url.URL, upstream *url.URL, allowFile string, sender func(context.Context, string, string) error) (*gateway, error) {
	contents, err := os.ReadFile(allowFile)
	if err != nil {
		return nil, err
	}
	stored := map[string]json.RawMessage{}
	if err := json.Unmarshal(contents, &stored); err != nil {
		return nil, err
	}
	users := make(map[string]admission, len(stored))
	admins := 0
	for name, raw := range stored {
		var entry admission
		if json.Unmarshal(raw, &entry.Role) == nil {
			// Existing string entries assigned both privileges to Admin.
			entry.Admin = entry.Role == "Admin"
		} else if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, err
		}
		if !itcodePattern.MatchString(name) || !validRole(entry.Role) || (entry.Admin && entry.Role != "Admin") {
			return nil, errors.New("allowlist contains an invalid entry")
		}
		if entry.Admin {
			admins++
		}
		users[name] = entry
	}
	if admins == 0 {
		return nil, errors.New("allowlist must contain an administrator")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	g := &gateway{
		origin: origin.String(), host: origin.Host, allowFile: allowFile, secret: secret, send: sender,
		users: users, codes: map[string]challenge{}, sessions: map[string]session{}, requests: map[string][]time.Time{},
	}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			who := request.In.Context().Value(identityKey{}).(identity)
			request.SetURL(upstream)
			request.Out.Host = g.host
			request.Out.Header.Del("Authorization")
			request.Out.Header.Del("Cookie")
			request.Out.Header.Del("X-OneLog-IP")
			request.Out.Header.Set("X-WEBAUTH-USER", "onelog-"+who.user)
			request.Out.Header.Set("X-OneLog-Name", who.user)
			request.Out.Header.Set("X-OneLog-Role", who.role)
			request.Out.Header.Set("X-Forwarded-Proto", "https")
			request.Out.Header.Set("X-Forwarded-Host", g.host)
		},
	}
	return g, nil
}

func nonce() string {
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func cookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func safeNext(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 3500 || u.IsAbs() || u.Host != "" ||
		!strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") ||
		strings.ContainsAny(u.Path, "\\\r\n\t") {
		return "/"
	}
	if u.Path == "/login" || strings.HasPrefix(u.Path, "/login/") || u.Path == "/logout" {
		return "/"
	}
	return u.RequestURI()
}

func render(w http.ResponseWriter, p page, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	if err := pageTemplate.Execute(w, p); err != nil {
		log.Print("render login page failed")
	}
}

func respondLogin(w http.ResponseWriter, r *http.Request, p page, status int) {
	if r.Header.Get("Accept") != "application/json" {
		if status == http.StatusSeeOther {
			http.Redirect(w, r, p.Next, status)
		} else {
			render(w, p, status)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	result := map[string]string{"mode": p.Mode, "message": p.Message}
	if status == http.StatusSeeOther {
		result["next"] = p.Next
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(result); err != nil {
		log.Print("write login response failed")
	}
}

func serveLoginAsset(w http.ResponseWriter, r *http.Request, name, contentType string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := loginAssets.ReadFile("assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

func (g *gateway) checkForm(w http.ResponseWriter, r *http.Request, expected string) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if r.Header.Get("Origin") != g.origin || expected == "" || r.ParseForm() != nil ||
		subtle.ConstantTimeCompare([]byte(expected), []byte(r.PostForm.Get("csrf"))) != 1 {
		http.Error(w, "请刷新页面后重试", http.StatusForbidden)
		return false
	}
	return true
}

func (g *gateway) getSession(r *http.Request) (session, admission) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := cookieValue(r, sessionCookie)
	current := g.sessions[key]
	entry := g.users[current.itcode]
	if current.expires.Before(time.Now()) || entry.Role == "" {
		delete(g.sessions, key)
		return session{}, admission{}
	}
	return current, entry
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Host, g.host) {
		http.Error(w, "invalid host", http.StatusMisdirectedRequest)
		return
	}
	switch r.URL.Path {
	case "/onelog-auth/assets/login.css":
		serveLoginAsset(w, r, "login.css", "text/css; charset=utf-8")
		return
	case "/onelog-auth/assets/login.js":
		serveLoginAsset(w, r, "login.js", "text/javascript; charset=utf-8")
		return
	case "/onelog-auth/assets/dawn-current.js":
		serveLoginAsset(w, r, "dawn-current.js", "text/javascript; charset=utf-8")
		return
	case "/onelog-auth/assets/grafana.svg":
		serveLoginAsset(w, r, "grafana.svg", "image/svg+xml")
		return
	}
	current, entry := g.getSession(r)
	role := entry.Role
	switch r.URL.Path {
	case "/login":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next := safeNext(r.URL.Query().Get("next"))
		if role != "" {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		flow := nonce()
		cookie(w, flowCookie, flow, 600)
		render(w, page{Mode: "send", CSRF: flow, Next: next}, http.StatusOK)
	case "/login/code":
		g.requestCode(w, r)
	case "/login/verify":
		g.verifyCode(w, r)
	case "/onelog-auth/admin":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if role == "" {
			http.Redirect(w, r, "/login?next=%2Fadmin%2Fusers", http.StatusSeeOther)
			return
		}
		if !entry.Admin {
			http.Error(w, "需要准入管理员权限", http.StatusForbidden)
			return
		}
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
	case "/onelog-auth/api/admissions":
		if !entry.Admin {
			http.Error(w, "需要准入管理员权限", http.StatusForbidden)
			return
		}
		g.admin(w, r, current)
	case "/logout":
		if role == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		} else if r.Method == http.MethodGet {
			render(w, page{Mode: "logout", CSRF: current.csrf}, http.StatusOK)
		} else if g.checkForm(w, r, current.csrf) {
			g.mu.Lock()
			current.cancel()
			delete(g.sessions, cookieValue(r, sessionCookie))
			g.mu.Unlock()
			cookie(w, sessionCookie, "", -1)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
	default:
		if role == "" {
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
			} else {
				http.Error(w, "需要登录", http.StatusUnauthorized)
			}
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != g.origin {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return
		}
		requestContext, cancel := context.WithCancel(r.Context())
		stop := context.AfterFunc(current.ctx, cancel)
		defer func() { stop(); cancel() }()
		ctx := context.WithValue(requestContext, identityKey{}, identity{current.itcode, role})
		g.proxy.ServeHTTP(w, r.WithContext(ctx))
	}
}

func (g *gateway) digest(flow, itcode, code string) []byte {
	mac := hmac.New(sha256.New, g.secret)
	mac.Write([]byte(flow + "\x00" + itcode + "\x00" + code))
	return mac.Sum(nil)
}

func (g *gateway) reserve(flow, itcode, ip, next, code string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, records := range g.requests {
		for len(records) > 0 && now.Sub(records[0]) >= time.Hour {
			records = records[1:]
		}
		if len(records) == 0 {
			delete(g.requests, key)
		} else {
			g.requests[key] = records
		}
	}
	for key, pending := range g.codes {
		if !now.Before(pending.expires) {
			delete(g.codes, key)
		}
	}
	if pending, exists := g.codes[flow]; exists && (pending.itcode != itcode || pending.next != next) {
		delete(g.codes, flow)
	}
	ipKey, userKey := "ip:"+ip, "user:"+itcode
	ipRecent, userRecent := g.requests[ipKey], g.requests[userKey]
	if !itcodePattern.MatchString(itcode) || g.users[itcode].Role == "" || len(g.requests) >= 8192 ||
		len(g.requests["all"]) >= 300 || len(ipRecent) >= 20 || len(userRecent) >= 5 ||
		(len(userRecent) > 0 && now.Sub(userRecent[len(userRecent)-1]) < time.Minute) {
		return false
	}
	for _, key := range []string{ipKey, userKey, "all"} {
		g.requests[key] = append(g.requests[key], now)
	}
	g.codes[flow] = challenge{itcode, next, g.digest(flow, itcode, code), now.Add(codeLifetime), 5}
	return true
}

func (g *gateway) requestCode(w http.ResponseWriter, r *http.Request) {
	flow := cookieValue(r, flowCookie)
	if !g.checkForm(w, r, flow) {
		return
	}
	itcode := strings.ToLower(strings.TrimSpace(r.PostForm.Get("itcode")))
	ip := r.Header.Get("X-OneLog-IP")
	if net.ParseIP(ip) == nil {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	codeNumber, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		http.Error(w, "请稍后重试", http.StatusServiceUnavailable)
		return
	}
	code := fmt.Sprintf("%04d", codeNumber.Int64())
	next := safeNext(r.PostForm.Get("next"))
	if g.reserve(flow, itcode, ip, next, code, time.Now()) {
		if err := g.send(r.Context(), itcode, code); err != nil {
			g.mu.Lock()
			if pending := g.codes[flow]; hmac.Equal(pending.digest, g.digest(flow, itcode, code)) {
				delete(g.codes, flow)
			}
			g.mu.Unlock()
			log.Printf("GQuan code request failed: %s", err)
			respondLogin(w, r, page{Mode: "send", CSRF: flow, Next: next, ITCode: itcode,
				Message: "验证码暂时无法发送，请稍后重试。"}, http.StatusServiceUnavailable)
			return
		}
	}
	respondLogin(w, r, page{Mode: "verify", CSRF: flow, Next: next, ITCode: itcode}, http.StatusOK)
}

func (g *gateway) verifyCode(w http.ResponseWriter, r *http.Request) {
	flow := cookieValue(r, flowCookie)
	if !g.checkForm(w, r, flow) {
		return
	}
	now := time.Now()
	code := r.PostForm.Get("code")
	g.mu.Lock()
	pending, exists := g.codes[flow]
	valid := exists && pending.attempts > 0 && now.Before(pending.expires) && g.users[pending.itcode].Role != ""
	if !valid || !codePattern.MatchString(code) || !hmac.Equal(pending.digest, g.digest(flow, pending.itcode, code)) {
		if valid && pending.attempts > 1 {
			pending.attempts--
			g.codes[flow] = pending
		} else {
			delete(g.codes, flow)
		}
		g.mu.Unlock()
		next := pending.next
		if !exists {
			next = safeNext(r.PostForm.Get("next"))
		}
		respondLogin(w, r, page{Mode: "verify", CSRF: flow, Next: next, ITCode: pending.itcode,
			Message: "验证码错误、已失效或账号未准入。"}, http.StatusUnauthorized)
		return
	}
	delete(g.codes, flow)
	for key, old := range g.sessions {
		if old.expires.Before(now) {
			delete(g.sessions, key)
		}
	}
	key := nonce()
	expiry := now.Add(sessionTTL)
	sessionContext, cancel := context.WithDeadline(context.Background(), expiry)
	g.sessions[key] = session{pending.itcode, nonce(), expiry, sessionContext, cancel}
	g.mu.Unlock()
	cookie(w, flowCookie, "", -1)
	cookie(w, sessionCookie, key, int(sessionTTL.Seconds()))
	respondLogin(w, r, page{Next: pending.next}, http.StatusSeeOther)
}

func (g *gateway) admin(w http.ResponseWriter, r *http.Request, current session) {
	if r.Method == http.MethodGet {
		type listed struct {
			ITCode string `json:"itcode"`
			admission
		}
		g.mu.Lock()
		users := make([]listed, 0, len(g.users))
		for id, entry := range g.users {
			users = append(users, listed{id, entry})
		}
		g.mu.Unlock()
		sort.Slice(users, func(i, j int) bool { return users[i].ITCode < users[j].ITCode })
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(map[string]any{"users": users, "csrf": current.csrf}); err != nil {
			log.Print("encode admission list failed")
		}
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Origin") != g.origin ||
		subtle.ConstantTimeCompare([]byte(current.csrf), []byte(r.Header.Get("X-OneLog-CSRF"))) != 1 {
		http.Error(w, "请刷新页面后重试", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var update struct {
		ITCode string `json:"itcode"`
		Action string `json:"action"`
		Role   string `json:"role"`
	}
	if json.NewDecoder(r.Body).Decode(&update) != nil {
		http.Error(w, "请求格式错误", http.StatusBadRequest)
		return
	}
	itcode := strings.ToLower(strings.TrimSpace(update.ITCode))
	action := update.Action
	if !itcodePattern.MatchString(itcode) || (action != "allow" && action != "remove") ||
		(action == "allow" && !validRole(update.Role)) {
		http.Error(w, "无效的 ITCODE 或操作", http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.users[current.itcode].Admin || g.users[itcode].Admin {
		http.Error(w, "无权修改该账号", http.StatusForbidden)
		return
	}
	old, existed := g.users[itcode]
	if action == "allow" {
		if existed {
			http.Error(w, "该 ITCODE 已准入", http.StatusConflict)
			return
		}
		g.users[itcode] = admission{Role: update.Role}
	} else {
		delete(g.users, itcode)
	}
	if err := saveUsers(g.allowFile, g.users); err != nil {
		if !existed {
			delete(g.users, itcode)
		} else {
			g.users[itcode] = old
		}
		http.Error(w, "准入清单保存失败", http.StatusServiceUnavailable)
		return
	}
	if action == "remove" {
		for key, entry := range g.sessions {
			if entry.itcode == itcode {
				entry.cancel()
				delete(g.sessions, key)
			}
		}
		for key, entry := range g.codes {
			if entry.itcode == itcode {
				delete(g.codes, key)
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func saveUsers(path string, users map[string]admission) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".allowlist-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(users)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func providerReason(input []byte, secrets ...string) string {
	var body map[string]any
	if json.Unmarshal(input, &body) != nil {
		return ""
	}
	for _, key := range []string{"error", "detail"} {
		if nested, ok := body[key].(map[string]any); ok {
			body = nested
			break
		}
	}
	for _, key := range []string{"message", "detail", "error_code", "code", "error"} {
		if value, ok := body[key].(string); ok && value != "" {
			for _, secret := range secrets {
				value = strings.ReplaceAll(value, secret, "[redacted]")
			}
			value = strings.Join(strings.Fields(value), " ")
			if len(value) <= 240 {
				return value
			}
		}
	}
	return ""
}

func gquanSender(client *http.Client, endpoint, token, loginURL string) func(context.Context, string, string) error {
	return func(ctx context.Context, itcode, code string) error {
		message, err := json.Marshal(map[string]any{
			"to": []string{itcode}, "title": "OneLog 登录验证码", "msg_type": "MSG",
			"url":  loginURL,
			"desc": fmt.Sprintf("您的验证码为 %s，请回到当前的 OneLog 登录页输入。5 分钟内有效。", code),
		})
		if err != nil {
			return errors.New("encode request")
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(message))
		if err != nil {
			return errors.New("create request")
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return errors.New("provider unavailable")
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			data, _ := io.ReadAll(io.LimitReader(response.Body, 16384))
			return fmt.Errorf("provider HTTP %d %s", response.StatusCode, providerReason(data, token, itcode, code))
		}
		var result struct {
			Data struct {
				Status  string
				Results []struct {
					To   string
					Data string
				}
			}
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil || result.Data.Status != "ok" {
			return errors.New("provider did not accept the message")
		}
		for _, receiver := range result.Data.Results {
			if strings.EqualFold(receiver.To, itcode) && receiver.Data == "ok" {
				return nil
			}
		}
		return errors.New("provider did not accept the recipient")
	}
}

func main() {
	listen := flag.String("listen", ":8080", "HTTP listen address behind NGINX")
	originValue := flag.String("origin", "", "canonical HTTPS origin")
	upstreamValue := flag.String("upstream", "http://grafana:3000", "Grafana upstream")
	allowFile := flag.String("allow-file", "/data/allowed.json", "persistent admitted ITCODEs")
	tokenFile := flag.String("token-file", "/secrets/app-token", "One Login APP token file")
	flag.Parse()
	origin, err := url.Parse(*originValue)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		log.Fatal("set an HTTPS origin without a path")
	}
	upstream, err := url.Parse(*upstreamValue)
	if err != nil || upstream.Scheme != "http" || upstream.Host == "" {
		log.Fatal("invalid Grafana upstream")
	}
	content, err := os.ReadFile(*tokenFile)
	if err != nil {
		log.Fatal(err)
	}
	token := strings.TrimSpace(string(content))
	if !strings.HasPrefix(token, "sat_") || strings.ContainsAny(token, " \t\r\n") {
		log.Fatal("invalid APP token file")
	}
	client := &http.Client{Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	sender := gquanSender(client, "https://one.1oa.com.cn/springboard/api/v1/integrations/gquan/app", token, origin.String()+"/login")
	g, err := newGateway(origin, upstream, *allowFile, sender)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: *listen, Handler: g, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	log.Fatal(server.ListenAndServe())
}
