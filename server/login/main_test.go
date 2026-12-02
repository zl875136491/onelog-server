package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdmittedOTPAndProxyIdentity(t *testing.T) {
	allow := filepath.Join(t.TempDir(), "allowed.json")
	if err := os.WriteFile(allow, []byte(`{"owner":"Admin"}`), 0600); err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Header.Get("X-WEBAUTH-USER")+":"+r.Header.Get("X-OneLog-Role")+":"+r.Header.Get("Authorization"))
	}))
	defer backend.Close()
	origin, _ := url.Parse("https://onelog.example.com")
	upstream, _ := url.Parse(backend.URL)
	var sentTo, sentCode string
	g, err := newGateway(origin, upstream, allow, func(_ context.Context, user, code string) error {
		sentTo, sentCode = user, code
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	requestWithAccept := func(method, path, accept string, values url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin.String()+path, strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin.String())
		r.Header.Set("Accept", accept)
		r.Header.Set("X-WEBAUTH-USER", "forged")
		r.Header.Set("Authorization", "Bearer untrusted")
		r.Header.Set("X-OneLog-Role", "Admin")
		for _, item := range cookies {
			r.AddCookie(item)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	request := func(method, path string, values url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		return requestWithAccept(method, path, "", values, cookies...)
	}
	if w := request("GET", "/api/user", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status %d", w.Code)
	}
	w := request("GET", "/login", nil)
	flow := w.Result().Cookies()[0]
	if !flow.HttpOnly || !flow.Secure || flow.Path != "/" {
		t.Fatal("flow cookie options are unsafe")
	}
	request("POST", "/login/code", url.Values{"itcode": {"outsider"}, "csrf": {flow.Value}}, flow)
	if sentTo != "" {
		t.Fatal("issued OTP for an unadmitted user")
	}
	request("POST", "/login/code", url.Values{"itcode": {"owner"}, "csrf": {flow.Value}, "next": {"//external.example"}}, flow)
	if sentTo != "owner" || !codePattern.MatchString(sentCode) {
		t.Fatal("admitted user did not receive a four-digit code")
	}
	if w := request("POST", "/login/verify", url.Values{"code": {sentCode}, "csrf": {"other"}}, flow); w.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF status %d", w.Code)
	}
	values := url.Values{"code": {sentCode}, "csrf": {flow.Value}}
	w = request("POST", "/login/verify", values, flow)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatal("login failed or supplied an unsafe redirect")
	}
	auth := w.Result().Cookies()[1]
	if w := request("POST", "/login/verify", values, flow); w.Code != http.StatusUnauthorized {
		t.Fatalf("reused OTP status %d", w.Code)
	}
	w = request("GET", "/api/user", nil, auth)
	if w.Body.String() != "onelog-owner:Admin:" {
		t.Fatal("verified identity was not passed independently of injected headers")
	}
	const admissionAPI = "/onelog-auth/api/admissions"
	if w := request("GET", "/onelog-auth/admin", nil, auth); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/users" {
		t.Fatalf("administrator shortcut status %d", w.Code)
	}
	response := request("GET", admissionAPI, nil, auth)
	var catalog struct{ CSRF string }
	if err := json.Unmarshal(response.Body.Bytes(), &catalog); response.Code != http.StatusOK || err != nil || catalog.CSRF == "" {
		t.Fatal("admission API did not return its list and CSRF token")
	}
	change := func(action, user, role string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"itcode": user, "action": action, "role": role})
		r := httptest.NewRequest("POST", origin.String()+admissionAPI, bytes.NewReader(body))
		r.Header.Set("Origin", origin.String())
		r.Header.Set("X-OneLog-CSRF", catalog.CSRF)
		r.AddCookie(auth)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	if w := change("allow", "reader", "Editor"); w.Code != http.StatusNoContent {
		t.Fatalf("admit user status %d", w.Code)
	}
	if w := change("allow", "organizationadmin", "Admin"); w.Code != http.StatusNoContent {
		t.Fatalf("admit organization admin status %d", w.Code)
	}
	reload, err := newGateway(origin, upstream, allow, g.send)
	if err != nil || reload.users["reader"].Role != "Editor" || !reload.users["owner"].Admin || reload.users["organizationadmin"].Admin {
		t.Fatal("organization roles and admission privileges did not persist independently")
	}
	readerFlow := request("GET", "/login", nil).Result().Cookies()[0]
	w = requestWithAccept("POST", "/login/code", "application/json",
		url.Values{"itcode": {"reader"}, "csrf": {readerFlow.Value}, "next": {"/admin/users?orgId=1"}}, readerFlow)
	if sentTo != "reader" {
		t.Fatal("admitted user did not receive a code")
	}
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"mode":"verify"`) {
		t.Fatal("in-page code request did not switch to verification")
	}
	w = requestWithAccept("POST", "/login/verify", "application/json",
		url.Values{"code": {"bad-code"}, "csrf": {readerFlow.Value}}, readerFlow)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"mode":"verify"`) {
		t.Fatal("in-page verification error did not retain the verification step")
	}
	w = requestWithAccept("POST", "/login/verify", "application/json",
		url.Values{"code": {sentCode}, "csrf": {readerFlow.Value}}, readerFlow)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"next":"/admin/users?orgId=1"`) {
		t.Fatal("in-page verification did not provide the requested Grafana destination")
	}
	viewer := w.Result().Cookies()[1]
	if w := request("GET", "/api/user", nil, viewer); w.Body.String() != "onelog-reader:Editor:" {
		t.Fatal("editor received an incorrect proxy role")
	}
	if w := request("GET", admissionAPI, nil, viewer); w.Code != http.StatusForbidden {
		t.Fatalf("editor administrator console status %d", w.Code)
	}
	if w := change("remove", "reader", ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke user status %d", w.Code)
	}
	if w := request("GET", "/api/user", nil, viewer); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session status %d", w.Code)
	}
}

func TestGQuanRuntimeContract(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			To   []string
			Desc string
			URL  string
		}
		if json.NewDecoder(r.Body).Decode(&payload) != nil ||
			len(payload.To) != 1 || payload.To[0] != "owner" ||
			!strings.Contains(payload.Desc, "0421") || payload.URL != "https://onelog.example.com/login" {
			http.Error(w, "invalid payload", http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"data":{"status":"ok","results":[{"to":"owner","data":"ok"}]}}`)
	}))
	defer provider.Close()
	sender := gquanSender(provider.Client(), provider.URL, "sat_fixture", "https://onelog.example.com/login")
	if err := sender(context.Background(), "owner", "0421"); err != nil {
		t.Fatal(err)
	}
}
