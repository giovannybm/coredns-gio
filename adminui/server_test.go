package adminui

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/time/rate"
)

func TestEditorSecurityAndSave(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{"allow.txt": "# old\n", "block.txt": "", "enabled.txt": "true\n", "Corefile": "unchanged"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	hash, err := bcrypt.GenerateFromPassword([]byte("a-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	e := &editor{root: root, host: "admin.example.test", origin: "https://admin.example.test", user: "admin", hash: hash, attempts: rate.NewLimiter(rate.Inf, 1)}
	request := func(method, path, origin string, form url.Values, password string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://"+e.host+path, strings.NewReader(form.Encode()))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if password != "" {
			r.SetBasicAuth("admin", password)
		}
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		return w
	}
	get := func(path, password string, want int) {
		t.Helper()
		if r := request(http.MethodGet, path, "", nil, password); r.Code != want {
			t.Errorf("GET %s = %d; want %d", path, r.Code, want)
		}
	}
	get("/", "", 401)
	get("/", "wrong", 401)
	get("/", "a-test-password", 200)
	get("/?file=Corefile", "a-test-password", 404)
	post := func(name, content, snapshot, origin string, want int) {
		t.Helper()
		form := url.Values{"file": {name}, "content": {content}, "revision": {revision([]byte(snapshot))}}
		if r := request(http.MethodPost, "/save", origin, form, "a-test-password"); r.Code != want {
			t.Errorf("POST %s = %d; want %d; %s", name, r.Code, want, r.Body.String())
		}
	}
	post("allow.txt", "allowed.test\n", "# old\n", "https://other.example.test", 403)
	post("allow.txt", "*.invalid.test", "# old\n", e.origin, 400)
	post("../Corefile", "overwrite", "unchanged", e.origin, 404)
	post("allow.txt", "allowed.test\n", "# old\n", e.origin, 303)
	post("allow.txt", "new.test\n", "# old\n", e.origin, 409)
	post("enabled.txt", "false", "true\n", e.origin, 303)
	for name, want := range map[string]string{"allow.txt": "allowed.test\n", "enabled.txt": "false\n", "Corefile": "unchanged"} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != want {
			t.Errorf("%s = %q (%v); want %q", name, data, err, want)
		}
	}
}

func TestHTTPBackendRequiresTrustedProxy(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "enabled.txt"), []byte("true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	e := &editor{root: root, host: "admin.example.test", origin: "https://admin.example.test",
		proxyIP: netip.MustParseAddr("192.0.2.20"), proxyToken: strings.Repeat("a", 64)}
	for _, tc := range []struct {
		name, peer, proto, token, origin string
		duplicate                        bool
		status                           int
	}{
		{"wrong source", "192.0.2.21:1234", "https", e.proxyToken, e.origin, false, 403},
		{"wrong token", "192.0.2.20:1234", "https", "wrong", e.origin, false, 403},
		{"insecure frontend", "192.0.2.20:1234", "http", e.proxyToken, e.origin, false, 403},
		{"duplicate header", "192.0.2.20:1234", "https", e.proxyToken, e.origin, true, 403},
		{"cross origin", "192.0.2.20:1234", "https", e.proxyToken, "https://other.example.test", false, 403},
		{"trusted proxy", "[::ffff:192.0.2.20]:1234", "https", e.proxyToken, e.origin, false, 303},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"file": {"enabled.txt"}, "content": {"false"}, "revision": {revision([]byte("true\n"))}}
			r := httptest.NewRequest(http.MethodPost, "http://"+e.host+"/save", strings.NewReader(form.Encode()))
			r.RemoteAddr = tc.peer
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-Forwarded-For", "192.0.2.20") // Must not substitute for the transport peer.
			r.Header.Set("X-Forwarded-Proto", tc.proto)
			r.Header.Set(proxyTokenHeader, tc.token)
			if tc.duplicate {
				r.Header.Add(proxyTokenHeader, tc.token)
			}
			w := httptest.NewRecorder()
			e.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Errorf("status = %d; want %d; %s", w.Code, tc.status, w.Body.String())
			}
		})
	}
	if data, err := e.read("enabled.txt"); err != nil || string(data) != "false\n" {
		t.Fatalf("configured proxy did not persist the update: %q (%v)", data, err)
	}
}

func TestRouterOSModeAcceptsOnlyRouterWithPassword(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "enabled.txt"), []byte("true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	hash, err := bcrypt.GenerateFromPassword([]byte("router-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMIN_TRUSTED_PROXY_IP", "192.0.2.1")
	t.Setenv("ADMIN_PROXY_TOKEN_FILE", "")
	e := &editor{root: root, host: "admin.example.test", origin: "https://admin.example.test", routerOS: true,
		user: "admin", hash: hash, attempts: rate.NewLimiter(rate.Inf, 1)}
	if err := e.configureProxyHTTP(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		peer, password string
		status         int
	}{
		{"192.0.2.2:1234", "router-test-password", http.StatusForbidden},
		{"192.0.2.1:1234", "", http.StatusUnauthorized},
		{"192.0.2.1:1234", "wrong", http.StatusUnauthorized},
		{"192.0.2.1:1234", "router-test-password", http.StatusOK},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://"+e.host+"/", nil)
		r.RemoteAddr = tc.peer
		if tc.password != "" {
			r.SetBasicAuth("admin", tc.password)
		}
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("peer %s: status = %d, want %d", tc.peer, w.Code, tc.status)
		}
	}
}

func TestRouterOSModeRejectsDelegatedAuth(t *testing.T) {
	t.Setenv("ADMIN_ORIGIN", "https://admin.example.test")
	t.Setenv("ADMIN_TRANSPORT", "routeros-http")
	t.Setenv("ADMIN_TRUSTED_PROXY_IP", "192.0.2.1")
	t.Setenv("ADMIN_AUTH", "oidc-proxy")
	if err := Run(); err == nil || !strings.Contains(err.Error(), "requires ADMIN_AUTH=password") {
		t.Fatalf("expected auth configuration error, got %v", err)
	}
}

func TestProxyModeRejectsSpoofedHeaders(t *testing.T) {
	e := &editor{}
	r := httptest.NewRequest(http.MethodGet, "https://admin.example.test/", nil)
	r.Header.Set("X-Forwarded-User", "administrator")
	w := httptest.NewRecorder()
	if e.authorized(w, r) || w.Code != http.StatusForbidden {
		t.Fatal("accepted an identity header without a verified proxy certificate")
	}
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
	if !e.authorized(httptest.NewRecorder(), r) {
		t.Fatal("rejected a verified proxy connection")
	}
}
