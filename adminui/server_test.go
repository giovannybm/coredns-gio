package adminui

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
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
