package dnsaudit

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPrecedenceAndInvalidLocalReload(t *testing.T) {
	dir := t.TempDir()
	allow, block, enabled := filepath.Join(dir, "allow.txt"), filepath.Join(dir, "block.txt"), filepath.Join(dir, "enabled.txt")
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(allow, "allow.example.test\n")
	write(block, "manual.example.test\n")
	p := &policy{}
	remote, err := buildDomainIndex(strings.NewReader("example.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	p.hagezi.Store(remote)
	if err := p.reloadLocal(allow, block); err != nil {
		t.Fatal(err)
	}
	for query, expected := range map[string]string{
		"sub.allow.example.test.": "allow", "sub.manual.example.test.": "manual", "other.example.test.": "hagezi", "other.test.": "",
	} {
		if got, _ := p.match(query); got != expected {
			t.Errorf("match(%q) = %q; want %q", query, got, expected)
		}
	}
	write(allow, "")
	write(block, "*.invalid.test")
	if err := p.reloadLocal(allow, block); err == nil {
		t.Fatal("accepted invalid local rules")
	}
	if got, _ := p.match("sub.allow.example.test."); got != "allow" {
		t.Errorf("lost prior allow rules after invalid reload: %q", got)
	}
	write(enabled, "true\n")
	if err := p.reloadSwitch(enabled); err != nil || !p.enabled.Load() {
		t.Fatalf("could not enable policy: %v", err)
	}
	write(enabled, "false\n")
	if err := p.reloadSwitch(enabled); err != nil || p.enabled.Load() {
		t.Fatalf("could not disable policy independently of invalid lists: %v", err)
	}
	write(enabled, "invalid")
	if err := p.reloadSwitch(enabled); err == nil || p.enabled.Load() {
		t.Fatal("invalid switch file changed the previous state")
	}
}

func TestHaGeZiRefreshRetainsLastValidList(t *testing.T) {
	var version atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch version.Load() {
		case 0:
			fmt.Fprintln(w, "# plain domains\nfirst.test")
		case 1:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case 2:
			fmt.Fprintln(w, "# successful HTTP but empty list")
		default:
			fmt.Fprintln(w, "second.test")
		}
	}))
	defer srv.Close()
	p := &policy{}
	for i := int32(0); i < 4; i++ {
		version.Store(i)
		err := p.reloadHaGeZi(context.Background(), srv.Client(), srv.URL)
		if (err != nil) != (i == 1 || i == 2) {
			t.Fatalf("step %d: unexpected error result: %v", i, err)
		}
		want := "first.test."
		if i == 3 {
			want = "second.test."
		}
		if rules := p.hagezi.Load(); rules == nil || len(rules.offsets) != 1 || rules.match(want) != want {
			t.Fatalf("step %d: expected last good list with %s, got %v", i, want, rules)
		}
	}
}
