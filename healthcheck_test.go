package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthcheck(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		fail   bool
	}{
		{"healthy", http.StatusOK, "OK\n", false},
		{"unavailable", http.StatusServiceUnavailable, "unavailable", true},
		{"wrong body", http.StatusOK, "wrong service", true},
		{"redirect", http.StatusFound, "redirect", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/health" {
					http.NotFound(w, r)
					return
				}
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/healthy")
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			_, port, err := net.SplitHostPort(s.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			if err := runHealthcheck([]string{port}); (err != nil) != tc.fail {
				t.Errorf("healthcheck failure = %v, err = %v", tc.fail, err)
			}
		})
	}
}

func TestHealthcheckRejectsInvalidPort(t *testing.T) {
	for _, args := range [][]string{{"0"}, {"65536"}, {"http://example.test"}, {"8080", "1234"}} {
		if err := runHealthcheck(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
