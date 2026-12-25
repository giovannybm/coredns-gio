package dnsaudit

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateLogOutput(t *testing.T) {
	valid := []string{
		"stdout",
		"off",
		"/var/log/coredns/queries.jsonl",
		"syslog://10.0.0.10:1514",
		"syslog://[2001:db8::10]:1514",
		"http://10.0.0.10:9428/insert/jsonline",
		"https://logs.example.test/insert/jsonline?_time_field=ts",
	}
	for _, dst := range valid {
		if err := validateLogOutput(dst); err != nil {
			t.Errorf("validateLogOutput(%q) returned unexpected error: %v", dst, err)
		}
	}

	invalid := []string{
		"",
		"relative/path.jsonl",
		"syslog://10.0.0.10",
		"syslog://user:pass@10.0.0.10:1514",
		"syslog://10.0.0.10:1514/extra",
		"http://user:pass@10.0.0.10:9428/insert/jsonline",
		"ftp://10.0.0.10/logs",
	}
	for _, dst := range invalid {
		if err := validateLogOutput(dst); err == nil {
			t.Errorf("validateLogOutput(%q) expected error, got nil", dst)
		}
	}
}

func TestSyslogSinkDeliversUDPJSON(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	s, err := newSyslogSink(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	payload := `{"event":"dns_query","qname":"example.org.","decision":"passed"}` + "\n"
	if _, err := s.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := string(buf[:n])
	if !strings.HasPrefix(got, "<134>") || !strings.Contains(got, " dnsaudit: ") || !strings.HasSuffix(got, strings.TrimSpace(payload)) {
		t.Fatalf("unexpected syslog datagram: %q", got)
	}
}

func TestHTTPSinkBatchesAndFlushesOnClose(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	var headers []http.Header

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		bodies = append(bodies, string(b))
		headers = append(headers, r.Header.Clone())
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL + "/insert/jsonline")
	if err != nil {
		t.Fatal(err)
	}
	s := newHTTPSink(u, srv.Client(), time.Hour)
	lines := []string{
		`{"event":"dns_query","qname":"a.example.test."}` + "\n",
		`{"event":"dns_query","qname":"b.example.test."}` + "\n",
	}
	for _, line := range lines {
		if _, err := s.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("expected 1 batched request, got %d", len(bodies))
	}
	if bodies[0] != strings.Join(lines, "") {
		t.Fatalf("unexpected batch body: %q", bodies[0])
	}
	h := headers[0]
	if h.Get("Content-Type") != "application/stream+json" ||
		h.Get("VL-Time-Field") != "ts" ||
		h.Get("VL-Msg-Field") != "qname" ||
		h.Get("VL-Stream-Fields") != "event,policy_source" {
		t.Fatalf("unexpected headers: %+v", h)
	}
}

func TestHTTPSinkRespectsQueryParamsOverDefaultHeaders(t *testing.T) {
	var gotHeader http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL + "/insert/jsonline?_time_field=custom_ts&_msg_field=custom_msg&_stream_fields=custom_stream")
	if err != nil {
		t.Fatal(err)
	}
	s := newHTTPSink(u, srv.Client(), time.Hour)
	_, _ = s.Write([]byte(`{"event":"dns_query"}` + "\n"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if gotHeader.Get("VL-Time-Field") != "" || gotHeader.Get("VL-Msg-Field") != "" || gotHeader.Get("VL-Stream-Fields") != "" {
		t.Fatalf("expected query params to suppress default VL headers, got: %+v", gotHeader)
	}
}
