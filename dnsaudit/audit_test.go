package dnsaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

func TestMatch(t *testing.T) {
	rules, err := parseRules(strings.NewReader(" # comentario\r\nEXAMPLE.test # inline\nsub.example.test.\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"EXAMPLE.test":          "example.test.",
		"lab.example.test.":     "example.test.",
		"lab.sub.example.test.": "sub.example.test.",
		"notexample.test.":      "",
		"example.test.other.":   "",
		`lab\.example.test.`:    "",
		`lab\.x.example.test.`:  "example.test.",
		".":                     "",
	} {
		if got := rules.match(dns.CanonicalName(name)); got != want {
			t.Errorf("match(%q) = %q; want %q", name, got, want)
		}
	}
}

func TestRejectMalformedRules(t *testing.T) {
	for _, input := range []string{".", "*.test", "double..test", "https://example.test", "0.0.0.0 example.test", "unicodeñ.test"} {
		if _, err := parseRules(strings.NewReader("# comment\n" + input)); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("parseRules(%q): expected error on line 2, got %v", input, err)
		}
	}
}

func TestAuditLogDistinguishesBlockedFromUpstreamNXDomain(t *testing.T) {
	ctx := metadata.ContextWithMetadata(context.Background())
	metadata.SetValueFunc(ctx, "trace/traceid", func() string { return "trace-test" })
	for _, tc := range []struct {
		qname, decision, rule, source string
		enabled, writesUpstream       bool
		ctx                           context.Context
		trace                         string
	}{
		{"Ad.Blocked.Test.", "blocked", "blocked.test.", "manual", true, false, ctx, "trace-test"},
		{"not-found.test.", "passed", "", "", true, true, context.Background(), ""},
		{"ok.blocked.test.", "passed", "ok.blocked.test.", "allow", true, true, ctx, "trace-test"},
		{"off.blocked.test.", "passed", "", "", false, true, ctx, "trace-test"},
	} {
		t.Run(tc.qname, func(t *testing.T) {
			var buf bytes.Buffer
			forwarded := false
			p := &policy{}
			p.enabled.Store(tc.enabled)
			p.local.Store(&localRules{block: domains{"blocked.test.": {}}, allow: domains{"ok.blocked.test.": {}}})
			a := &audit{out: &buf, policy: p,
				Next: plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, req *dns.Msg) (int, error) {
					forwarded = true
					return dns.RcodeSuccess, w.WriteMsg(new(dns.Msg).SetRcode(req, dns.RcodeNameError))
				}),
			}
			rw := &replyWriter{}
			msg := new(dns.Msg).SetQuestion(tc.qname, dns.TypeAAAA)
			status, err := a.ServeDNS(tc.ctx, rw, msg)
			if err != nil || status != dns.RcodeSuccess || rw.writes != 1 || rw.rcode != dns.RcodeNameError || forwarded != tc.writesUpstream {
				t.Fatalf("unexpected reply: status=%d err=%v writer=%+v forwarded=%v", status, err, rw, forwarded)
			}
			var entry event
			if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
				t.Fatal(err)
			}
			if entry.Event != "dns_query" || entry.QName != dns.CanonicalName(tc.qname) || entry.QType != "AAAA" ||
				entry.Decision != tc.decision || entry.Rule != tc.rule || entry.PolicySource != tc.source || entry.PolicyEnabled != tc.enabled ||
				entry.Rcode != "NXDOMAIN" || entry.ClientIP != "2001:db8::10" || entry.TraceID != tc.trace {
				t.Errorf("unexpected event: %+v", entry)
			}
		})
	}
}

type replyWriter struct {
	test.ResponseWriter
	writes int
	rcode  int
}

func (w *replyWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: 53531}
}

func (w *replyWriter) WriteMsg(msg *dns.Msg) error {
	w.writes++
	w.rcode = msg.Rcode
	return nil
}
