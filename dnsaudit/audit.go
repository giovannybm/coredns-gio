// Package dnsaudit blocks configured DNS names and emits structured query logs.
package dnsaudit

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/plugin/pkg/rcode"
	"github.com/miekg/dns"
	ot "github.com/opentracing/opentracing-go"
)

const name = "dnsaudit"

var logger = clog.NewWithPlugin(name)

type audit struct {
	Next          plugin.Handler
	policy        *policy
	out           io.Writer
	firstLogError sync.Once
}

type event struct {
	Event         string    `json:"event"`
	Time          time.Time `json:"ts"`
	QName         string    `json:"qname"`
	QType         string    `json:"qtype"`
	ClientIP      string    `json:"client_ip"`
	Decision      string    `json:"decision"`
	PolicyEnabled bool      `json:"policy_enabled"`
	PolicySource  string    `json:"policy_source,omitempty"`
	Rule          string    `json:"rule,omitempty"`
	Rcode         string    `json:"rcode"`
	DurationUS    int64     `json:"duration_us"`
	TraceID       string    `json:"trace_id,omitempty"`
}

func (a *audit) Name() string { return name }

func (a *audit) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	if len(r.Question) != 1 {
		return plugin.NextOrFailure(name, a.Next, ctx, w, r)
	}
	start := time.Now()
	q := r.Question[0]
	qname := dns.CanonicalName(q.Name)
	var clientIP string
	if remote := w.RemoteAddr(); remote != nil {
		clientIP, _, _ = net.SplitHostPort(remote.String())
	}
	e := event{
		Event: "dns_query", Time: start.UTC(), QName: qname, QType: dns.Type(q.Qtype).String(),
		ClientIP: clientIP, Decision: "passed", PolicyEnabled: a.policy.enabled.Load(),
	}
	if traceID := metadata.ValueFunc(ctx, "trace/traceid"); traceID != nil {
		e.TraceID = traceID()
	}

	if e.PolicyEnabled && r.Opcode == dns.OpcodeQuery && q.Qclass == dns.ClassINET {
		e.PolicySource, e.Rule = a.policy.match(qname)
	}
	blocked := e.PolicySource != "" && e.PolicySource != "allow"
	if e.PolicySource != "" {
		policyMatches.WithLabelValues(e.PolicySource).Inc()
	}
	if span := ot.SpanFromContext(ctx); span != nil {
		span.SetTag("dns.policy_enabled", e.PolicyEnabled)
		span.SetTag("dns.blocked", blocked)
		if e.PolicySource != "" {
			span.SetTag("dns.policy_source", e.PolicySource)
			span.SetTag("dns.policy_rule", e.Rule)
		}
		if blocked {
			span.SetTag("dns.block_rule", e.Rule)
		}
	}

	var status, responseCode int
	var err error
	if blocked {
		e.Decision = "blocked"
		blockedQueries.Inc()
		responseCode = dns.RcodeNameError
		m := new(dns.Msg).SetRcode(r, responseCode)
		m.RecursionAvailable = true
		err = w.WriteMsg(m)
		// The response already contains NXDOMAIN. A success status prevents
		// CoreDNS from trying to synthesize a second response on our behalf.
		status = dns.RcodeSuccess
	} else {
		rw := dnstest.NewRecorder(w)
		status, err = plugin.NextOrFailure(name, a.Next, ctx, rw, r)
		responseCode = status
		if rw.Msg != nil {
			responseCode = rw.Rcode
		}
	}
	e.Rcode = rcode.ToString(responseCode)
	e.DurationUS = time.Since(start).Microseconds()
	// One write per entry; encoding escapes hostile names and keeps one JSON line.
	if err := json.NewEncoder(a.out).Encode(e); err != nil {
		a.firstLogError.Do(func() { logger.Errorf("cannot write DNS audit log: %v", err) })
	}
	return status, err
}
