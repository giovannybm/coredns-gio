package dnsaudit

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const maxListBytes = 32 << 20

type domains map[string]struct{}

type localRules struct{ allow, block domains }

type policy struct {
	enabled atomic.Bool
	local   atomic.Pointer[localRules]
	hagezi  atomic.Pointer[domains]
}

func (p *policy) match(qname string) (source, rule string) {
	if local := p.local.Load(); local != nil {
		if rule := local.allow.match(qname); rule != "" {
			return "allow", rule
		}
		if rule := local.block.match(qname); rule != "" {
			return "manual", rule
		}
	}
	if remote := p.hagezi.Load(); remote != nil {
		if rule := remote.match(qname); rule != "" {
			return "hagezi", rule
		}
	}
	return "", ""
}

func (d domains) match(qname string) string {
	if len(d) == 0 {
		return ""
	}
	for offset := 0; ; {
		if _, ok := d[qname[offset:]]; ok {
			return qname[offset:]
		}
		next, end := dns.NextLabel(qname, offset)
		if end {
			return ""
		}
		offset = next
	}
}

func (p *policy) reloadSwitch(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	// The status file is deliberately just a single boolean.
	data, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil {
		return err
	}
	var enabled bool
	switch strings.TrimSpace(string(data)) {
	case "true":
		enabled = true
	case "false":
	default:
		return fmt.Errorf("%s: expected true or false", path)
	}
	if len(data) == 65 {
		return fmt.Errorf("%s: status file is too large", path)
	}
	p.enabled.Store(enabled)
	if enabled {
		policyEnabled.Set(1)
	} else {
		policyEnabled.Set(0)
	}
	return nil
}

func (p *policy) reloadLocal(allowPath, blockPath string) error {
	allow, err := readRulesFile(allowPath)
	if err != nil {
		return err
	}
	block, err := readRulesFile(blockPath)
	if err != nil {
		return err
	}
	p.local.Store(&localRules{allow: allow, block: block})
	ruleCount.WithLabelValues("allow").Set(float64(len(allow)))
	ruleCount.WithLabelValues("manual").Set(float64(len(block)))
	return nil
}

func (p *policy) reloadHaGeZi(ctx context.Context, client *http.Client, source string) error {
	var rules domains
	var err error
	if strings.HasPrefix(source, "https://") {
		rules, err = downloadRules(ctx, client, source)
	} else {
		rules, err = readRulesFile(source)
	}
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return fmt.Errorf("HaGeZi list is empty; use hagezi off to disable the source")
	}
	p.hagezi.Store(&rules)
	ruleCount.WithLabelValues("hagezi").Set(float64(len(rules)))
	return nil
}

func newListClient(bootstrap string) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if bootstrap != "system" {
		dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, bootstrap)
		}}
	}
	transport := &http.Transport{DialContext: dialer.DialContext, IdleConnTimeout: 30 * time.Second}
	return &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 5 {
				return fmt.Errorf("refusing redirect outside HTTPS or too many redirects")
			}
			return nil
		},
	}
}

func downloadRules(ctx context.Context, client *http.Client, source string) (domains, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HaGeZi download: HTTP %d", res.StatusCode)
	}
	return parseRules(res.Body)
}

func readRulesFile(path string) (domains, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rules, err := parseRules(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rules, nil
}

// ValidateList checks a manual list using the same parser as the resolver.
func ValidateList(in io.Reader) error {
	_, err := parseRules(in)
	return err
}

func parseRules(in io.Reader) (domains, error) {
	rules := make(domains)
	limited := &io.LimitedReader{R: in, N: maxListBytes + 1}
	s := bufio.NewScanner(limited)
	for line := 1; s.Scan(); line++ {
		rule, _, _ := strings.Cut(s.Text(), "#")
		rule = strings.ToLower(strings.TrimSpace(rule))
		if rule == "" {
			continue
		}
		if !validRule(rule) {
			return nil, fmt.Errorf("line %d: invalid domain %q (use one ASCII DNS name per line)", line, rule)
		}
		rules[dns.Fqdn(rule)] = struct{}{}
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("list exceeds %d bytes", maxListBytes)
	}
	return rules, s.Err()
}

func validRule(s string) bool {
	if strings.HasPrefix(s, ".") {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	_, ok := dns.IsDomainName(s)
	return ok
}
