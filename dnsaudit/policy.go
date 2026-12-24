package dnsaudit

import (
	"bufio"
	"bytes"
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
	hagezi  atomic.Pointer[domainIndex]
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
	var idx *domainIndex
	var err error
	if strings.HasPrefix(source, "https://") {
		idx, err = downloadIndex(ctx, client, source)
	} else {
		var f *os.File
		f, err = os.Open(source)
		if err == nil {
			defer f.Close()
			idx, err = buildDomainIndex(f)
		}
	}
	if err != nil {
		return err
	}
	if !idx.same(p.hagezi.Load()) {
		p.setHaGeZi(idx)
	}
	return nil
}

func (p *policy) setHaGeZi(idx *domainIndex) {
	p.hagezi.Store(idx)
	ruleCount.WithLabelValues("hagezi").Set(float64(len(idx.offsets)))
	hageziIndexBytes.Set(float64(idx.size()))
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

func downloadIndex(ctx context.Context, client *http.Client, source string) (*domainIndex, error) {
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
	return buildDomainIndex(res.Body)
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
	if err := scanRules(in, func(rule []byte) error {
		rules[dns.Fqdn(string(rule))] = struct{}{}
		return nil
	}); err != nil {
		return nil, err
	}
	return rules, nil
}

// add receives a slice of the scanner buffer; callers must copy anything retained.
func scanRules(in io.Reader, add func([]byte) error) error {
	limited := &io.LimitedReader{R: in, N: maxListBytes + 1}
	s := bufio.NewScanner(limited)
	for line := 1; s.Scan(); line++ {
		rule := s.Bytes()
		if comment := bytes.IndexByte(rule, '#'); comment >= 0 {
			rule = rule[:comment]
		}
		rule = bytes.TrimSpace(rule)
		if len(rule) == 0 {
			continue
		}
		for i, c := range rule {
			if c >= 'A' && c <= 'Z' {
				rule[i] = c + ('a' - 'A')
			}
		}
		if !validRule(string(rule)) {
			return fmt.Errorf("line %d: invalid domain %q (use one ASCII DNS name per line)", line, rule)
		}
		if err := add(rule); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
	}
	if limited.N == 0 {
		return fmt.Errorf("list exceeds %d bytes", maxListBytes)
	}
	return s.Err()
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
