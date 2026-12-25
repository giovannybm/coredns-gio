package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func runHealthcheck(args []string) error {
	port := uint64(8080)
	if len(args) > 1 {
		return errors.New("usage: coredns healthcheck [port]")
	}
	if len(args) == 1 {
		p, err := strconv.ParseUint(args[0], 10, 16)
		if err != nil || p == 0 {
			return errors.New("healthcheck port must be between 1 and 65535")
		}
		port = p
	}
	return checkHealth(fmt.Sprintf("http://127.0.0.1:%d/health", port))
}

func checkHealth(endpoint string) error {
	client := &http.Client{
		Timeout: 3 * time.Second,
		// Do not use environment proxies or follow redirects: this tests CoreDNS itself.
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	r, err := client.Get(endpoint)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("CoreDNS health returned %s", r.Status)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 17))
	if err != nil {
		return err
	}
	if len(body) > 16 || strings.TrimSpace(string(body)) != "OK" {
		return errors.New("CoreDNS health did not return OK")
	}
	return nil
}
