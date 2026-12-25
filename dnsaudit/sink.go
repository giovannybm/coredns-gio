package dnsaudit

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	asyncQueueSize     = 4096
	httpBatchMaxEvents = 200
	httpBatchMaxBytes  = 256 * 1024
	httpFlushInterval  = time.Second
	httpSendTimeout    = 5 * time.Second
	shutdownDrainLimit = 2 * time.Second
	logErrorInterval   = 30 * time.Second
)

func validateLogOutput(dst string) error {
	if dst == "stdout" || dst == "off" || filepath.IsAbs(dst) {
		return nil
	}
	u, err := url.Parse(dst)
	if err != nil {
		return fmt.Errorf("log destination must be stdout, off, an absolute file path, syslog://host:port, or an http(s) URL")
	}
	switch u.Scheme {
	case "syslog":
		if u.Hostname() == "" || u.Port() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return fmt.Errorf("syslog log destination must have the form syslog://host:port")
		}
		return nil
	case "http", "https":
		if u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("HTTP log destination must be an http(s) URL without embedded credentials")
		}
		return nil
	default:
		return fmt.Errorf("log destination must be stdout, off, an absolute file path, syslog://host:port, or an http(s) URL")
	}
}

func openLogSink(dst string) (io.Writer, io.Closer, error) {
	switch {
	case dst == "stdout":
		return os.Stdout, nil, nil
	case dst == "off":
		return io.Discard, nil, nil
	case filepath.IsAbs(dst):
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err != nil {
			return nil, nil, err
		}
		return f, f, nil
	}
	u, err := url.Parse(dst)
	if err != nil {
		return nil, nil, err
	}
	switch u.Scheme {
	case "syslog":
		s, err := newSyslogSink(u.Host)
		if err != nil {
			return nil, nil, err
		}
		return s, s, nil
	case "http", "https":
		s := newHTTPSink(u, nil, httpFlushInterval)
		return s, s, nil
	default:
		return nil, nil, fmt.Errorf("unsupported log destination %q", dst)
	}
}

type asyncQueue struct {
	mu     sync.RWMutex
	closed bool
	ch     chan []byte
}

func newAsyncQueue(size int) asyncQueue {
	return asyncQueue{ch: make(chan []byte, size)}
}

func (q *asyncQueue) enqueue(p []byte) {
	cp := make([]byte, len(p))
	copy(cp, p)
	q.mu.RLock()
	if !q.closed {
		select {
		case q.ch <- cp:
		default:
			logDropped.Inc()
		}
	}
	q.mu.RUnlock()
}

func (q *asyncQueue) close() bool {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false
	}
	q.closed = true
	close(q.ch)
	q.mu.Unlock()
	return true
}

type rateLimitedErrorLogger struct {
	last time.Time
}

func (r *rateLimitedErrorLogger) warnf(format string, args ...any) {
	now := time.Now()
	if r.last.IsZero() || now.Sub(r.last) >= logErrorInterval {
		r.last = now
		logger.Warningf(format, args...)
	}
}

type syslogSink struct {
	asyncQueue
	conn     net.Conn
	hostname string
	done     chan struct{}
}

func newSyslogSink(addr string) (*syslogSink, error) {
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "coredns"
	}
	s := &syslogSink{
		asyncQueue: newAsyncQueue(asyncQueueSize),
		conn:       conn,
		hostname:   host,
		done:       make(chan struct{}),
	}
	go s.run()
	return s, nil
}

func (s *syslogSink) Write(p []byte) (int, error) {
	s.enqueue(p)
	return len(p), nil
}

func (s *syslogSink) run() {
	defer close(s.done)
	var errLog rateLimitedErrorLogger
	var buf bytes.Buffer
	for line := range s.ch {
		buf.Reset()
		// RFC3164 BSD syslog: PRI 134 = local0 (16)*8 + info (6).
		buf.WriteString("<134>")
		buf.WriteString(time.Now().Format(time.Stamp))
		buf.WriteByte(' ')
		buf.WriteString(s.hostname)
		buf.WriteString(" dnsaudit: ")
		buf.Write(bytes.TrimRight(line, "\r\n"))
		if _, err := s.conn.Write(buf.Bytes()); err != nil {
			logErrors.Inc()
			errLog.warnf("cannot send DNS audit syslog message: %v", err)
		}
	}
}

func (s *syslogSink) Close() error {
	if !s.close() {
		return nil
	}
	<-s.done
	return s.conn.Close()
}

type httpSink struct {
	asyncQueue
	endpoint      string
	client        *http.Client
	flushInterval time.Duration
	setTimeHeader bool
	setMsgHeader  bool
	setStreamHdr  bool
	done          chan struct{}
}

func newHTTPSink(u *url.URL, client *http.Client, flushInterval time.Duration) *httpSink {
	if client == nil {
		client = &http.Client{
			Timeout: httpSendTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        4,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     60 * time.Second,
			},
		}
	}
	if flushInterval <= 0 {
		flushInterval = httpFlushInterval
	}
	q := u.Query()
	s := &httpSink{
		asyncQueue:    newAsyncQueue(asyncQueueSize),
		endpoint:      u.String(),
		client:        client,
		flushInterval: flushInterval,
		setTimeHeader: !q.Has("_time_field"),
		setMsgHeader:  !q.Has("_msg_field"),
		setStreamHdr:  !q.Has("_stream_fields"),
		done:          make(chan struct{}),
	}
	go s.run()
	return s
}

func (s *httpSink) Write(p []byte) (int, error) {
	s.enqueue(p)
	return len(p), nil
}

func (s *httpSink) run() {
	defer close(s.done)
	var errLog rateLimitedErrorLogger
	var batch bytes.Buffer
	count := 0
	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()

	flush := func(timeout time.Duration) {
		if count == 0 {
			return
		}
		payload := batch.Bytes()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		err := s.send(ctx, payload)
		cancel()
		if err != nil {
			logErrors.Inc()
			errLog.warnf("cannot send DNS audit HTTP batch (%d events): %v", count, err)
		}
		batch.Reset()
		count = 0
	}

	for {
		select {
		case line, ok := <-s.ch:
			if !ok {
				flush(shutdownDrainLimit)
				return
			}
			batch.Write(line)
			if len(line) == 0 || line[len(line)-1] != '\n' {
				batch.WriteByte('\n')
			}
			count++
			if count >= httpBatchMaxEvents || batch.Len() >= httpBatchMaxBytes {
				flush(httpSendTimeout)
			}
		case <-ticker.C:
			flush(httpSendTimeout)
		}
	}
}

func (s *httpSink) send(ctx context.Context, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/stream+json")
	if s.setTimeHeader {
		req.Header.Set("VL-Time-Field", "ts")
	}
	if s.setMsgHeader {
		req.Header.Set("VL-Msg-Field", "qname")
	}
	if s.setStreamHdr {
		req.Header.Set("VL-Stream-Fields", "event,policy_source")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	return nil
}

func (s *httpSink) Close() error {
	if !s.close() {
		return nil
	}
	<-s.done
	s.client.CloseIdleConnections()
	return nil
}
