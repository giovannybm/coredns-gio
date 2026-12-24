package dnsaudit

import (
	"context"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

func init() { plugin.Register(name, setup) }

type options struct {
	block, allow, enabledFile, hagezi, bootstrap, output string
	hageziCache                                          string
	localInterval, fetchInterval                         time.Duration
	daily                                                *dailySchedule
}

func setup(c *caddy.Controller) error {
	o, err := parseOptions(c)
	if err != nil {
		return plugin.Error(name, err)
	}
	p := &policy{}
	a := &audit{policy: p, out: os.Stdout}
	var file *os.File
	var stop context.CancelFunc
	var workers sync.WaitGroup
	client := newListClient(o.bootstrap)
	c.OnStartup(func() error {
		if o.enabledFile == "" {
			p.enabled.Store(true)
			policyEnabled.Set(1)
		} else if err := p.reloadSwitch(o.enabledFile); err != nil {
			return plugin.Error(name, err)
		}
		if err := p.reloadLocal(o.allow, o.block); err != nil {
			return plugin.Error(name, err)
		}
		if o.output != "stdout" {
			var err error
			file, err = os.OpenFile(o.output, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
			if err != nil {
				return plugin.Error(name, err)
			}
			a.out = file
		}
		ctx, cancel := context.WithCancel(context.Background())
		stop = cancel
		ruleCount.WithLabelValues("hagezi").Set(0)
		hageziIndexBytes.Set(0)
		nextHaGeZiReload.Set(0)
		if o.localInterval > 0 {
			switchState, localState := reloadMonitor{source: "switch"}, reloadMonitor{source: "local"}
			switchState.record(nil)
			localState.record(nil)
			workers.Go(func() {
				poll(ctx, o.localInterval, false, func() {
					// Keep the kill switch independent of local-list validation.
					switchState.record(p.reloadSwitch(o.enabledFile))
					localState.record(p.reloadLocal(o.allow, o.block))
				})
			})
		}
		if o.hagezi != "off" {
			interval := o.fetchInterval
			if filepath.IsAbs(o.hagezi) {
				interval = o.localInterval
			}
			workers.Go(func() {
				state := reloadMonitor{source: "hagezi"}
				cacheWrites := reloadMonitor{source: "hagezi_cache_write"}
				cacheCurrent := false
				if o.hageziCache != "off" {
					idx, err := loadIndexCache(o.hageziCache, o.hagezi)
					if err == nil {
						p.setHaGeZi(idx)
						cacheCurrent = true
						logger.Infof("loaded HaGeZi cache: %d domains", len(idx.offsets))
					} else if !os.IsNotExist(err) {
						logger.Warningf("ignoring invalid HaGeZi cache: %v", err)
					}
				}
				check := func() {
					before := p.hagezi.Load()
					err := p.reloadHaGeZi(ctx, client, o.hagezi)
					if ctx.Err() != nil {
						return
					}
					state.record(err)
					if err == nil && o.hageziCache != "off" {
						idx := p.hagezi.Load()
						if !cacheCurrent || idx != before {
							err := saveIndexCache(o.hageziCache, o.hagezi, idx)
							cacheCurrent = err == nil
							cacheWrites.record(err)
						}
					}
				}
				if o.daily != nil {
					o.daily.run(ctx, check)
				} else {
					poll(ctx, interval, true, check)
				}
			})
		}
		return nil
	})
	c.OnShutdown(func() error {
		if stop != nil {
			stop()
			workers.Wait()
		}
		client.CloseIdleConnections()
		if file != nil {
			return file.Close()
		}
		return nil
	})
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		a.Next = next
		return a
	})
	return nil
}

func parseOptions(c *caddy.Controller) (options, error) {
	o := options{output: "stdout", hagezi: "off", hageziCache: "off", bootstrap: "1.1.1.1:53"}
	at, zone := "off", "UTC"
	if !c.Next() {
		return o, c.ArgErr()
	}
	args := c.RemainingArgs()
	switch len(args) {
	case 0:
		o.localInterval, o.fetchInterval = 5*time.Second, 8*time.Hour
		seen := map[string]bool{}
		for c.NextBlock() {
			key, args := c.Val(), c.RemainingArgs()
			if len(args) != 1 || seen[key] {
				return o, c.Errf("%s needs one value and may appear only once", key)
			}
			seen[key] = true
			val := args[0]
			switch key {
			case "allow":
				o.allow = val
			case "block":
				o.block = val
			case "enabled_file":
				o.enabledFile = val
			case "hagezi":
				o.hagezi = val
			case "hagezi_cache":
				o.hageziCache = val
			case "hagezi_at":
				at = val
			case "hagezi_timezone":
				zone = val
			case "bootstrap_dns":
				o.bootstrap = val
			case "log":
				o.output = val
			case "local_reload", "hagezi_reload":
				d, err := time.ParseDuration(val)
				if err != nil || (key == "local_reload" && d < time.Second) || (key == "hagezi_reload" && d < time.Minute) {
					return o, c.Errf("invalid %s interval %q (min 1s local, 1m HaGeZi HTTPS)", key, val)
				}
				if key == "local_reload" {
					o.localInterval = d
				} else {
					o.fetchInterval = d
				}
			default:
				return o, c.Errf("unknown option %q", key)
			}
		}
		if !filepath.IsAbs(o.allow) || !filepath.IsAbs(o.block) || !filepath.IsAbs(o.enabledFile) {
			return o, c.Err("allow, block and enabled_file require absolute paths")
		}
	case 1, 2: // Keep existing Corefiles working with the static-list syntax.
		o.block = args[0]
		if len(args) == 2 {
			o.output = args[1]
		}
		if c.NextBlock() {
			return o, c.ArgErr()
		}
	default:
		return o, c.ArgErr()
	}
	if c.Next() {
		return o, c.Err("only one dnsaudit directive is supported per server block")
	}
	if o.output != "stdout" && !filepath.IsAbs(o.output) {
		return o, c.Err("log destination must be stdout or an absolute file path")
	}
	if o.hagezi != "off" && !filepath.IsAbs(o.hagezi) {
		u, err := url.Parse(o.hagezi)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return o, c.Err("hagezi source must be an HTTPS URL, an absolute file path, or off")
		}
	}
	if o.bootstrap != "system" {
		if addr, err := netip.ParseAddrPort(o.bootstrap); err != nil || addr.Port() == 0 {
			return o, c.Err("bootstrap_dns must be system or an IP:port")
		}
	}
	if o.hageziCache != "off" {
		if !filepath.IsAbs(o.hageziCache) {
			return o, c.Err("hagezi_cache must be an absolute path or off")
		}
		for _, path := range []string{o.allow, o.block, o.enabledFile, o.hagezi, o.output, c.File()} {
			if abs, err := filepath.Abs(path); err == nil && abs == filepath.Clean(o.hageziCache) {
				return o, c.Err("hagezi_cache must not overwrite a configuration, list or log file")
			}
		}
	}
	daily, err := parseDaily(at, zone)
	if err != nil {
		return o, c.Err(err.Error())
	}
	if daily != nil && (o.hagezi == "off" || filepath.IsAbs(o.hagezi)) {
		return o, c.Err("hagezi_at requires an HTTPS hagezi source")
	}
	o.daily = daily
	return o, nil
}

func poll(ctx context.Context, interval time.Duration, first bool, check func()) {
	if first && ctx.Err() == nil {
		check()
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if ctx.Err() == nil {
				check()
			}
		}
	}
}

type reloadMonitor struct{ source, previousError string }

func (m *reloadMonitor) record(err error) {
	if err == nil {
		reloads.WithLabelValues(m.source, "success").Inc()
		lastReload.WithLabelValues(m.source).SetToCurrentTime()
		if m.previousError != "" {
			logger.Infof("reloaded %s policy successfully", m.source)
		}
		m.previousError = ""
		return
	}
	reloads.WithLabelValues(m.source, "error").Inc()
	message := strings.TrimSpace(err.Error())
	if message != m.previousError {
		logger.Warningf("cannot reload %s policy; preserving last valid state: %s", m.source, message)
	}
	m.previousError = message
}
