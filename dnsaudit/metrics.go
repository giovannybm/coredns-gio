package dnsaudit

import "github.com/prometheus/client_golang/prometheus"

var (
	blockedQueries = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "coredns_dnsaudit_blocked_queries_total",
		Help: "Number of DNS queries blocked by a dnsaudit rule.",
	})
	policyMatches = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "coredns_dnsaudit_policy_matches_total",
		Help: "Number of DNS queries matching a policy rule by source.",
	}, []string{"source"})
	policyEnabled = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "coredns_dnsaudit_policy_enabled",
		Help: "Whether DNS blocking policy is enabled (1 enabled, 0 disabled).",
	})
	ruleCount = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "coredns_dnsaudit_rules",
		Help: "Number of active rules by source.",
	}, []string{"source"})
	reloads = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "coredns_dnsaudit_reloads_total",
		Help: "Number of policy reload checks by source and result.",
	}, []string{"source", "result"})
	lastReload = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "coredns_dnsaudit_last_reload_success_timestamp_seconds",
		Help: "Unix time of the last successful policy reload check.",
	}, []string{"source"})
	hageziIndexBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "coredns_dnsaudit_hagezi_index_bytes",
		Help: "Logical bytes of the active compact HaGeZi index, excluding Go allocation overhead.",
	})
	nextHaGeZiReload = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "coredns_dnsaudit_hagezi_next_reload_timestamp_seconds",
		Help: "Unix time of the next scheduled daily HaGeZi refresh; zero if not scheduled.",
	})
	logDropped = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "coredns_dnsaudit_log_dropped_total",
		Help: "Number of DNS audit log events dropped because the async output queue was full.",
	})
	logErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "coredns_dnsaudit_log_errors_total",
		Help: "Number of failed DNS audit log deliveries to a remote sink.",
	})
)

func init() {
	prometheus.MustRegister(blockedQueries, policyMatches, policyEnabled, ruleCount, reloads, lastReload, hageziIndexBytes, nextHaGeZiReload, logDropped, logErrors)
}
