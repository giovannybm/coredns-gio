package main

import (
	"fmt"
	"log"
	"os"

	"coredns-gio/adminui"
	_ "coredns-gio/dnsaudit"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/coremain"
	_ "github.com/coredns/coredns/plugin/cache"
	_ "github.com/coredns/coredns/plugin/errors"
	_ "github.com/coredns/coredns/plugin/forward"
	_ "github.com/coredns/coredns/plugin/health"
	_ "github.com/coredns/coredns/plugin/hosts"
	_ "github.com/coredns/coredns/plugin/log"
	_ "github.com/coredns/coredns/plugin/loop"
	_ "github.com/coredns/coredns/plugin/metadata"
	_ "github.com/coredns/coredns/plugin/metrics"
	_ "github.com/coredns/coredns/plugin/reload"
	_ "github.com/coredns/coredns/plugin/template"
	_ "github.com/coredns/coredns/plugin/trace"
	_ "github.com/giantswarm/coredns-warnlist-plugin"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		if len(os.Args) != 2 {
			log.Fatal("usage: coredns admin")
		}
		log.Fatal(adminui.Run())
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if err := runHealthcheck(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		fmt.Println("OK")
		return
	}
	// Warnlist must run inside metrics and before both policy and cache so
	// it can observe even blocked or cached queries without deciding the reply.
	if err := dnsserver.SetDirectives([]string{
		"metadata", "reload", "trace", "health", "prometheus", "errors", "log", "warnlist", "dnsaudit",
		"cache", "template", "hosts", "loop", "forward",
	}); err != nil {
		log.Fatal(err)
	}
	coremain.Run()
}
