// Command frontdoor runs the S4 spike's front door, or with -echo the echo
// upstream that the VM checks use to see what the front door forwards.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"spike/frontdoor/frontdoor"
)

func main() {
	cfgPath := flag.String("config", "/etc/s08/frontdoor.json", "configuration file")
	listen := flag.String("listen", "127.0.0.1:8090", "loopback address to listen on")
	echo := flag.Bool("echo", false, "serve the echo upstream instead of the front door")
	flag.Parse()
	if err := run(*cfgPath, *listen, *echo); err != nil {
		fmt.Fprintln(os.Stderr, "frontdoor:", err)
		os.Exit(1)
	}
}

func run(cfgPath, listen string, echo bool) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s is not a loopback address", listen)
	}
	var h http.Handler
	if echo {
		h = frontdoor.Echo()
	} else {
		cfg, err := frontdoor.LoadConfig(cfgPath)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(cfg.AuditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		defer f.Close()
		checker := &frontdoor.DashboardChecker{Upstream: cfg.DashboardUpstream, Host: cfg.DashboardHost,
			Client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}}
		h = frontdoor.New(cfg, frontdoor.NewStore(nil), frontdoor.NewAudit(f, nil), checker, nil, log.Printf)
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    frontdoor.MaxHeaderBytes,
	}
	log.Printf("listening on %s (echo=%v)", listen, echo)
	return srv.ListenAndServe()
}
