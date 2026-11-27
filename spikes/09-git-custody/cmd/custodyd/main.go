// Command custodyd is spike 09 (S5 in docs/plan/plan-paperclip.md): a
// stand-in for wsm's git custody under Paperclip.
//
//	custodyd serve [-config /etc/s09/custody.json]
//	custodyd keys [-socket /run/s09/admin.sock] <project>
//	custodyd update [-socket /run/s09/admin.sock] <project>
//	custodyd admin [-socket /run/s09/admin.sock] list | approve <id> | changes <id> <comment>
//	custodyd audit-verify <file>
//
// serve listens on three places: the MCP endpoint for sandboxes (TCP on
// wsm0), the code socket for the tenant API, and the admin socket for the
// owner (root). It runs as the user wsm on a disposable VM only, because
// in P5 this code lives in wsm. See FINDINGS.md.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"spike/custody/custody"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "keys":
		err = keys(os.Args[2:])
	case "update":
		err = update(os.Args[2:])
	case "admin":
		err = admin(os.Args[2:])
	case "audit-verify":
		err = auditVerify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "custodyd:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: custodyd serve|keys|update|admin|audit-verify ...")
	os.Exit(2)
}

// Config is /etc/s09/custody.json.
type Config struct {
	StateDir        string                           `json:"state_dir"`
	AuditPath       string                           `json:"audit_path"`
	MCPListen       string                           `json:"mcp_listen"`
	CodeSocket      string                           `json:"code_socket"`
	AdminSocket     string                           `json:"admin_socket"`
	CodePeers       []uint32                         `json:"code_peers"`
	WsmDB           string                           `json:"wsm_db"`
	SQLite3         string                           `json:"sqlite3"`
	PodmanSocketDir string                           `json:"podman_socket_dir"`
	Git             string                           `json:"git"`
	MaxBundle       int64                            `json:"max_bundle"`
	Projects        map[string]custody.ProjectConfig `json:"projects"`
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	host, _, err := net.SplitHostPort(c.MCPListen)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return nil, fmt.Errorf("mcp_listen %q must be one IPv4 address and port, never a wildcard", c.MCPListen)
	}
	if len(c.CodePeers) == 0 || c.CodeSocket == "" || c.AdminSocket == "" || len(c.Projects) == 0 {
		return nil, errors.New("config needs code_socket, code_peers, admin_socket and projects")
	}
	return &c, nil
}

func listenUnix(path string, mode os.FileMode) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/s09/custody.json", "config file")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "", 0)
	audit, err := custody.OpenAudit(cfg.AuditPath)
	if err != nil {
		return err
	}
	defer audit.Close()
	limits := custody.DefaultLimits
	if cfg.MaxBundle > 0 {
		limits.MaxBundle = cfg.MaxBundle
	}
	g := &custody.Git{Bin: cfg.Git, Home: cfg.StateDir, Protocols: "ssh", Timeout: 10 * time.Minute}
	svc, err := custody.NewService(cfg.StateDir, cfg.Projects, g, custody.PodmanSource{SocketDir: cfg.PodmanSocketDir}, audit, limits, logger)
	if err != nil {
		return err
	}
	peers := map[uint32]bool{}
	for _, u := range cfg.CodePeers {
		peers[u] = true
	}
	mcpLn, err := net.Listen("tcp4", cfg.MCPListen)
	if err != nil {
		return err
	}
	codeLn, err := listenUnix(cfg.CodeSocket, 0o666)
	if err != nil {
		return err
	}
	adminLn, err := listenUnix(cfg.AdminSocket, 0o600)
	if err != nil {
		return err
	}
	servers := []*http.Server{
		// push_request runs synchronously for up to 5 minutes.
		{Handler: &custody.MCP{Tokens: custody.SQLiteLookup{Bin: cfg.SQLite3, DB: cfg.WsmDB}, Service: svc, Audit: audit},
			ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 7 * time.Minute, IdleTimeout: time.Minute},
		{Handler: &custody.CodeHandler{Service: svc, Audit: audit, Allowed: peers}, ConnContext: custody.WithPeer, ReadHeaderTimeout: 10 * time.Second},
		{Handler: &custody.AdminHandler{Service: svc}, ConnContext: custody.WithPeer, ReadHeaderTimeout: 10 * time.Second},
	}
	listeners := []net.Listener{mcpLn, codeLn, adminLn}
	errc := make(chan error, len(servers))
	for i := range servers {
		go func(s *http.Server, ln net.Listener) { errc <- s.Serve(ln) }(servers[i], listeners[i])
	}
	logger.Printf("custodyd: mcp on %s, code socket %s, admin socket %s, %d project(s)", cfg.MCPListen, cfg.CodeSocket, cfg.AdminSocket, len(cfg.Projects))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err = <-errc:
	case <-sig:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(ctx)
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

func adminClient(socket string) *http.Client {
	return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}
}

func adminDo(socket, method, path string, body io.Reader) error {
	req, err := http.NewRequest(method, "http://custody"+path, body)
	if err != nil {
		return err
	}
	resp, err := adminClient(socket).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	os.Stdout.Write(data)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: status %d", method, path, resp.StatusCode)
	}
	return nil
}

func keys(args []string) error {
	fs := flag.NewFlagSet("keys", flag.ExitOnError)
	socket := fs.String("socket", "/run/s09/admin.sock", "admin socket")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: custodyd keys <project>")
	}
	return adminDo(*socket, http.MethodGet, "/keys?project="+fs.Arg(0), nil)
}

func update(args []string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	socket := fs.String("socket", "/run/s09/admin.sock", "admin socket")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: custodyd update <project>")
	}
	return adminDo(*socket, http.MethodPost, "/update?project="+fs.Arg(0), nil)
}

func admin(args []string) error {
	fs := flag.NewFlagSet("admin", flag.ExitOnError)
	socket := fs.String("socket", "/run/s09/admin.sock", "admin socket")
	fs.Parse(args)
	a := fs.Args()
	switch {
	case len(a) == 1 && a[0] == "list":
		return adminDo(*socket, http.MethodGet, "/requests", nil)
	case len(a) == 2 && a[0] == "approve":
		return adminDo(*socket, http.MethodPost, "/requests/"+a[1]+"/approve", nil)
	case len(a) == 3 && a[0] == "changes":
		b, _ := json.Marshal(map[string]string{"comment": a[2]})
		return adminDo(*socket, http.MethodPost, "/requests/"+a[1]+"/changes", bytes.NewReader(b))
	}
	return errors.New("usage: custodyd admin list | approve <id> | changes <id> <comment>")
}

func auditVerify(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: custodyd audit-verify <file>")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	last, n, err := custody.VerifyAudit(f)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %d lines, last %s\n", n, strings.TrimSpace(last))
	return nil
}
