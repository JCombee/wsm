package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/JCombee/wsm/internal/adminmcp"
	"github.com/JCombee/wsm/internal/api"
	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/auth"
	"github.com/JCombee/wsm/internal/broker"
	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/custody"
	"github.com/JCombee/wsm/internal/dashboard"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/frontdoor"
	"github.com/JCombee/wsm/internal/gitmgr"
	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/mcp"
	"github.com/JCombee/wsm/internal/netpolicy"
	"github.com/JCombee/wsm/internal/podman"
	"github.com/JCombee/wsm/internal/preview"
	"github.com/JCombee/wsm/internal/projectconfig"
	"github.com/JCombee/wsm/internal/sandbox"
	"github.com/JCombee/wsm/internal/sdsocket"
	"github.com/JCombee/wsm/internal/secret"
	"github.com/JCombee/wsm/internal/tenant"
	"github.com/JCombee/wsm/web"
)

// serveConfig is what "wsm serve" runs with, parsed and checked by
// parseServeFlags.
type serveConfig struct {
	db, socket, helperSocket, keyFile, helperDir string
	dashHost, dashAddr                           string
	previewDomain, previewAddr                   string
	boardDomain, boardAddr                       string
	hookDomain, hookAddr                         string
	adminHost, adminAddr                         string
}

// parseServeFlags parses and checks the flags of "wsm serve". wsm doctor
// runs the same function on WSM_SERVE_FLAGS from wsm.env, so both agree on
// what a valid configuration is. Errors are usage errors.
func parseServeFlags(args []string) (serveConfig, error) {
	var c serveConfig
	fs := newFlags("serve")
	fs.StringVar(&c.db, "db", defaultDB, "path to the manager database")
	fs.StringVar(&c.socket, "socket", api.DefaultSocket, "API socket, unless systemd passes one")
	fs.StringVar(&c.helperSocket, "helper-socket", helper.DefaultSocket, "wsm-helper socket")
	fs.StringVar(&c.keyFile, "secret-key", secret.DefaultKeyFile, "key file that seals deploy keys; created on first start")
	fs.StringVar(&c.dashHost, "dashboard-host", "", "host name of the dashboard, e.g. dash.example.com; empty: no dashboard")
	fs.StringVar(&c.dashAddr, "dashboard-addr", "127.0.0.1:8080", "loopback address the dashboard listens on, behind a TLS proxy")
	fs.StringVar(&c.previewDomain, "preview-domain", "", "domain of preview hosts, e.g. preview.example.net; empty: no previews")
	fs.StringVar(&c.previewAddr, "preview-addr", "127.0.0.1:8081", "loopback address the preview proxy listens on, behind a TLS proxy")
	fs.StringVar(&c.boardDomain, "board-domain", "", "domain of control-room boards, e.g. board.example.org; empty: no boards")
	fs.StringVar(&c.boardAddr, "board-addr", "127.0.0.1:8082", "loopback address the board proxy listens on, behind a TLS proxy")
	fs.StringVar(&c.hookDomain, "hook-domain", "", "domain of control-room webhooks, e.g. hooks.example.org; empty: no webhooks")
	fs.StringVar(&c.hookAddr, "hook-addr", "127.0.0.1:8083", "loopback address the webhook proxy listens on, behind a TLS proxy")
	fs.StringVar(&c.adminHost, "admin-mcp-host", "", "host name of the admin MCP, e.g. mcp.example.com; empty: no admin MCP")
	fs.StringVar(&c.adminAddr, "admin-mcp-addr", "127.0.0.1:8084", "loopback address the admin MCP listens on, behind a TLS proxy")
	fs.StringVar(&c.helperDir, "helper-dir", sandbox.DefaultHelperDir, "host directory with wsm-fs, mounted read-only into sandboxes")
	if err := fs.Parse(args); err != nil {
		return c, usageError{err.Error()}
	}
	if fs.NArg() != 0 {
		return c, usageError{"unexpected arguments"}
	}
	if c.previewDomain != "" && c.dashHost == "" {
		return c, usageError{"--preview-domain needs --dashboard-host"}
	}
	if (c.boardDomain != "" || c.hookDomain != "") && c.dashHost == "" {
		return c, usageError{"--board-domain and --hook-domain need --dashboard-host"}
	}
	if c.dashHost == "" {
		// The admin MCP does not need the dashboard.
		if c.adminHost != "" {
			if !auth.ValidHost(c.adminHost) {
				return c, usageError{fmt.Sprintf("admin MCP host %q: use a lowercase DNS name", c.adminHost)}
			}
			if err := checkLoopback("admin MCP", c.adminAddr); err != nil {
				return c, err
			}
		}
		return c, nil
	}
	if err := (auth.Config{DashboardHost: c.dashHost, PreviewDomain: c.previewDomain,
		BoardDomain: c.boardDomain, HookDomain: c.hookDomain, AdminMCPHost: c.adminHost}).Validate(); err != nil {
		return c, usageError{err.Error()}
	}
	for _, l := range c.listeners() {
		if err := checkLoopback(l.name, l.addr); err != nil {
			return c, err
		}
	}
	return c, nil
}

// listener is one of the loopback HTTP listeners of "wsm serve".
type listener struct{ name, domain, addr string }

// listeners returns the loopback listeners this configuration turns on.
func (c serveConfig) listeners() []listener {
	var out []listener
	if c.dashHost != "" {
		out = append(out, listener{"dashboard", c.dashHost, c.dashAddr})
	}
	for _, l := range []listener{{"preview", c.previewDomain, c.previewAddr},
		{"board", c.boardDomain, c.boardAddr}, {"webhook", c.hookDomain, c.hookAddr},
		{"admin MCP", c.adminHost, c.adminAddr}} {
		if c.dashHost == "" && l.name != "admin MCP" {
			continue
		}
		if l.domain != "" {
			out = append(out, l)
		}
	}
	return out
}

// checkLoopback allows only loopback listen addresses: TLS and the public
// side belong to the proxy in front (plan section 7).
func checkLoopback(name, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return usageError{fmt.Sprintf("%s address %q: %v", name, addr, err)}
	}
	if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() {
		return usageError{fmt.Sprintf("%s address %q: use a loopback address", name, addr)}
	}
	return nil
}

// runServe implements "wsm serve": the manager, running as user wsm.
func runServe(e env) error {
	cfg, err := parseServeFlags(e.args)
	if err != nil {
		return err
	}
	logger := log.New(e.stderr, "", 0)
	ctx := e.ctx

	// Socket activation and the fd store (ADR 0021): systemd passes the
	// API socket of wsm.socket and the tenant sockets it kept for us.
	passed, err := sdsocket.FromEnv()
	if err != nil {
		return err
	}
	defer func() {
		if left := passed.Close(); len(left) > 0 {
			logger.Printf("closed unused passed descriptors: %s", strings.Join(left, ", "))
		}
	}()

	sqlDB, err := db.Open(ctx, cfg.db)
	if err != nil {
		return err
	}
	defer sqlDB.Close()

	// The key file is created on the first start (0600, in the state
	// directory) and must keep that mode and size afterwards.
	key, err := secret.LoadOrCreateKey(cfg.keyFile)
	if err != nil {
		return err
	}
	box, err := secret.New(key)
	clear(key)
	if err != nil {
		return err
	}

	mirrors, err := gitmgr.NewMirrors(gitmgr.DefaultDir, gitmgr.DefaultHome, gitmgr.DefaultGit)
	if err != nil {
		return err
	}

	hc := &helper.Client{Socket: cfg.helperSocket}
	// Sandboxes must never run without the egress rules, so the manager
	// does not start without them.
	if err := hc.SetupWSM0(ctx); err != nil {
		return fmt.Errorf("set up wsm0: %w", err)
	}
	if err := hc.ApplyBaseRules(ctx); err != nil {
		return fmt.Errorf("load base rules: %w", err)
	}

	store := db.NewStore(sqlDB)
	host := sandbox.Host{PreviewDomain: cfg.previewDomain, HelperDir: cfg.helperDir, BoardDomain: cfg.boardDomain, HookDomain: cfg.hookDomain}
	// A bind mount of a missing directory would make every sandbox fail.
	if _, err := os.Stat(filepath.Join(cfg.helperDir, "wsm-fs")); err != nil {
		logger.Printf("file helper: %v; sandboxes get no file access from the dashboard", err)
		host.HelperDir = ""
	}
	mgr := &sandbox.Manager{
		Host:  host,
		Store: store,
		Users: hc,
		Podman: func(uid int) *podman.Client {
			return podman.NewClient(helper.PodmanSocket(uid))
		},
		Secrets: box,
		Mirrors: mirrors,
		Logf:    logger.Printf,
	}
	brk := &broker.Broker{
		Store:   store,
		Helper:  hc,
		Secrets: box,
		Addr:    netip.MustParseAddr(netpolicy.DefaultWSM0Addr),
		Logf:    logger.Printf,
	}
	mgr.Grants = brk
	brk.Pods = mgr
	mgr.ControlRoomUsers = hc
	mgr.ControlRoomPods = hc
	// ApplyBaseRules emptied svc_allow4: put the elements of the existing
	// grants back before the API and the MCP open. Failures are logged and
	// not fatal; access then stays closed (ADR 0014).
	if n, err := brk.RestoreGrants(ctx); err != nil {
		logger.Printf("restore service grants: %v", err)
	} else if n > 0 {
		logger.Printf("restore service grants: %d failed", n)
	}
	// Bring every shared service instance back in line with its template,
	// in the background: the API and the MCP do not wait for it (ADR 0013).
	go brk.EnsureAll(ctx)

	auditLog := audit.New(sqlDB)

	// Git custody: code bundles for control rooms and push requests from
	// sandboxes (ADR 0029). A request cannot survive a restart.
	if n, err := store.FailRunningPushRequests(ctx); err != nil {
		return fmt.Errorf("push requests: %w", err)
	} else if n > 0 {
		logger.Printf("push requests: %d marked failed after a restart", n)
	}
	custodySvc := &custody.Service{Store: store, Secrets: box, Mirrors: mirrors, Audit: auditLog,
		Source: custody.PodmanSource{Podman: mgr.Podman, Container: sandbox.WorkContainer},
		Limits: custody.DefaultLimits, Logf: logger.Printf}

	// The tenant API: one socket per control room (ADR 0020). The sockets
	// systemd kept are reused, so a control room's bind mount survives a
	// restart of wsm; without systemd they are created anew.
	tenantSrv := &tenant.Server{Backend: tenant.ManagerBackend{M: mgr}, Audit: auditLog, Logf: logger.Printf, Code: custodySvc}
	if fds := sdsocket.NewFDStore(); fds != nil {
		tenantSrv.FDStore = fds
	} else {
		logger.Printf("tenant: no NOTIFY_SOCKET; tenant sockets will not survive a restart")
	}
	tenantSrv.Adopt(passed.TakePrefix("tenant-"))
	mgr.Tenants = tenantSrv
	if host.HelperDir == "" {
		logger.Printf("tenant: sandboxes have no wsm-fs; tenant execs will fail")
	}
	openTenants(ctx, store, tenantSrv, logger)
	tenantSrv.Discard()
	// Loading the base rules removed every control room's egress. Apply it
	// again and start the pods the owner enabled, now that their tenant
	// sockets are open; in the background, as for the services. Until then
	// a control room stays closed (ADR 0023, 0025).
	go func() {
		if n, err := mgr.RestoreControlRooms(ctx); err != nil {
			logger.Printf("restore control rooms: %v", err)
		} else if n > 0 {
			logger.Printf("restore control rooms: %d failed", n)
		}
	}()

	apiServer := &api.Server{Manager: mgr, Broker: brk, UserName: helper.UserName, Audit: auditLog,
		ControlRoomUserName: helper.ControlRoomUserName, Tenants: tenantSrv, Custody: custodySvc, Logf: logger.Printf,
		Config:            &projectconfig.Service{Manager: mgr, Broker: brk, Custody: custodySvc},
		ControlRoomStatus: hc.ControlRoomStatus, MirrorPath: mirrors.Path,
		Version: version}
	if cfg.dashHost != "" {
		apiServer.Host = api.HostInfo{DashboardHost: cfg.dashHost, PreviewDomain: cfg.previewDomain,
			BoardDomain: cfg.boardDomain, HookDomain: cfg.hookDomain}
	}
	apiServer.Host.AdminMCPHost = cfg.adminHost
	var authSvc *auth.Service
	if cfg.dashHost != "" {
		authSvc, err = auth.New(store, auth.Config{DashboardHost: cfg.dashHost, PreviewDomain: cfg.previewDomain,
			BoardDomain: cfg.boardDomain, HookDomain: cfg.hookDomain}, logger.Printf)
		if err != nil {
			return usageError{err.Error()}
		}
		apiServer.Enroll = authSvc.NewEnrollToken
		apiServer.StepUp = authSvc.ConsumeStepUp
		go authSvc.Cleanup(ctx, time.Hour)
	}
	apiHandler := apiServer.Handler()
	apiSrv := &http.Server{
		Handler:           apiHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          logger,
	}
	// The MCP server listens only on wsm0, which SetupWSM0 created above
	// (ADR 0012). Without it there is no MCP, so wsm does not start.
	mcpSrv := mcp.NewHTTPServer((&mcp.Server{
		Store: store, Audit: auditLog, Services: brk, Pushes: custodySvc, Logf: logger.Printf, Version: version,
	}).Handler(), logger)
	mcpLn, err := mcp.Listen(ctx)
	if err != nil {
		return fmt.Errorf("mcp: %w", err)
	}
	ln, err := passed.Listen("wsm.socket", cfg.socket, 0o660)
	if err != nil {
		mcpLn.Close()
		return err
	}
	servers := []*http.Server{apiSrv, mcpSrv}
	errc := make(chan error, 8)
	go func() { errc <- fmt.Errorf("serve api: %w", apiSrv.Serve(ln)) }()
	go func() { errc <- fmt.Errorf("serve mcp: %w", mcpSrv.Serve(mcpLn)) }()
	logger.Printf("wsm %s serving the api on %s and mcp on %s", version, ln.Addr(), mcpLn.Addr())
	if authSvc != nil {
		dashSrv := &http.Server{
			Handler:           dashboard.Handler(authSvc, apiServer.DashboardHandler(), web.Dist(), cfg.dashHost),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    64 << 10,
			ErrorLog:          logger,
		}
		if err := serveTCP(ctx, dashSrv, cfg.dashAddr, errc, "dashboard"); err != nil {
			return err
		}
		servers = append(servers, dashSrv)
		logger.Printf("dashboard for https://%s on %s", cfg.dashHost, cfg.dashAddr)
	}
	if authSvc != nil && cfg.previewDomain != "" {
		prx := preview.New(authSvc, previewTarget(store), logger.Printf)
		prvSrv := &http.Server{
			Handler:           prx,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    preview.MaxHeaderBytes,
			ErrorLog:          logger,
		}
		if err := serveTCP(ctx, prvSrv, cfg.previewAddr, errc, "preview"); err != nil {
			return err
		}
		servers = append(servers, prvSrv)
		logger.Printf("previews for *.%s on %s", cfg.previewDomain, cfg.previewAddr)
	}
	// The front door (ADR 0028): boards behind the passkey login, webhooks
	// on Paperclip's webhook routes only.
	for _, fd := range []struct {
		name, domain, addr string
		handler            func() http.Handler
	}{
		{"board", cfg.boardDomain, cfg.boardAddr, func() http.Handler {
			return frontdoor.NewBoard(authSvc, frontDoorTarget(mgr), nil, logger.Printf)
		}},
		{"webhook", cfg.hookDomain, cfg.hookAddr, func() http.Handler {
			return frontdoor.NewHooks(cfg.hookDomain, frontDoorTarget(mgr), nil, nil, logger.Printf)
		}},
	} {
		if authSvc == nil || fd.domain == "" {
			continue
		}
		srv := &http.Server{
			Handler:           fd.handler(),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    frontdoor.MaxHeaderBytes,
			ErrorLog:          logger,
		}
		if err := serveTCP(ctx, srv, fd.addr, errc, fd.name); err != nil {
			return err
		}
		servers = append(servers, srv)
		logger.Printf("%ss for *.%s on %s", fd.name, fd.domain, fd.addr)
	}

	// The admin MCP (ADR 0033): its tools run the CLI's own API handlers
	// in this process. It has its own listener and its own tokens.
	waitAdminJobs := func(context.Context) {}
	if cfg.adminHost != "" {
		backend, stopBackend := apiServer.NewLocalClient()
		defer stopBackend()
		// The jobs of the long tools run on their own context: a signal
		// does not stop them at once. Shutdown waits for them a while,
		// then cuts them off; the next start marks them interrupted.
		jobCtx, stopJobs := context.WithCancel(context.WithoutCancel(ctx))
		defer stopJobs()
		adminState := &adminmcp.Server{
			Store: store, Audit: auditLog, Backend: backend, Host: cfg.adminHost, Logf: logger.Printf, Version: version,
			JobContext: jobCtx,
		}
		if err := adminState.Recover(ctx); err != nil {
			return fmt.Errorf("admin mcp: recover jobs: %w", err)
		}
		waitAdminJobs = func(c context.Context) {
			if !adminState.WaitJobs(c) {
				logger.Printf("admin mcp: jobs still running at shutdown; the next start marks them interrupted")
			}
			stopJobs()
		}
		adminSrv := adminmcp.NewHTTPServer(adminState.Handler(), logger)
		adminLn, err := adminmcp.Listen(ctx, cfg.adminAddr)
		if err != nil {
			return fmt.Errorf("admin mcp: %w", err)
		}
		go func() { errc <- fmt.Errorf("serve admin mcp: %w", adminSrv.Serve(adminLn)) }()
		servers = append(servers, adminSrv)
		logger.Printf("admin mcp for https://%s%s on %s", cfg.adminHost, adminmcp.Path, cfg.adminAddr)
	}

	var serveErr error
	select {
	case serveErr = <-errc:
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	// The tenant sockets stay: systemd keeps them for the next start.
	if err := tenantSrv.Shutdown(shutdownCtx); err != nil {
		logger.Printf("tenant: shutdown: %v", err)
	}
	var shutdownErr error
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) && shutdownErr == nil {
			shutdownErr = err
		}
	}
	waitAdminJobs(shutdownCtx)
	if serveErr != nil {
		return serveErr
	}
	if shutdownErr != nil {
		return shutdownErr
	}
	logger.Printf("wsm stopped")
	return nil
}

// openTenants opens the tenant socket of every control room. A socket that
// cannot be opened is logged; its control room stays without one until the
// next start.
func openTenants(ctx context.Context, store *db.Store, srv *tenant.Server, logger *log.Logger) {
	crs, err := store.ControlRooms(ctx)
	if err != nil {
		logger.Printf("tenant: list control rooms: %v", err)
		return
	}
	for _, cr := range crs {
		p, err := store.ProjectByID(ctx, cr.ProjectID)
		if err == nil {
			err = srv.Open(ctx, p, cr)
		}
		if err != nil {
			logger.Printf("tenant: control room of project %s: %v", cr.ProjectID, err)
		}
	}
}

// serveTCP serves srv on a loopback TCP address. Only loopback is allowed:
// TLS and the public side belong to the proxy in front (plan section 7).
func serveTCP(ctx context.Context, srv *http.Server, addr string, errc chan<- error, name string) error {
	if err := checkLoopback(name, addr); err != nil {
		return err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	go func() { errc <- fmt.Errorf("serve %s: %w", name, srv.Serve(ln)) }()
	return nil
}

// frontDoorTarget finds a project's board for the front door: the control
// room's UID and board port, and, for the board, the owner's trusted
// headers with the tenant token, read from the database on every request
// so a new token after a restart is used at once (ADR 0028).
func frontDoorTarget(mgr *sandbox.Manager) frontdoor.Resolver {
	return func(ctx context.Context, slug string, identity bool) (frontdoor.Upstream, error) {
		p, cr, err := mgr.ControlRoom(ctx, slug)
		if errors.Is(err, db.ErrNotFound) {
			return frontdoor.Upstream{}, frontdoor.ErrNoControlRoom
		}
		if err != nil {
			return frontdoor.Upstream{}, err
		}
		if !cr.PodEnabled {
			return frontdoor.Upstream{}, frontdoor.ErrNotRunning
		}
		port, err := controlroom.BoardPort(cr.LinuxUID)
		if err != nil {
			return frontdoor.Upstream{}, err
		}
		up := frontdoor.Upstream{UID: cr.LinuxUID, Port: port}
		if !identity {
			return up, nil
		}
		s, ok, err := mgr.ControlRoomSecrets(ctx, p.ID)
		if err != nil {
			return frontdoor.Upstream{}, err
		}
		if !ok {
			return frontdoor.Upstream{}, frontdoor.ErrNotRunning
		}
		up.Headers, err = controlroom.OwnerOperator(p.ID, p.Name, p.Slug).Headers(s)
		if err != nil {
			return frontdoor.Upstream{}, err
		}
		return up, nil
	}
}

// previewTarget finds the published port of a sandbox for the preview
// proxy.
func previewTarget(store *db.Store) preview.Target {
	return func(ctx context.Context, projectSlug, sandboxSlug string) (int, bool, error) {
		p, err := store.ProjectBySlug(ctx, projectSlug)
		if err != nil {
			return 0, false, err
		}
		sb, err := store.SandboxBySlug(ctx, p.ID, sandboxSlug)
		if err != nil {
			return 0, false, err
		}
		if p.AppPort == 0 || sb.HostPort == 0 {
			return 0, false, db.ErrNotFound
		}
		return sb.HostPort, sb.Status == db.StatusRunning, nil
	}
}
