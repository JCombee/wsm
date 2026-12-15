// Package adminmcp is the owner's admin MCP server (ADR 0033). It is a
// second MCP server, apart from the sandbox MCP in package mcp: it has its
// own listener, behind a TLS proxy on its own host, and its own bearer
// tokens, made with "wsm admin-token". No sandbox and no control room can
// reach it.
//
// The handler chain, from the outside in:
//
//  1. audit: every HTTP request becomes one audit event, stored before the
//     first byte of the response goes out;
//  2. host: only the exact configured Host passes (421);
//  3. origin: a request with an Origin header is refused (403), because MCP
//     clients are not browsers;
//  4. bearer token: its hash must belong to an active admin token (401);
//     then only the path /mcp passes (404);
//  5. body: one JSON object, at most 1 MiB, without duplicate keys;
//  6. policy: tools/call is allowed only for the known tools;
//  7. the SDK's Streamable HTTP handler, stateless.
package adminmcp

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/JCombee/wsm/internal/admintoken"
	"github.com/JCombee/wsm/internal/db"
)

// MaxBodyBytes limits every request body.
const MaxBodyBytes = 1 << 20

// Path is the one path the admin MCP serves.
const Path = "/mcp"

// Store is what the admin MCP needs from the database; *db.Store is one.
type Store interface {
	AdminTokenByHash(ctx context.Context, hash string) (db.AdminToken, error)
	TouchAdminToken(ctx context.Context, id string) error

	// The jobs of the long tools (ADR 0033, point 9).
	CreateAdminJob(ctx context.Context, tool, argsJSON, tokenName string) (db.AdminJob, error)
	FinishAdminJob(ctx context.Context, id, state, resultJSON, errMsg string) error
	AdminJob(ctx context.Context, id string) (db.AdminJob, error)
	AdminJobs(ctx context.Context, limit int) ([]db.AdminJob, error)
	RunningAdminJob(ctx context.Context, tool, argsJSON string) (db.AdminJob, error)
	InterruptRunningAdminJobs(ctx context.Context) ([]db.AdminJob, error)
	PruneAdminJobs(ctx context.Context, olderThan time.Duration) (int, error)
}

// Server serves the admin MCP.
type Server struct {
	Store Store
	Audit Auditor
	// Backend runs the tools: the manager's own API handlers.
	Backend Backend
	// Host is the one Host header value the server answers to.
	Host    string
	Logf    func(format string, args ...any)
	Version string
	// JobContext is the context the background jobs run on. When it is
	// done, wsm is going down: jobs stop and stay running in the database,
	// and the next start marks them interrupted. Nil means never.
	JobContext context.Context

	jobs jobState
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// bearerToken returns the token of an "Authorization: Bearer" header.
func bearerToken(r *http.Request) (string, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "bearer") {
		return "", false
	}
	return strings.TrimSpace(token), true
}

// verify maps a bearer token to its admin token row. It reports only
// whether the token is valid, and it never logs the token.
func (s *Server) verify(ctx context.Context, token string) (db.AdminToken, bool) {
	if !admintoken.ValidToken(token) {
		return db.AdminToken{}, false
	}
	hash := admintoken.Hash(token)
	t, err := s.Store.AdminTokenByHash(ctx, hash)
	if err != nil {
		if !errors.Is(err, db.ErrNotFound) {
			s.logf("admin mcp: token lookup failed: %v", err)
		}
		return db.AdminToken{}, false
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(t.TokenHash)) != 1 {
		return db.AdminToken{}, false
	}
	return t, true
}

// Handler returns the whole handler chain.
func (s *Server) Handler() http.Handler {
	streamable := sdk.NewStreamableHTTPHandler(
		func(*http.Request) *sdk.Server { return s.newMCPServer() },
		&sdk.StreamableHTTPOptions{
			Stateless:           true,
			MaxRequestBodyBytes: MaxBodyBytes,
			// The SDK refuses a request that reaches a loopback listener
			// with a non-localhost Host (DNS rebinding protection). Behind
			// the TLS proxy every request does exactly that, with the
			// public name. The host step above already admits only the
			// one configured name, which is the stricter check.
			DisableLocalhostProtection: true,
		})

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := recordFrom(r.Context())
		if r.Host != s.Host {
			rec.deny("wrong host")
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		if len(r.Header.Values("Origin")) > 0 {
			rec.deny("request has an Origin header")
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		token, ok := bearerToken(r)
		var row db.AdminToken
		if ok {
			row, ok = s.verify(r.Context(), token)
		}
		if !ok {
			rec.deny("no valid bearer token")
			w.Header().Set("WWW-Authenticate", `Bearer realm="wsm-admin"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		rec.tokenName = row.Name
		if r.URL.Path != Path || r.URL.RawPath != "" {
			rec.deny("unknown path")
			http.NotFound(w, r)
			return
		}
		if err := s.Store.TouchAdminToken(r.Context(), row.ID); err != nil {
			s.logf("admin mcp: record use of token %s: %v", row.Name, err)
		}
		if r.Method == http.MethodPost {
			if !readBody(w, r, rec) {
				return
			}
			if reason := policyDeny(rec.rpc); reason != "" {
				rec.deny(reason)
				writeDenied(w, rec.rpc, reason)
				return
			}
		}
		streamable.ServeHTTP(w, r)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := newRecord(r)
		aw := &auditingWriter{
			ResponseWriter: w,
			ctx:            context.WithoutCancel(r.Context()),
			audit:          s.Audit,
			rec:            rec,
			logf:           s.logf,
		}
		ctx := context.WithValue(r.Context(), recordKey{}, rec)
		inner.ServeHTTP(aw, r.WithContext(ctx))
		// A handler that wrote nothing still gets its event before the
		// (empty) response goes out.
		aw.commit(http.StatusOK)
	})
}

// readBody reads and checks a POST body once, and puts it back for the
// SDK.
func readBody(w http.ResponseWriter, r *http.Request, rec *record) bool {
	if r.ContentLength > MaxBodyBytes {
		rec.deny("body too large")
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		rec.deny("read body failed")
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	if len(body) > MaxBodyBytes {
		rec.deny("body too large")
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return false
	}
	req, err := parseBody(body)
	if err != nil {
		reason := "invalid body"
		switch {
		case errors.Is(err, errBatch):
			reason = "batch request"
		case errors.Is(err, errDupKey):
			reason = "duplicate key in body"
		}
		rec.deny(reason)
		http.Error(w, "bad request: "+reason, http.StatusBadRequest)
		return false
	}
	rec.parsed, rec.rpc = true, req
	if req.Method == "initialize" && rec.protocol == "" {
		var p struct {
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"params"`
		}
		if json.Unmarshal(body, &p) == nil && protocolPattern.MatchString(p.Params.ProtocolVersion) {
			rec.protocol = p.Params.ProtocolVersion
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}

// policyDeny returns why a request is refused, or "" when it may go to
// the SDK. A tool call is allowed only for the known tools.
func policyDeny(req rpcRequest) string {
	if req.Method != "tools/call" {
		return ""
	}
	if !knownTool(req.ToolName) {
		return "unknown tool"
	}
	return ""
}

// writeDenied answers a refused tool call with a tool result that has
// isError and a text starting with "denied:", as the tool would.
func writeDenied(w http.ResponseWriter, req rpcRequest, reason string) {
	if !validRPCID(req.ID) {
		http.Error(w, "bad request: tool call without a valid id", http.StatusBadRequest)
		return
	}
	resp := struct {
		JSONRPC string              `json:"jsonrpc"`
		ID      json.RawMessage     `json:"id"`
		Result  *sdk.CallToolResult `json:"result"`
	}{"2.0", req.ID, deniedResult(reason)}
	b, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(b)
}

// validRPCID reports whether id is a JSON-RPC id: a string or a number.
func validRPCID(id json.RawMessage) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	var v any
	if err := json.Unmarshal(id, &v); err != nil {
		return false
	}
	switch v.(type) {
	case string, float64:
		return true
	}
	return false
}

// HTTP server limits, as for the sandbox MCP (ADR 0011, point 5).
const (
	ReadHeaderTimeout = 10 * time.Second
	ReadTimeout       = 30 * time.Second
	// WriteTimeout is long enough for a tool that builds an image.
	WriteTimeout   = 30 * time.Minute
	IdleTimeout    = 2 * time.Minute
	MaxHeaderBytes = 16 << 10
)

// NewHTTPServer returns the http.Server for the admin MCP handler, with its
// limits.
func NewHTTPServer(h http.Handler, errorLog *log.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       ReadTimeout,
		WriteTimeout:      WriteTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
		ErrorLog:          errorLog,
	}
}

// Listen listens on addr, which the caller has checked to be loopback.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", addr)
}
