package custody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// TokenLookup finds the sandbox that holds an MCP token, by the token's
// sha256 (ADR 0012). It returns nil, nil for an unknown token.
type TokenLookup interface {
	Lookup(ctx context.Context, tokenHash string) (*Identity, error)
}

// MCP is a minimal stateless MCP server (JSON-RPC over Streamable HTTP)
// with the tools push_request and push_status. Identity comes only from the
// bearer token (invariant 2), and every request is audited before it is
// answered (invariant 6).
type MCP struct {
	Tokens  TokenLookup
	Service *Service
	Audit   *Audit
}

var (
	tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	toolPattern  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	rpcPattern   = regexp.MustCompile(`^[A-Za-z0-9_/]{1,64}$`)
)

// maxMCPBody caps a request body, as in ADR 0012.
const maxMCPBody = 1 << 20

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Tools are the tool definitions tools/list returns.
var Tools = []map[string]any{
	{
		"name":        "push_request",
		"description": "Ask wsm to push a branch of your sandbox. wsm takes a bundle out of the sandbox, re-signs your commits with the owner's key and pushes them to agent/<sandbox>. Changes to sensitive files wait for the owner's review; push_status shows the outcome.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"branch": map[string]any{"type": "string", "description": "The local branch to push."},
			"repo":   map[string]any{"type": "string", "description": "The repository's path relative to /workspace; empty for /workspace."},
		}, "required": []string{"branch"}, "additionalProperties": false},
	},
	{
		"name":        "push_status",
		"description": "Show one of your push requests, or the latest one.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"request": map[string]any{"type": "string", "description": "A request ID from push_request; empty for the latest."},
		}, "additionalProperties": false},
		"annotations": map[string]any{"readOnlyHint": true},
	},
}

func (m *MCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ev := Event{Kind: "mcp", Actor: "mcp:unauthenticated", Args: map[string]string{"http_method": clip(Sanitize(r.Method), 16)}}
	reply := func(status int, body []byte) {
		ev.Status = status
		if ev.Decision == "" {
			switch {
			case status == http.StatusUnauthorized || status == http.StatusNotFound || status == http.StatusForbidden || status == http.StatusRequestEntityTooLarge:
				ev.Decision = "denied"
			case status >= 400:
				ev.Decision = "error"
			default:
				ev.Decision = "ok"
			}
		}
		if err := m.Audit.Log(ev); err != nil {
			http.Error(w, "audit unavailable", http.StatusInternalServerError)
			return
		}
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer realm="wsm-custody"`)
		}
		if body != nil {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(status)
		if body != nil {
			w.Write(body)
		}
	}
	plain := func(status int, msg string) {
		ev.Detail = msg
		b, _ := json.Marshal(map[string]string{"error": msg})
		reply(status, b)
	}
	if r.URL.Path != "/mcp" {
		plain(http.StatusNotFound, "not found")
		return
	}
	auth := r.Header.Values("Authorization")
	ev.Args["auth_scheme"] = "none"
	if len(auth) > 0 {
		ev.Args["auth_scheme"] = "other"
	}
	var token string
	if len(auth) == 1 {
		if t, ok := strings.CutPrefix(auth[0], "Bearer "); ok {
			ev.Args["auth_scheme"] = "bearer"
			token = t
		}
	}
	if !tokenPattern.MatchString(token) {
		plain(http.StatusUnauthorized, "missing or malformed bearer token")
		return
	}
	sum := sha256.Sum256([]byte(token))
	id, err := m.Tokens.Lookup(r.Context(), hex.EncodeToString(sum[:]))
	if err != nil {
		plain(http.StatusServiceUnavailable, "token lookup failed")
		return
	}
	if id == nil {
		plain(http.StatusUnauthorized, "unknown token")
		return
	}
	if err := id.Check(); err != nil {
		plain(http.StatusServiceUnavailable, "token lookup returned unexpected values")
		return
	}
	ev.Actor, ev.Sandbox, ev.Project = "mcp:"+id.SandboxID, id.SandboxID, id.Project
	if r.Method != http.MethodPost {
		plain(http.StatusMethodNotAllowed, "only POST")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMCPBody))
	if err != nil {
		plain(http.StatusRequestEntityTooLarge, "body exceeds 1 MiB")
		return
	}
	req, err := parseRPC(body)
	if err != nil {
		plain(http.StatusBadRequest, err.Error())
		return
	}
	ev.Args["rpc_method"] = "invalid"
	if rpcPattern.MatchString(req.Method) {
		ev.Args["rpc_method"] = req.Method
	}
	if len(req.ID) == 0 {
		// A notification: nothing to answer.
		reply(http.StatusAccepted, nil)
		return
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := "2025-06-18"
		switch p.ProtocolVersion {
		case "2025-03-26", "2025-06-18", "2025-11-25":
			version = p.ProtocolVersion
		}
		resp.Result = map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo": map[string]any{"name": "wsm-custody-spike", "version": "0.0.0"}}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": Tools}
	case "tools/call":
		resp.Result = m.call(r.Context(), *id, req.Params, &ev)
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found"}
		ev.Decision = "error"
	}
	b, err := json.Marshal(resp)
	if err != nil {
		plain(http.StatusInternalServerError, "encode")
		return
	}
	reply(http.StatusOK, b)
}

// parseRPC accepts exactly one JSON-RPC 2.0 request object: no batch, no
// trailing data, no unknown top-level member.
func parseRPC(body []byte) (*rpcRequest, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("body must be one JSON-RPC object; batches are refused")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var req rpcRequest
	if err := dec.Decode(&req); err != nil {
		return nil, errors.New("invalid JSON-RPC request")
	}
	if dec.More() {
		return nil, errors.New("trailing data after the request")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the request")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return nil, errors.New("not a JSON-RPC 2.0 request")
	}
	if len(req.ID) > 0 {
		switch req.ID[0] {
		case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		default:
			return nil, errors.New("id must be a string or a number")
		}
		if len(req.ID) > 128 {
			return nil, errors.New("id too long")
		}
	}
	return &req, nil
}

func toolResult(isError bool, v any) map[string]any {
	var text string
	if s, ok := v.(string); ok {
		text = s
	} else {
		b, _ := json.Marshal(v)
		text = string(b)
	}
	res := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isError}
	if _, ok := v.(string); !ok {
		res["structuredContent"] = v
	}
	return res
}

func strictArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %v", Sanitize(clip(err.Error(), 200)))
	}
	return nil
}

func (m *MCP) call(ctx context.Context, id Identity, params json.RawMessage, ev *Event) any {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		ev.Tool, ev.Decision, ev.Detail = "invalid", "denied", "invalid params"
		return toolResult(true, "denied: invalid params")
	}
	ev.Tool = "invalid"
	if toolPattern.MatchString(p.Name) {
		ev.Tool = p.Name
	}
	switch p.Name {
	case "push_request":
		var a struct {
			Branch string `json:"branch"`
			Repo   string `json:"repo"`
		}
		if err := strictArgs(p.Arguments, &a); err != nil {
			ev.Decision, ev.Detail = "denied", err.Error()
			return toolResult(true, "error: "+err.Error())
		}
		ev.Args["branch"], ev.Args["repo"] = "invalid", "invalid"
		if ValidBranch(a.Branch) == nil {
			ev.Args["branch"] = a.Branch
		}
		if ValidRepoDir(a.Repo) == nil {
			ev.Args["repo"] = a.Repo
		}
		req, err := m.Service.PushRequest(ctx, id, a.Branch, a.Repo)
		if err != nil {
			ev.Decision, ev.Detail = "denied", clip(err.Error(), 300)
			return toolResult(true, "error: "+err.Error())
		}
		ev.Request, ev.Decision, ev.Detail = req.ID, req.State, clip(req.Detail, 300)
		return toolResult(req.State == StateRefused || req.State == StateFailed, req.View())
	case "push_status":
		var a struct {
			Request string `json:"request"`
		}
		if err := strictArgs(p.Arguments, &a); err != nil {
			ev.Decision, ev.Detail = "denied", err.Error()
			return toolResult(true, "error: "+err.Error())
		}
		req, err := m.Service.Status(id, a.Request)
		if err != nil {
			ev.Decision, ev.Detail = "denied", err.Error()
			return toolResult(true, "error: "+err.Error())
		}
		ev.Request, ev.Decision = req.ID, "ok"
		return toolResult(false, req.View())
	}
	ev.Decision, ev.Detail = "denied", "unknown tool"
	return toolResult(true, "denied: unknown tool")
}
