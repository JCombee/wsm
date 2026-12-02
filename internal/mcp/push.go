package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/JCombee/wsm/internal/db"
)

// The push tools (ADR 0029).
const (
	toolPushRequest = "push_request"
	toolPushStatus  = "push_status"
)

// Pushes is the part of git custody the push tools use. Every method takes
// the sandbox ID from the token, never from the arguments.
type Pushes interface {
	PushRequestForSandbox(ctx context.Context, sandboxID, branch, repo string) (db.PushRequest, error)
	PushStatusForSandbox(ctx context.Context, sandboxID, requestID string) (db.PushRequest, error)
}

// PushRefusal marks an error of Pushes that is the agent's to fix: the
// message goes back as a denial. Other errors become "internal error".
type PushRefusal interface {
	error
	Refusal() bool
}

var pushRequestInput = json.RawMessage(`{
	"type": "object",
	"properties": {
		"branch": {"type": "string", "description": "the local branch to push, e.g. the one you work on"},
		"repo": {"type": "string", "description": "the repository's directory relative to /workspace; omit for /workspace itself"}
	},
	"required": ["branch"],
	"additionalProperties": false
}`)

var pushStatusInput = json.RawMessage(`{
	"type": "object",
	"properties": {
		"request": {"type": "string", "description": "a request ID from push_request; omit for this sandbox's latest request"}
	},
	"additionalProperties": false
}`)

func (s *Server) addPushTools(srv *sdk.Server) {
	closedWorld := false
	srv.AddTool(&sdk.Tool{
		Name: toolPushRequest,
		Description: "Ask wsm to push a branch of this sandbox to the remote. wsm takes the commits out of the sandbox, " +
			"re-signs them with the owner's key and pushes them to agent/<this sandbox>; base branches are never pushed. " +
			"Changes to sensitive files (CI, build and container files, submodules) wait for the owner's review; " +
			"follow them with push_status. Commit hashes on the remote differ from yours, because of the re-signing.",
		InputSchema: pushRequestInput,
		Annotations: &sdk.ToolAnnotations{OpenWorldHint: &closedWorld},
	}, s.pushRequest)
	srv.AddTool(&sdk.Tool{
		Name:        toolPushStatus,
		Description: "Show the state of a push request of this sandbox, and the owner's comment when they asked for changes.",
		InputSchema: pushStatusInput,
		Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &closedWorld},
	}, s.pushStatus)
}

// PushView is the structured output of both push tools.
type PushView struct {
	Request      string   `json:"request"`
	State        string   `json:"state"`
	Detail       string   `json:"detail"`
	Branch       string   `json:"branch"`
	RemoteBranch string   `json:"remote_branch"`
	AgentTip     string   `json:"agent_tip,omitempty"`
	SignedTip    string   `json:"signed_tip,omitempty"`
	Commits      int      `json:"commits"`
	Sensitive    []string `json:"sensitive"`
	Comment      string   `json:"comment,omitempty"`
}

func pushView(r db.PushRequest) PushView {
	return PushView{Request: r.ID, State: r.State, Detail: r.Detail, Branch: r.Branch, RemoteBranch: r.RemoteBranch,
		AgentTip: r.AgentTip, SignedTip: r.SignedTip, Commits: r.Commits, Sensitive: nonNil(r.Sensitive), Comment: r.Comment}
}

// decodeStringArgs parses tool arguments strictly: one JSON object whose
// keys are all in allowed and whose values are strings. An absent or null
// argument object is empty.
func decodeStringArgs(raw json.RawMessage, allowed ...string) (map[string]string, string) {
	out := map[string]string{}
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return out, ""
	}
	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return nil, "arguments must be an object"
	}
	if dec.More() {
		return nil, "arguments must be one object"
	}
	for k, v := range fields {
		ok := false
		for _, a := range allowed {
			ok = ok || a == k
		}
		if !ok {
			return nil, fmt.Sprintf("unknown argument %q", k)
		}
		var str string
		if err := json.Unmarshal(v, &str); err != nil {
			return nil, k + " must be a string"
		}
		out[k] = str
	}
	return out, ""
}

func (s *Server) pushRequest(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
	return s.pushCall(ctx, req, []string{"branch", "repo"}, func(id string, a map[string]string) (db.PushRequest, error) {
		if _, ok := a["branch"]; !ok {
			return db.PushRequest{}, refusalText("branch is required")
		}
		return s.Pushes.PushRequestForSandbox(ctx, id, a["branch"], a["repo"])
	})
}

func (s *Server) pushStatus(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
	return s.pushCall(ctx, req, []string{"request"}, func(id string, a map[string]string) (db.PushRequest, error) {
		return s.Pushes.PushStatusForSandbox(ctx, id, a["request"])
	})
}

// refusalText is a PushRefusal made in this package.
type refusalText string

func (r refusalText) Error() string { return string(r) }
func (r refusalText) Refusal() bool { return true }

func (s *Server) pushCall(ctx context.Context, req *sdk.CallToolRequest, allowed []string,
	call func(sandboxID string, args map[string]string) (db.PushRequest, error)) (*sdk.CallToolResult, error) {
	rec := recordFrom(ctx)
	if rec == nil {
		rec = &record{}
	}
	id := sandboxID(req)
	if id == "" {
		rec.deny("no sandbox identity")
		return deniedResult("no sandbox identity"), nil
	}
	if s.Pushes == nil {
		rec.deny("git custody is not configured")
		return deniedResult("git custody is not configured"), nil
	}
	var raw json.RawMessage
	if req.Params != nil {
		raw = req.Params.Arguments
	}
	args, reason := decodeStringArgs(raw, allowed...)
	if reason != "" {
		rec.deny(reason)
		return deniedResult(reason), nil
	}
	r, err := call(id, args)
	var refusal PushRefusal
	switch {
	case errors.As(err, &refusal) && refusal.Refusal():
		rec.deny(clipDetail(refusal.Error()))
		return deniedResult(refusal.Error()), nil
	case err != nil:
		s.logf("mcp: push tool for %s: %v", id, err)
		rec.fail("internal error")
		return errorResult("internal error"), nil
	}
	rec.detail = clipDetail(r.ID + " " + r.State)
	return jsonResult(pushView(r)), nil
}

// clipDetail keeps an audit detail short.
func clipDetail(s string) string {
	if len(s) > 300 {
		return s[:300]
	}
	return s
}
