package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/JCombee/wsm/internal/db"
)

// fakePushes records the sandbox IDs the tools pass on.
type fakePushes struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakePushes) PushRequestForSandbox(ctx context.Context, sandboxID, branch, repo string) (db.PushRequest, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "request "+sandboxID+" "+branch+" "+repo)
	f.mu.Unlock()
	if f.err != nil {
		return db.PushRequest{}, f.err
	}
	return db.PushRequest{ID: "pr-000000000001", State: db.PushPushed, Branch: branch, RemoteBranch: "agent/alpha"}, nil
}

func (f *fakePushes) PushStatusForSandbox(ctx context.Context, sandboxID, requestID string) (db.PushRequest, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "status "+sandboxID+" "+requestID)
	f.mu.Unlock()
	if f.err != nil {
		return db.PushRequest{}, f.err
	}
	return db.PushRequest{ID: "pr-000000000001", State: db.PushReview, Comment: "fix it"}, nil
}

func TestPushToolsUseToken(t *testing.T) {
	e := newTestEnv(t)
	fp := &fakePushes{}
	e.srv.Pushes = fp
	cs := e.connect(e.a)
	ctx := context.Background()
	call := func(name string, args map[string]any) *sdk.CallToolResult {
		t.Helper()
		res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := call("push_request", map[string]any{"branch": "work"})
	if res.IsError {
		t.Fatalf("push_request: %v", res.Content)
	}
	b, _ := json.Marshal(res.StructuredContent)
	var v PushView
	if err := json.Unmarshal(b, &v); err != nil || v.State != "pushed" || v.Request != "pr-000000000001" || v.Sensitive == nil {
		t.Fatalf("push_request = %s", b)
	}
	if res := call("push_status", nil); res.IsError {
		t.Fatalf("push_status: %v", res.Content)
	}
	// Identity-like or unknown arguments are refused before the call.
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"push_request", map[string]any{"branch": "work", "sandbox": e.b.id}},
		{"push_request", map[string]any{"branch": "work", "project": "proj-b"}},
		{"push_request", map[string]any{"branch": 1}},
		{"push_request", map[string]any{}},
		{"push_status", map[string]any{"request": "pr-1", "sandbox_id": e.b.id}},
	} {
		res := call(c.tool, c.args)
		text := res.Content[0].(*sdk.TextContent).Text
		if !res.IsError || !strings.HasPrefix(text, "denied:") {
			t.Errorf("%s %v: %v", c.tool, c.args, text)
		}
	}
	fp.mu.Lock()
	calls := append([]string(nil), fp.calls...)
	fp.mu.Unlock()
	want := []string{"request " + e.a.id + " work ", "status " + e.a.id + " "}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %q, want %q", calls, want)
	}
	// A refusal goes back as a denial, any other error as internal.
	fp.err = refusalText("no such push request")
	if res := call("push_status", map[string]any{"request": "pr-000000000002"}); !res.IsError ||
		res.Content[0].(*sdk.TextContent).Text != "denied: no such push request" {
		t.Errorf("refusal: %v", res.Content)
	}
	fp.err = errors.New("disk on fire")
	if res := call("push_status", nil); !res.IsError || res.Content[0].(*sdk.TextContent).Text != "error: internal error" {
		t.Errorf("internal: %v", res.Content)
	}
}

func TestPushToolsWithoutCustody(t *testing.T) {
	e := newTestEnv(t)
	cs := e.connect(e.a)
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "push_request", Arguments: map[string]any{"branch": "work"}})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].(*sdk.TextContent).Text, "not configured") {
		t.Fatalf("%v %v", res, err)
	}
}
