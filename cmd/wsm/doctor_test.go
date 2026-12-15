package main

import (
	"strings"
	"testing"
)

// TestDoctorServeFlags checks that doctor sees serve's own verdict on
// WSM_SERVE_FLAGS, and the listeners serve would open.
func TestDoctorServeFlags(t *testing.T) {
	tests := []struct {
		args      string
		err       string
		listeners []string
	}{
		{args: "", listeners: nil},
		{args: "--dashboard-host dash.example.com", listeners: []string{"dashboard 127.0.0.1:8080"}},
		{args: "--dashboard-host dash.example.com --preview-domain p.example.net --board-domain b.example.org --hook-domain h.example.io --hook-addr 127.0.0.1:9083",
			listeners: []string{"dashboard 127.0.0.1:8080", "preview 127.0.0.1:8081", "board 127.0.0.1:8082", "webhook 127.0.0.1:9083"}},
		{args: "--preview-domain p.example.net", err: "needs --dashboard-host"},
		{args: "--board-domain b.example.org", err: "need --dashboard-host"},
		{args: "--dashboard-host dash.example.com --board-domain example.com", err: "overlap"},
		{args: "--dashboard-host Dash.Example.com", err: "lowercase"},
		{args: "--dashboard-host dash.example.com --dashboard-addr 0.0.0.0:8080", err: "loopback"},
		{args: "--admin-mcp-host mcp.example.com", listeners: []string{"admin MCP 127.0.0.1:8084"}},
		{args: "--dashboard-host dash.example.com --admin-mcp-host mcp.example.com --admin-mcp-addr 127.0.0.1:9084",
			listeners: []string{"dashboard 127.0.0.1:8080", "admin MCP 127.0.0.1:9084"}},
		{args: "--dashboard-host dash.example.com --admin-mcp-host dash.example.com", err: "overlap"},
		{args: "--dashboard-host dash.example.com --admin-mcp-host mcp.dash.example.com", err: "overlap"},
		{args: "--dashboard-host dash.example.com --board-domain b.example.org --admin-mcp-host b.example.org", err: "overlap"},
		{args: "--dashboard-host dash.example.com --admin-mcp-host mcp.example.com --admin-mcp-addr 0.0.0.0:8084", err: "loopback"},
		{args: "--admin-mcp-host mcp.example.com --admin-mcp-addr 192.0.2.1:8084", err: "loopback"},
		{args: "--admin-mcp-host MCP.example.com", err: "lowercase"},
		{args: "--dashboard-host dash.example.com --admin-mcp-host Mcp.example.com", err: "lowercase"},
		{args: "--admin-mcp-addr 0.0.0.0:8084"}, // without a host the admin MCP is off, and so is its listener
		{args: "--nope", err: "not defined"},
		{args: "extra", err: "unexpected"},
	}
	for _, tt := range tests {
		c, err := doctorServeFlags(strings.Fields(tt.args))
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%q: err %v, want %q", tt.args, err, tt.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tt.args, err)
			continue
		}
		var got []string
		for _, l := range c.Listeners {
			got = append(got, l.Name+" "+l.Addr)
		}
		if strings.Join(got, ",") != strings.Join(tt.listeners, ",") {
			t.Errorf("%q: listeners %v, want %v", tt.args, got, tt.listeners)
		}
	}
}
