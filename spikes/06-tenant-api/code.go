package main

// The code route, added for spike 09 (S5): a control room fetches its
// project's code as a git bundle from wsm's git custody. It is off unless
// code_socket is set, so spikes 06 and 07 run as before.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// maxCodeBundle caps a bundle the tenant API passes on.
const maxCodeBundle = 512 << 20

var branchRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)

func validBranch(b string) bool {
	if !branchRE.MatchString(b) || strings.Contains(b, "..") || strings.HasSuffix(b, ".") || strings.HasSuffix(b, "/") {
		return false
	}
	for _, c := range strings.Split(b, "/") {
		if c == "" || strings.HasPrefix(c, ".") || strings.HasSuffix(c, ".lock") {
			return false
		}
	}
	return true
}

// codeBundle answers GET /v1/tenant/code/bundle?branch=<branch>. The
// project is the one the peer check matched, never a value the control
// room sends; the custody service checks that the caller is this server.
func (h *tenantHandler) codeBundle(rc *reqCtx) {
	sock := h.s.cfg.CodeSocket
	if sock == "" {
		rc.deny(http.StatusNotFound, http.StatusText(http.StatusNotFound))
		return
	}
	q := rc.r.URL.Query()
	branch := q.Get("branch")
	if len(q) != 1 || len(q["branch"]) != 1 || !validBranch(branch) {
		rc.deny(http.StatusBadRequest, "want exactly branch=<branch>")
		return
	}
	rc.rec.Reason = "branch " + branch
	if !rc.allow() {
		return
	}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		ResponseHeaderTimeout: 10 * time.Minute,
	}}
	u := "http://custody/code/bundle?project=" + url.QueryEscape(h.t.Project) + "&branch=" + url.QueryEscape(branch)
	req, err := http.NewRequestWithContext(rc.r.Context(), http.MethodGet, u, nil)
	end := rc.rec
	end.Decision, end.Time = "end", ""
	if err == nil {
		var resp *http.Response
		resp, err = client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			end.Status = resp.StatusCode
			if resp.StatusCode != http.StatusOK {
				msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				writeJSON(rc.w, resp.StatusCode, apiError{"code: " + strings.TrimSpace(sanitize(string(msg)))})
			} else {
				rc.w.Header().Set("Content-Type", "application/x-git-bundle")
				rc.w.WriteHeader(http.StatusOK)
				n, cerr := io.Copy(rc.w, io.LimitReader(resp.Body, maxCodeBundle))
				end.Reason = fmt.Sprintf("branch %s, %d bytes", branch, n)
				if cerr != nil {
					end.Reason += ", cut: " + cerr.Error()
				}
			}
		}
	}
	if err != nil {
		end.Status, end.Reason = http.StatusBadGateway, "custody unavailable"
		writeJSON(rc.w, http.StatusBadGateway, apiError{"custody unavailable"})
	}
	if werr := h.s.audit.Write(end); werr != nil {
		h.s.log.Printf("project=%s code end: %v", h.t.Project, werr)
	}
}

// sanitize keeps printable ASCII, for error text from another process.
func sanitize(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}
