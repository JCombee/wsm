package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// httpsAsHTTP lets the client (and its cookie jar) see https URLs, as a
// browser behind Caddy would, while the bytes go as plain HTTP to the front
// door's loopback listener.
type httpsAsHTTP struct{ base http.RoundTripper }

func (h httpsAsHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" {
		r = r.Clone(r.Context())
		r.URL.Scheme = "http"
	}
	return h.base.RoundTrip(r)
}

// web is an HTTP client that sends every host to the front door and keeps
// everything it receives, so the end can scan it for secrets.
type web struct {
	c    *http.Client
	mu   sync.Mutex
	seen bytes.Buffer
}

func newWeb(addr string, jar http.CookieJar) *web {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{Proxy: nil, MaxResponseHeaderBytes: 1 << 20,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		}}
	return &web{c: &http.Client{Transport: httpsAsHTTP{tr}, Jar: jar, Timeout: 90 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type call struct {
	method, url string
	body        any
	hdr         http.Header
	cookies     []*http.Cookie
}

type answer struct {
	status int
	header http.Header
	body   string
	err    error
}

func (a answer) cookie(name string) *http.Cookie {
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (w *web) do(c call) answer {
	var body io.Reader
	switch b := c.body.(type) {
	case nil:
	case string:
		body = strings.NewReader(b)
	case []byte:
		body = bytes.NewReader(b)
	default:
		data, _ := json.Marshal(b)
		body = bytes.NewReader(data)
	}
	if c.method == "" {
		c.method = http.MethodGet
	}
	req, err := http.NewRequest(c.method, c.url, body)
	if err != nil {
		return answer{err: err}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vs := range c.hdr {
		req.Header.Del(k)
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	resp, err := w.c.Do(req)
	if err != nil {
		return answer{err: err}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	w.mu.Lock()
	for k, vs := range resp.Header {
		w.seen.WriteString(k + ": " + strings.Join(vs, ", ") + "\n")
	}
	w.seen.Write(data)
	w.mu.Unlock()
	return answer{status: resp.StatusCode, header: resp.Header, body: string(data)}
}

// keep records received bytes from outside do (WebSocket frames).
func (w *web) keep(s string) {
	w.mu.Lock()
	w.seen.WriteString(s)
	w.mu.Unlock()
}

func (w *web) received() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seen.String()
}
