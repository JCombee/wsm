package custody

// A minimal libpod REST client for exec, taken from spike 06's pexec.go
// (which took it from wsm's internal/podman, ADR 0003). Everything the
// Podman socket returns is untrusted: bodies are size limited.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"time"
)

const (
	podmanAPI         = "v5.0.0"
	maxPodmanResponse = 1 << 20
	// execUser is the sandbox's non-root user (CLAUDE.md invariant 9).
	execUser = "1000:1000"
)

// PodmanSource takes bundles out of sandboxes through each project's
// Podman socket, as wsm does for seeding (ADR 0010).
type PodmanSource struct {
	// SocketDir holds <linux user>/podman.sock per project.
	SocketDir string
}

// Bundle runs "git -C <dir> bundle create - refs/heads/<branch>" in the
// sandbox's work container as 1000:1000, with a fixed argv and no shell,
// and copies stdout to w. w's error (such as ErrTooLarge) ends the exec.
func (s PodmanSource) Bundle(ctx context.Context, id Identity, dir, branch string, w io.Writer) error {
	if err := id.Check(); err != nil {
		return err
	}
	if !safePath.MatchString(dir) || ValidBranch(branch) != nil {
		return errors.New("invalid bundle arguments")
	}
	c := newPodmanClient(filepath.Join(s.SocketDir, id.LinuxUser, "podman.sock"))
	defer c.close()
	cfg := execConfig{AttachStdout: true, AttachStderr: true, User: execUser, WorkingDir: "/",
		Cmd: []string{"git", "-C", dir, "bundle", "create", "-", "refs/heads/" + branch}}
	var created struct {
		ID string `json:"Id"`
	}
	container := id.Pod + "-work"
	if err := c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(container)+"/exec", cfg, &created); err != nil {
		return err
	}
	conn, err := c.hijack(ctx, "/exec/"+url.PathEscape(created.ID)+"/start", map[string]bool{"Detach": false, "Tty": false})
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	stderr := &tail{max: 2048}
	if err := demux(conn, func(stream byte, p []byte) error {
		if stream == 1 {
			_, err := w.Write(p)
			return err
		}
		stderr.Write(p)
		return nil
	}); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("exec: %w", ctx.Err())
		}
		return err
	}
	code, err := c.wait(ctx, created.ID)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("git bundle create exited %d: %s", code, stderr)
	}
	return nil
}

type execConfig struct {
	AttachStdin  bool     `json:"AttachStdin"`
	AttachStdout bool     `json:"AttachStdout"`
	AttachStderr bool     `json:"AttachStderr"`
	Tty          bool     `json:"Tty"`
	Privileged   bool     `json:"Privileged"`
	User         string   `json:"User"`
	Cmd          []string `json:"Cmd"`
	WorkingDir   string   `json:"WorkingDir,omitempty"`
}

type podmanClient struct {
	socket string
	http   *http.Client
}

func newPodmanClient(socket string) *podmanClient {
	c := &podmanClient{socket: socket}
	c.http = &http.Client{Transport: &http.Transport{
		DialContext:           func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx) },
		DisableCompression:    true,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
	}}
	return c
}

func (c *podmanClient) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.socket)
	if err != nil {
		return nil, fmt.Errorf("dial podman: %w", err)
	}
	return conn, nil
}

func (c *podmanClient) close() { c.http.CloseIdleConnections() }

func podmanURL(path string) string { return "http://podman/" + podmanAPI + "/libpod" + path }

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return data, nil
}

func podmanError(status int, body []byte) error {
	var b struct {
		Message string `json:"message"`
	}
	msg := http.StatusText(status)
	if json.Unmarshal(body, &b) == nil && b.Message != "" {
		msg = b.Message
	}
	return fmt.Errorf("podman api: status %d: %s", status, Sanitize(clip(msg, 512)))
}

func (c *podmanClient) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, podmanURL(path), body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := readLimited(resp.Body, maxPodmanResponse)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %w", method, path, podmanError(resp.StatusCode, data))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

type hijackedConn struct {
	net.Conn
	r *bufio.Reader
}

func (h *hijackedConn) Read(p []byte) (int, error) { return h.r.Read(p) }

func (c *podmanClient) hijack(ctx context.Context, path string, in any) (*hijackedConn, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, podmanURL(path), bytes.NewReader(b))
	if err != nil {
		conn.Close()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	} else {
		conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("POST %s: %w", path, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("POST %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		data, _ := readLimited(resp.Body, maxPodmanResponse)
		conn.Close()
		return nil, fmt.Errorf("POST %s: %w", path, podmanError(resp.StatusCode, data))
	}
	conn.SetDeadline(time.Time{})
	return &hijackedConn{Conn: conn, r: br}, nil
}

func (c *podmanClient) wait(ctx context.Context, id string) (int, error) {
	for {
		var st struct {
			Running  bool `json:"Running"`
			ExitCode int  `json:"ExitCode"`
		}
		if err := c.do(ctx, http.MethodGet, "/exec/"+url.PathEscape(id)+"/json", nil, &st); err != nil {
			return 0, err
		}
		if !st.Running {
			return st.ExitCode, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// demux splits Podman's multiplexed exec stream: each frame has an 8-byte
// header with the stream (1 stdout, 2 stderr), three zero bytes and a
// big-endian uint32 size.
func demux(r io.Reader, fn func(stream byte, p []byte) error) error {
	var hdr [8]byte
	buf := make([]byte, 32<<10)
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read frame header: %w", err)
		}
		if (hdr[0] != 1 && hdr[0] != 2) || hdr[1] != 0 || hdr[2] != 0 || hdr[3] != 0 {
			return fmt.Errorf("malformed frame header %x", hdr)
		}
		size := int64(binary.BigEndian.Uint32(hdr[4:]))
		for size > 0 {
			n := min(size, int64(len(buf)))
			if _, err := io.ReadFull(r, buf[:n]); err != nil {
				return fmt.Errorf("read frame payload: %w", err)
			}
			if err := fn(hdr[0], buf[:n]); err != nil {
				return err
			}
			size -= n
		}
	}
}
