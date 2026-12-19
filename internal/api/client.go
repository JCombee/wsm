package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/coder/websocket"
)

// maxResponseBody caps a response body read by the client.
const maxResponseBody = 4 << 20

// Client talks to the manager's API.
type Client struct {
	http *http.Client
}

// NewClient returns a client for the API socket at path.
func NewClient(path string) *Client {
	return NewClientDialer(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	})
}

// NewClientDialer returns a client that connects with dial.
func NewClientDialer(dial func(ctx context.Context) (net.Conn, error)) *Client {
	return &Client{http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dial(ctx)
			if err != nil {
				return nil, fmt.Errorf("connect to wsm: %w", err)
			}
			return conn, nil
		},
		DisableCompression: true,
	}}}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://wsm"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponseBody {
		return fmt.Errorf("response exceeds %d bytes", maxResponseBody)
	}
	if resp.StatusCode >= 300 {
		var e Error
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s", e.Error)
		}
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func sandboxPath(project, sandbox string) string {
	return "/v1/projects/" + url.PathEscape(project) + "/sandboxes/" + url.PathEscape(sandbox)
}

// Projects lists all projects.
func (c *Client) Projects(ctx context.Context) ([]Project, error) {
	var out []Project
	err := c.do(ctx, http.MethodGet, "/v1/projects", nil, &out)
	return out, err
}

// CreateProject creates a project.
func (c *Client) CreateProject(ctx context.Context, req CreateProjectRequest) (Project, error) {
	var out Project
	err := c.do(ctx, http.MethodPost, "/v1/projects", req, &out)
	return out, err
}

// ProjectImage builds or pulls a project's image now.
func (c *Client) ProjectImage(ctx context.Context, project string) (ProjectImage, error) {
	var out ProjectImage
	err := c.do(ctx, http.MethodPost, "/v1/projects/"+url.PathEscape(project)+"/image", nil, &out)
	return out, err
}

// DeployKey returns the public deploy key of a project with a repository.
func (c *Client) DeployKey(ctx context.Context, project string) (DeployKey, error) {
	var out DeployKey
	err := c.do(ctx, http.MethodGet, "/v1/projects/"+url.PathEscape(project)+"/key", nil, &out)
	return out, err
}

// SetMaxSandboxes changes a project's sandbox maximum.
func (c *Client) SetMaxSandboxes(ctx context.Context, project string, n int) (Project, error) {
	var out Project
	err := c.do(ctx, http.MethodPatch, "/v1/projects/"+url.PathEscape(project), UpdateProjectRequest{MaxSandboxes: &n}, &out)
	return out, err
}

// RecreateSandbox makes a sandbox's pod and container again (ADR 0034).
func (c *Client) RecreateSandbox(ctx context.Context, project, sandbox string) error {
	return c.do(ctx, http.MethodPost, sandboxPath(project, sandbox)+"/recreate", nil, nil)
}

// ProjectConfig returns a project's config document as YAML and its
// revision.
func (c *Client) ProjectConfig(ctx context.Context, project string) (yaml []byte, revision string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://wsm"+configPath(project), nil)
	if err != nil {
		return nil, "", err
	}
	data, h, err := c.doRaw(req)
	return data, h.Get("X-Config-Revision"), err
}

// ApplyProjectConfig applies a config document. A non-empty revision is
// the one the document is based on; with dryRun nothing changes.
func (c *Client) ApplyProjectConfig(ctx context.Context, project string, yaml []byte, revision string, dryRun bool) (ConfigApplied, error) {
	path := configPath(project)
	if dryRun {
		path += "?dry_run=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://wsm"+path, bytes.NewReader(yaml))
	if err != nil {
		return ConfigApplied{}, err
	}
	req.Header.Set("Content-Type", "text/yaml; charset=utf-8")
	if revision != "" {
		req.Header.Set("If-Match", revision)
	}
	var out ConfigApplied
	data, _, err := c.doRaw(req)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// doRaw sends req and returns the body and headers of a successful
// answer; an error answer becomes the error its JSON carries.
func (c *Client) doRaw(req *http.Request) ([]byte, http.Header, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxResponseBody {
		return nil, nil, fmt.Errorf("response exceeds %d bytes", maxResponseBody)
	}
	if resp.StatusCode >= 300 {
		var e Error
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return nil, nil, fmt.Errorf("%s", e.Error)
		}
		return nil, nil, fmt.Errorf("%s %s: %s", req.Method, req.URL.Path, resp.Status)
	}
	return data, resp.Header, nil
}

// ControlRooms lists every project's control room.
func (c *Client) ControlRooms(ctx context.Context) ([]ControlRoom, error) {
	var out []ControlRoom
	err := c.do(ctx, http.MethodGet, "/v1/controlrooms", nil, &out)
	return out, err
}

func controlRoomPath(project string) string {
	return "/v1/projects/" + url.PathEscape(project) + "/controlroom"
}

// CreateControlRoom gives a project its control-room user and tenant
// socket.
func (c *Client) CreateControlRoom(ctx context.Context, project string) (ControlRoom, error) {
	var out ControlRoom
	err := c.do(ctx, http.MethodPost, controlRoomPath(project), nil, &out)
	return out, err
}

// ControlRoom returns a project's control room.
func (c *Client) ControlRoom(ctx context.Context, project string) (ControlRoom, error) {
	var out ControlRoom
	err := c.do(ctx, http.MethodGet, controlRoomPath(project), nil, &out)
	return out, err
}

// SetEnvDeny replaces the env_deny list of a project's control room.
func (c *Client) SetEnvDeny(ctx context.Context, project string, names []string) (ControlRoom, error) {
	if names == nil {
		names = []string{}
	}
	var out ControlRoom
	err := c.do(ctx, http.MethodPut, controlRoomPath(project)+"/env-deny", EnvDenyRequest{Names: names}, &out)
	return out, err
}

// SetControlRoomEgress replaces the egress allowlist (CIDR:PORT strings)
// and the DNS switch of a project's control room.
func (c *Client) SetControlRoomEgress(ctx context.Context, project string, allow []string, dns bool) (ControlRoom, error) {
	if allow == nil {
		allow = []string{}
	}
	var out ControlRoom
	err := c.do(ctx, http.MethodPut, controlRoomPath(project)+"/egress", EgressRequest{Allow: allow, DNS: dns}, &out)
	return out, err
}

// SetControlRoomImages records the approved image IDs of a project's
// control room.
func (c *Client) SetControlRoomImages(ctx context.Context, project, image, s3Image string) (ControlRoom, error) {
	var out ControlRoom
	err := c.do(ctx, http.MethodPut, controlRoomPath(project)+"/images", ImagesRequest{Image: image, S3Image: s3Image}, &out)
	return out, err
}

// BuildControlRoomImages builds the control room image and pulls the
// object store image, and returns their IDs. It takes minutes.
func (c *Client) BuildControlRoomImages(ctx context.Context) (BuiltImages, error) {
	var out BuiltImages
	err := c.do(ctx, http.MethodPost, "/v1/controlrooms/build", nil, &out)
	return out, err
}

// ControlRoomBoard checks whether a project's control room's Paperclip is
// ready.
func (c *Client) ControlRoomBoard(ctx context.Context, project string) (BoardStatus, error) {
	var out BoardStatus
	err := c.do(ctx, http.MethodGet, controlRoomPath(project)+"/board", nil, &out)
	return out, err
}

// ProvisionControlRoom has a project's control room's Paperclip seed the
// stack's company and the owner, waiting up to wait for the board, and
// returns the company's ID.
func (c *Client) ProvisionControlRoom(ctx context.Context, project string, wait time.Duration) (Provisioned, error) {
	var out Provisioned
	path := fmt.Sprintf("%s/provision?wait=%d", controlRoomPath(project), int(wait.Seconds()))
	err := c.do(ctx, http.MethodPost, path, nil, &out)
	return out, err
}

// StartControlRoom starts the pod of a project's control room; it returns
// before the pod is up.
func (c *Client) StartControlRoom(ctx context.Context, project string) error {
	return c.do(ctx, http.MethodPost, controlRoomPath(project)+"/start", nil, nil)
}

// StopControlRoom stops the pod of a project's control room.
func (c *Client) StopControlRoom(ctx context.Context, project string) error {
	return c.do(ctx, http.MethodPost, controlRoomPath(project)+"/stop", nil, nil)
}

// DeleteControlRoom removes a project's control-room user and tenant
// socket.
func (c *Client) DeleteControlRoom(ctx context.Context, project string) error {
	return c.do(ctx, http.MethodDelete, controlRoomPath(project), nil, nil)
}

// DeleteProject deletes a project with all its sandboxes.
func (c *Client) DeleteProject(ctx context.Context, project string) error {
	return c.do(ctx, http.MethodDelete, "/v1/projects/"+url.PathEscape(project), nil, nil)
}

// Blocks lists the ceilings of a project.
func (c *Client) Blocks(ctx context.Context, project string) ([]Block, error) {
	var out []Block
	err := c.do(ctx, http.MethodGet, blocksPath(project), nil, &out)
	return out, err
}

// SetBlock sets the ceiling of a project for a block and waits until every
// instance it names is ready.
func (c *Client) SetBlock(ctx context.Context, project, block string, req SetBlockRequest) (Block, error) {
	var out Block
	err := c.do(ctx, http.MethodPut, blocksPath(project)+"/"+url.PathEscape(block), req, &out)
	return out, err
}

// RemoveBlock removes the ceiling of a project for a block.
func (c *Client) RemoveBlock(ctx context.Context, project, block string) error {
	return c.do(ctx, http.MethodDelete, blocksPath(project)+"/"+url.PathEscape(block), nil, nil)
}

// Services lists the shared service instances with their live state.
func (c *Client) Services(ctx context.Context) ([]Service, error) {
	var out []Service
	err := c.do(ctx, http.MethodGet, "/v1/services", nil, &out)
	return out, err
}

// Sandboxes lists sandboxes, of one project when project is not empty.
func (c *Client) Sandboxes(ctx context.Context, project string) ([]Sandbox, error) {
	path := "/v1/sandboxes"
	if project != "" {
		path += "?" + url.Values{"project": {project}}.Encode()
	}
	var out []Sandbox
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// CreateSandbox creates a sandbox in a project.
func (c *Client) CreateSandbox(ctx context.Context, project, sandbox string) (Sandbox, error) {
	var out Sandbox
	err := c.do(ctx, http.MethodPost, "/v1/projects/"+url.PathEscape(project)+"/sandboxes",
		CreateSandboxRequest{Slug: sandbox}, &out)
	return out, err
}

// StartSandbox starts a sandbox.
func (c *Client) StartSandbox(ctx context.Context, project, sandbox string) error {
	return c.do(ctx, http.MethodPost, sandboxPath(project, sandbox)+"/start", nil, nil)
}

// StopSandbox stops a sandbox.
func (c *Client) StopSandbox(ctx context.Context, project, sandbox string) error {
	return c.do(ctx, http.MethodPost, sandboxPath(project, sandbox)+"/stop", nil, nil)
}

// DeleteSandbox deletes a sandbox.
func (c *Client) DeleteSandbox(ctx context.Context, project, sandbox string) error {
	return c.do(ctx, http.MethodDelete, sandboxPath(project, sandbox), nil, nil)
}

// Terminal opens a terminal WebSocket to a running sandbox.
func (c *Client) Terminal(ctx context.Context, project, sandbox string, rows, cols int) (*websocket.Conn, error) {
	q := url.Values{"rows": {strconv.Itoa(rows)}, "cols": {strconv.Itoa(cols)}}
	ws, resp, err := websocket.Dial(ctx, "ws://wsm"+sandboxPath(project, sandbox)+"/terminal?"+q.Encode(),
		&websocket.DialOptions{HTTPClient: c.http})
	if err != nil {
		if resp != nil && resp.Body != nil {
			var e Error
			data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
			if json.Unmarshal(data, &e) == nil && e.Error != "" {
				return nil, fmt.Errorf("%s", e.Error)
			}
		}
		return nil, err
	}
	return ws, nil
}

// Enroll creates a one-time passkey registration link.
func (c *Client) Enroll(ctx context.Context) (EnrollLink, error) {
	var out EnrollLink
	err := c.do(ctx, http.MethodPost, "/v1/auth/enroll", nil, &out)
	return out, err
}
