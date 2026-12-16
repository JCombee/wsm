package adminmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/JCombee/wsm/internal/api"
	"github.com/JCombee/wsm/internal/db"
)

// Backend is what the tools run on. *api.Client is one: the server gives
// it an in-process client of the manager's own API handlers, so a tool
// has the same validation as the CLI (ADR 0033). The interface has no
// method for deleting, custody, push review, blocks, env-deny, egress,
// the audit log or admin tokens: those are not tools.
type Backend interface {
	Status(ctx context.Context) (api.Status, error)
	Projects(ctx context.Context) ([]api.Project, error)
	ProjectStatus(ctx context.Context, project string) (api.ProjectStatus, error)
	CreateProject(ctx context.Context, req api.CreateProjectRequest) (api.Project, error)
	ProjectImage(ctx context.Context, project string) (api.ProjectImage, error)
	DeployKey(ctx context.Context, project string) (api.DeployKey, error)

	ControlRooms(ctx context.Context) ([]api.ControlRoom, error)
	ControlRoom(ctx context.Context, project string) (api.ControlRoom, error)
	ControlRoomBoard(ctx context.Context, project string) (api.BoardStatus, error)
	CreateControlRoom(ctx context.Context, project string) (api.ControlRoom, error)
	BuildControlRoomImages(ctx context.Context) (api.BuiltImages, error)
	SetControlRoomImages(ctx context.Context, project, image, s3Image string) (api.ControlRoom, error)
	StartControlRoom(ctx context.Context, project string) error
	StopControlRoom(ctx context.Context, project string) error
	ProvisionControlRoom(ctx context.Context, project string, wait time.Duration) (api.Provisioned, error)

	Sandboxes(ctx context.Context, project string) ([]api.Sandbox, error)
	CreateSandbox(ctx context.Context, project, sandbox string) (api.Sandbox, error)
	StartSandbox(ctx context.Context, project, sandbox string) error
	StopSandbox(ctx context.Context, project, sandbox string) error
}

// maxToolRun bounds the work of a job. A job keeps running when the client
// goes away, as the CLI's request does not stop either.
const maxToolRun = 30 * time.Minute

// maxProvisionWait is the longest wait_seconds of controlroom_provision.
const maxProvisionWait = 30 * 60

// tool is one admin tool.
type tool struct {
	name, description string
	schema            json.RawMessage
	readOnly          bool
	// run is a quick tool.
	run func(ctx context.Context, b Backend, args json.RawMessage) (any, error)
	// prep is a long tool, one that can take minutes (ADR 0033, point 9). It
	// validates the arguments at once and returns the work, which runs as a
	// background job. A tool has run, prep or runS.
	prep func(b Backend, args json.RawMessage) (prepared, error)
	// runS is a tool about the server's own state, such as the jobs.
	runS func(ctx context.Context, s *Server, args json.RawMessage) (any, error)
}

// errArgs marks arguments the caller has to fix.
var errArgs = errors.New("invalid arguments")

func argErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errArgs, fmt.Sprintf(format, a...))
}

// decodeArgs parses the arguments strictly into v: one JSON object with
// known keys only. Missing arguments count as {}.
func decodeArgs(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		raw = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return argErr("%v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return argErr("trailing data after the arguments")
	}
	return nil
}

const (
	noArgs      = `{"type":"object","properties":{},"additionalProperties":false}`
	projectArgs = `{"type":"object","properties":{"project":{"type":"string","description":"the project's slug"}},"required":["project"],"additionalProperties":false}`
	sandboxArgs = `{"type":"object","properties":{"project":{"type":"string","description":"the project's slug"},"sandbox":{"type":"string","description":"the sandbox's slug"}},"required":["project","sandbox"],"additionalProperties":false}`
)

// projectOnly is the arguments of the tools that take a project.
type projectOnly struct {
	Project string `json:"project"`
}

type sandboxTarget struct {
	Project string `json:"project"`
	Sandbox string `json:"sandbox"`
}

func (a projectOnly) check() error {
	if a.Project == "" {
		return argErr("project is required")
	}
	return nil
}

func (a sandboxTarget) check() error {
	if a.Project == "" || a.Sandbox == "" {
		return argErr("project and sandbox are required")
	}
	return nil
}

// withProject runs fn for a tool whose only argument is a project.
func withProject(fn func(ctx context.Context, b Backend, project string) (any, error)) func(context.Context, Backend, json.RawMessage) (any, error) {
	return func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
		var a projectOnly
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if err := a.check(); err != nil {
			return nil, err
		}
		return fn(ctx, b, a.Project)
	}
}

// prepProject is withProject for a long tool: the project is checked now,
// fn runs in the job.
func prepProject(fn func(ctx context.Context, b Backend, project string) (any, error)) func(Backend, json.RawMessage) (prepared, error) {
	return func(b Backend, raw json.RawMessage) (prepared, error) {
		var a projectOnly
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if err := a.check(); err != nil {
			return nil, err
		}
		return func(ctx context.Context) (any, error) { return fn(ctx, b, a.Project) }, nil
	}
}

// withSandbox runs fn for a tool that takes a project and a sandbox.
func withSandbox(fn func(ctx context.Context, b Backend, project, sandbox string) error, done string) func(context.Context, Backend, json.RawMessage) (any, error) {
	return func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
		var a sandboxTarget
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if err := a.check(); err != nil {
			return nil, err
		}
		if err := fn(ctx, b, a.Project, a.Sandbox); err != nil {
			return nil, err
		}
		return map[string]any{"project": a.Project, "sandbox": a.Sandbox, "result": done}, nil
	}
}

// emptyIfNil keeps a list a JSON array.
func emptyIfNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// tools is the fixed toolset (ADR 0033). TestToolSet pins its names.
func tools() []tool {
	return []tool{
		{name: "status", description: "Show wsm's version, its front-door hosts and how many passkeys are enrolled.",
			schema: json.RawMessage(noArgs), readOnly: true,
			run: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
				if err := decodeArgs(raw, &struct{}{}); err != nil {
					return nil, err
				}
				return b.Status(ctx)
			}},
		{name: "projects_list", description: "List the projects.",
			schema: json.RawMessage(noArgs), readOnly: true,
			run: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
				if err := decodeArgs(raw, &struct{}{}); err != nil {
					return nil, err
				}
				ps, err := b.Projects(ctx)
				return map[string]any{"projects": emptyIfNil(ps)}, err
			}},
		{name: "project_status", description: "Show a project's image, whether the image is present, its sandbox count against the maximum, and whether it has a repository and a deploy key.",
			schema: json.RawMessage(projectArgs), readOnly: true,
			run: withProject(func(ctx context.Context, b Backend, p string) (any, error) { return b.ProjectStatus(ctx, p) })},
		{name: "controlrooms_list", description: "List the control rooms.",
			schema: json.RawMessage(noArgs), readOnly: true,
			run: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
				if err := decodeArgs(raw, &struct{}{}); err != nil {
					return nil, err
				}
				crs, err := b.ControlRooms(ctx)
				return map[string]any{"controlrooms": emptyIfNil(crs)}, err
			}},
		{name: "controlroom_status", description: "Show a project's control room, with the state of its board.",
			schema: json.RawMessage(projectArgs), readOnly: true,
			run: withProject(func(ctx context.Context, b Backend, p string) (any, error) {
				cr, err := b.ControlRoom(ctx, p)
				if err != nil {
					return nil, err
				}
				out := map[string]any{"controlroom": cr}
				if board, err := b.ControlRoomBoard(ctx, p); err != nil {
					// A board that cannot be asked is a state, not a failure.
					out["board"] = api.BoardStatus{Port: cr.BoardPort, Status: "unknown", Detail: shorten(err.Error())}
				} else {
					out["board"] = board
				}
				return out, nil
			})},
		{name: "sandboxes_list", description: "List the sandboxes, of one project or of all.",
			schema:   json.RawMessage(`{"type":"object","properties":{"project":{"type":"string","description":"a project's slug; omit for all projects"}},"additionalProperties":false}`),
			readOnly: true,
			run: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
				var a projectOnly
				if err := decodeArgs(raw, &a); err != nil {
					return nil, err
				}
				sbs, err := b.Sandboxes(ctx, a.Project)
				return map[string]any{"sandboxes": emptyIfNil(sbs)}, err
			}},

		{name: "project_create", description: "Create a project: a Linux user, a ceiling with default limits, and either a registry image or a Containerfile. " +
			"Give exactly one of image and containerfile (its content, as text). With repo, the project gets a deploy key (see project_key).",
			schema: json.RawMessage(`{"type":"object","properties":{
				"slug":{"type":"string","description":"the project's slug"},
				"name":{"type":"string","description":"display name; default: the slug"},
				"image":{"type":"string","description":"a workspace image from a public registry"},
				"containerfile":{"type":"string","description":"the content of a Containerfile to build the workspace image from"},
				"repo":{"type":"string","description":"git repository over SSH: ssh://user@host[:port]/path or user@host:path"},
				"branch":{"type":"string","description":"base branch of the repository; default main"},
				"app_port":{"type":"integer","description":"port the app listens on in the sandbox, for the preview; default: no preview"}
			},"required":["slug"],"additionalProperties":false}`),
			run: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
				var a struct {
					Slug          string `json:"slug"`
					Name          string `json:"name"`
					Image         string `json:"image"`
					Containerfile string `json:"containerfile"`
					Repo          string `json:"repo"`
					Branch        string `json:"branch"`
					AppPort       int    `json:"app_port"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return nil, err
				}
				if a.Slug == "" {
					return nil, argErr("slug is required")
				}
				if (a.Image == "") == (a.Containerfile == "") {
					return nil, argErr("give exactly one of image and containerfile")
				}
				if a.Branch != "" && a.Repo == "" {
					return nil, argErr("branch needs repo")
				}
				if len(a.Containerfile) > db.MaxContainerfile || !utf8.ValidString(a.Containerfile) {
					return nil, argErr("containerfile must be valid UTF-8 of at most %d bytes", db.MaxContainerfile)
				}
				return b.CreateProject(ctx, api.CreateProjectRequest{Slug: a.Slug, Name: a.Name, Image: a.Image,
					Containerfile: a.Containerfile, RepoURL: a.Repo, BaseBranch: a.Branch, AppPort: a.AppPort})
			}},
		{name: "project_image", description: "Build or pull a project's image. A build can take minutes, so this starts a background job and returns its ID at once; follow it with job_status.",
			schema: json.RawMessage(projectArgs),
			prep:   prepProject(func(ctx context.Context, b Backend, p string) (any, error) { return b.ProjectImage(ctx, p) })},
		{name: "project_key", description: "Show the public deploy key of a project with a repository. Add it to the repository as a deploy key.",
			schema: json.RawMessage(projectArgs), readOnly: true,
			run: withProject(func(ctx context.Context, b Backend, p string) (any, error) { return b.DeployKey(ctx, p) })},

		{name: "controlroom_create", description: "Create a project's control room (its Linux user and ceiling). It does not start it.",
			schema: json.RawMessage(projectArgs),
			run:    withProject(func(ctx context.Context, b Backend, p string) (any, error) { return b.CreateControlRoom(ctx, p) })},
		{name: "controlroom_build", description: "Build the control room images and pull the object store image. It takes minutes, so this starts a background job and returns its ID at once; " +
			"job_status gives the image IDs when it is done. A build that is already running is returned, not started twice. It approves nothing: " +
			"give the image IDs to controlroom_images for each project.",
			schema: json.RawMessage(noArgs),
			prep: func(b Backend, raw json.RawMessage) (prepared, error) {
				if err := decodeArgs(raw, &struct{}{}); err != nil {
					return nil, err
				}
				return func(ctx context.Context) (any, error) { return b.BuildControlRoomImages(ctx) }, nil
			}},
		{name: "controlroom_images", description: "Approve the image IDs (64 hex characters each) a project's control room runs, as returned by controlroom_build. A running pod keeps its images until it starts again.",
			schema: json.RawMessage(`{"type":"object","properties":{
				"project":{"type":"string","description":"the project's slug"},
				"image":{"type":"string","description":"the control room image ID"},
				"s3_image":{"type":"string","description":"the object store image ID"}
			},"required":["project","image","s3_image"],"additionalProperties":false}`),
			run: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
				var a struct {
					Project string `json:"project"`
					Image   string `json:"image"`
					S3Image string `json:"s3_image"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return nil, err
				}
				if a.Project == "" || a.Image == "" || a.S3Image == "" {
					return nil, argErr("project, image and s3_image are required")
				}
				return b.SetControlRoomImages(ctx, a.Project, a.Image, a.S3Image)
			}},
		{name: "controlroom_start", description: "Start a project's control room pod. It first copies the approved images to the control room's user, which takes minutes, " +
			"so this starts a background job and returns its ID at once; follow it with job_status, then with controlroom_status until the board is up.",
			schema: json.RawMessage(projectArgs),
			prep: prepProject(func(ctx context.Context, b Backend, p string) (any, error) {
				if err := b.StartControlRoom(ctx, p); err != nil {
					return nil, err
				}
				return map[string]any{"project": p, "result": "starting"}, nil
			})},
		{name: "controlroom_stop", description: "Stop a project's control room pod.",
			schema: json.RawMessage(projectArgs),
			run: withProject(func(ctx context.Context, b Backend, p string) (any, error) {
				if err := b.StopControlRoom(ctx, p); err != nil {
					return nil, err
				}
				return map[string]any{"project": p, "result": "stopped"}, nil
			})},
		{name: "controlroom_provision", description: "Have the control room's Paperclip seed the stack's company and the owner. The board must be ready; wait_seconds waits for it. " +
			"This starts a background job and returns its ID at once; follow it with job_status.",
			schema: json.RawMessage(`{"type":"object","properties":{
				"project":{"type":"string","description":"the project's slug"},
				"wait_seconds":{"type":"integer","minimum":0,"maximum":1800,"description":"how long to wait for the board; default 0"}
			},"required":["project"],"additionalProperties":false}`),
			prep: func(b Backend, raw json.RawMessage) (prepared, error) {
				var a struct {
					Project     string `json:"project"`
					WaitSeconds int    `json:"wait_seconds"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return nil, err
				}
				if a.Project == "" {
					return nil, argErr("project is required")
				}
				if a.WaitSeconds < 0 || a.WaitSeconds > maxProvisionWait {
					return nil, argErr("wait_seconds must be 0 to %d", maxProvisionWait)
				}
				return func(ctx context.Context) (any, error) {
					return b.ProvisionControlRoom(ctx, a.Project, time.Duration(a.WaitSeconds)*time.Second)
				}, nil
			}},

		{name: "sandbox_create", description: "Create a sandbox in a project. It does not start it.",
			schema: json.RawMessage(sandboxArgs),
			run: func(ctx context.Context, b Backend, raw json.RawMessage) (any, error) {
				var a sandboxTarget
				if err := decodeArgs(raw, &a); err != nil {
					return nil, err
				}
				if err := a.check(); err != nil {
					return nil, err
				}
				return b.CreateSandbox(ctx, a.Project, a.Sandbox)
			}},
		{name: "sandbox_start", description: "Start a sandbox. This starts a background job and returns its ID at once; follow it with job_status.",
			schema: json.RawMessage(sandboxArgs),
			prep: func(b Backend, raw json.RawMessage) (prepared, error) {
				var a sandboxTarget
				if err := decodeArgs(raw, &a); err != nil {
					return nil, err
				}
				if err := a.check(); err != nil {
					return nil, err
				}
				return func(ctx context.Context) (any, error) {
					if err := b.StartSandbox(ctx, a.Project, a.Sandbox); err != nil {
						return nil, err
					}
					return map[string]any{"project": a.Project, "sandbox": a.Sandbox, "result": "started"}, nil
				}, nil
			}},
		{name: "sandbox_stop", description: "Stop a sandbox.", schema: json.RawMessage(sandboxArgs),
			run: withSandbox(func(ctx context.Context, b Backend, p, s string) error { return b.StopSandbox(ctx, p, s) }, "stopped")},

		{name: "job_status", description: "Show a background job started by a long tool (controlroom_build, project_image, controlroom_start, controlroom_provision, sandbox_start): its state " +
			"(running, succeeded, failed, interrupted), its result or its error. With wait_seconds it waits until the job is done or the time is up.",
			schema: json.RawMessage(`{"type":"object","properties":{
				"job":{"type":"string","description":"the job ID, as the long tool returned it"},
				"wait_seconds":{"type":"integer","minimum":0,"maximum":50,"description":"how long to wait for the job to finish; default 0"}
			},"required":["job"],"additionalProperties":false}`),
			readOnly: true,
			runS:     func(ctx context.Context, s *Server, raw json.RawMessage) (any, error) { return s.jobStatus(ctx, raw) }},
		{name: "jobs_list", description: "List the recent background jobs, newest first, without their results. Use job_status for a result.",
			schema: json.RawMessage(`{"type":"object","properties":{
				"limit":{"type":"integer","minimum":1,"maximum":100,"description":"how many jobs; default 20"}
			},"additionalProperties":false}`),
			readOnly: true,
			runS:     func(ctx context.Context, s *Server, raw json.RawMessage) (any, error) { return s.jobsList(ctx, raw) }},
	}
}

// knownTool reports whether name is one of the tools.
func knownTool(name string) bool {
	for _, t := range tools() {
		if t.name == name {
			return true
		}
	}
	return false
}

// newMCPServer returns an SDK server with the tools. The handler makes one
// per request; the server is stateless.
func (s *Server) newMCPServer() *sdk.Server {
	version := s.Version
	if version == "" {
		version = "dev"
	}
	srv := sdk.NewServer(&sdk.Implementation{Name: "wsm-admin", Version: version}, nil)
	closedWorld := false
	for _, t := range tools() {
		srv.AddTool(&sdk.Tool{
			Name:        t.name,
			Description: t.description,
			InputSchema: t.schema,
			Annotations: &sdk.ToolAnnotations{ReadOnlyHint: t.readOnly, OpenWorldHint: &closedWorld},
		}, s.handle(t))
	}
	return srv
}

// handle wraps a tool: strict arguments, the outcome in the audit event,
// and errors as tool results.
func (s *Server) handle(t tool) sdk.ToolHandler {
	return func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		rec := recordFrom(ctx)
		if rec == nil {
			rec = &record{}
		}
		var raw json.RawMessage
		if req != nil && req.Params != nil {
			raw = req.Params.Arguments
		}
		var out any
		var err error
		switch {
		case t.prep != nil:
			out, err = s.startLong(ctx, t, rec, raw)
		case t.runS != nil:
			out, err = t.runS(ctx, s, raw)
		default:
			out, err = t.run(ctx, s.Backend, raw)
		}
		switch {
		case errors.Is(err, errArgs):
			rec.deny(shorten(err.Error()))
			return deniedResult(shorten(err.Error())), nil
		case err != nil:
			s.logf("admin mcp: %s: %v", t.name, err)
			rec.fail(shorten(err.Error()))
			return errorResult(shorten(err.Error())), nil
		}
		if ans, ok := out.(jobAnswer); ok {
			rec.detail = "job " + ans.Job
			if ans.Deduplicated {
				rec.detail += " (already running)"
			}
		} else {
			rec.detail = "ok"
		}
		return jsonResult(out), nil
	}
}

// startLong validates the arguments of a long tool and starts its job.
func (s *Server) startLong(ctx context.Context, t tool, rec *record, raw json.RawMessage) (any, error) {
	work, err := t.prep(s.Backend, raw)
	if err != nil {
		return nil, err
	}
	return s.startJob(ctx, t.name, rec.tokenName, rec.committed, raw, work)
}

// shorten keeps an error message short and on one line, for the audit log
// and the tool result.
func shorten(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}

func jsonResult(v any) *sdk.CallToolResult {
	b, err := json.Marshal(v)
	if err != nil {
		return errorResult("internal error")
	}
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: string(b)}}}
}

func deniedResult(reason string) *sdk.CallToolResult {
	return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{Text: "denied: " + reason}}}
}

func errorResult(msg string) *sdk.CallToolResult {
	return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{Text: "error: " + msg}}}
}

// *api.Client is the production Backend.
var _ Backend = (*api.Client)(nil)
