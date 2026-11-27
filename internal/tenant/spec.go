package tenant

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/fsproto"
)

// ExecSpec is the body of an exec request. The environment is a typed map:
// it travels to Podman as JSON and never appears in the argv of a host
// process.
type ExecSpec struct {
	Argv           []string          `json:"argv"`
	Env            map[string]string `json:"env,omitempty"`
	Workdir        string            `json:"workdir,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	Stdin          bool              `json:"stdin"`
	StdoutLimit    int64             `json:"stdout_limit,omitempty"`
	StderrLimit    int64             `json:"stderr_limit,omitempty"`
}

// Limits of an exec spec (spike 06).
const (
	MaxArgs           = 64
	MaxArgvBytes      = 256 << 10
	MaxEnv            = 256
	MaxEnvBytes       = 1 << 20
	DefaultOutputCap  = 64 << 20
	MaxOutputCap      = 512 << 20
	maxSpecBody       = 2 << 20
	maxWorkdir        = 4096
	maxAuditArgv0Size = 256
	// MaxEnvName caps an environment name. With MaxEnv names, the
	// audit's record of an exec stays well below its 64 KiB limit.
	MaxEnvName = 128
)

// Validate checks the spec and fills in the default output limits.
func (s *ExecSpec) Validate() error {
	if len(s.Argv) == 0 || len(s.Argv) > MaxArgs {
		return fmt.Errorf("argv needs 1 to %d elements", MaxArgs)
	}
	total := 0
	for _, a := range s.Argv {
		if strings.IndexByte(a, 0) >= 0 {
			return errors.New("argv holds a NUL byte")
		}
		total += len(a)
	}
	if total > MaxArgvBytes {
		return fmt.Errorf("argv is larger than %d bytes", MaxArgvBytes)
	}
	if s.Argv[0] == "" || strings.HasPrefix(s.Argv[0], "-") {
		return errors.New("argv[0] must not be empty or start with '-'")
	}
	if len(s.Env) > MaxEnv {
		return fmt.Errorf("env has more than %d names", MaxEnv)
	}
	envBytes := 0
	for k, v := range s.Env {
		if len(k) > MaxEnvName || !db.ValidEnvName(k) {
			return fmt.Errorf("env holds an invalid name or one longer than %d bytes", MaxEnvName)
		}
		if strings.IndexByte(v, 0) >= 0 {
			return errors.New("env holds a NUL byte")
		}
		envBytes += len(k) + len(v) + 2
	}
	if envBytes > MaxEnvBytes {
		return fmt.Errorf("env is larger than %d bytes", MaxEnvBytes)
	}
	if s.Workdir != "" {
		if len(s.Workdir) > maxWorkdir || !path.IsAbs(s.Workdir) || path.Clean(s.Workdir) != s.Workdir ||
			strings.IndexByte(s.Workdir, 0) >= 0 {
			return errors.New("workdir must be a clean absolute path")
		}
	}
	if s.TimeoutSeconds < 1 || s.TimeoutSeconds > fsproto.MaxExecTimeout {
		return fmt.Errorf("timeout_seconds must be 1 to %d", fsproto.MaxExecTimeout)
	}
	for _, l := range []*int64{&s.StdoutLimit, &s.StderrLimit} {
		if *l == 0 {
			*l = DefaultOutputCap
		}
		if *l < 1 || *l > MaxOutputCap {
			return fmt.Errorf("output limits must be 1 to %d bytes", MaxOutputCap)
		}
	}
	return nil
}

// dropEnv removes the denied names from the environment and returns the
// names it removed, sorted. It never returns a value.
func (s *ExecSpec) dropEnv(deny []string) []string {
	var dropped []string
	for _, name := range deny {
		if _, ok := s.Env[name]; ok {
			delete(s.Env, name)
			dropped = append(dropped, name)
		}
	}
	slices.Sort(dropped)
	return dropped
}

// dropSecretEnv removes every variable whose value holds one of the
// control room's own secrets, also as part of a longer value such as
// DATABASE_URL, and returns the names it removed (ADR 0024).
func (s *ExecSpec) dropSecretEnv(secrets []string) []string {
	var dropped []string
	for name, v := range s.Env {
		if holdsSecret(v, secrets) {
			delete(s.Env, name)
			dropped = append(dropped, name)
		}
	}
	return dropped
}

// secretOutsideEnv reports whether an argument, the workdir or an
// environment name holds one of the control room's own secrets. Stripping
// would change the command, so such an exec is refused.
func (s *ExecSpec) secretOutsideEnv(secrets []string) bool {
	if holdsSecret(s.Workdir, secrets) {
		return true
	}
	for _, a := range s.Argv {
		if holdsSecret(a, secrets) {
			return true
		}
	}
	for name := range s.Env {
		if holdsSecret(name, secrets) {
			return true
		}
	}
	return false
}

func holdsSecret(v string, secrets []string) bool {
	for _, sec := range secrets {
		if sec != "" && strings.Contains(v, sec) {
			return true
		}
	}
	return false
}

// execAudit is what the audit keeps of an exec: argv[0], the argument
// count and the environment names, never argv[1:] or a value.
type execAudit struct {
	Argv0          string   `json:"argv0"`
	Argc           int      `json:"argc"`
	EnvNames       []string `json:"env_names"`
	EnvDropped     []string `json:"env_dropped,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	Stdin          bool     `json:"stdin"`

	// The end line adds how the exec ended.
	ExitCode   *int   `json:"exit_code,omitempty"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	Stopped    bool   `json:"stopped,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	BytesIn    int64  `json:"bytes_in,omitempty"`
	BytesOut   int64  `json:"bytes_out,omitempty"`
	BytesErr   int64  `json:"bytes_err,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// auditInfo is what the audit keeps of the spec.
func (s *ExecSpec) auditInfo() *execAudit {
	names := make([]string, 0, len(s.Env))
	for k := range s.Env {
		names = append(names, k)
	}
	slices.Sort(names)
	argv0 := s.Argv[0]
	if len(argv0) > maxAuditArgv0Size {
		argv0 = argv0[:maxAuditArgv0Size]
	}
	return &execAudit{Argv0: argv0, Argc: len(s.Argv), EnvNames: names, TimeoutSeconds: s.TimeoutSeconds, Stdin: s.Stdin}
}

// envList turns the map into Podman's NAME=VALUE list.
func (s *ExecSpec) envList() []string {
	out := make([]string, 0, len(s.Env))
	for k, v := range s.Env {
		out = append(out, k+"="+v)
	}
	slices.Sort(out)
	return out
}
