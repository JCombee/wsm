package fsproto

import (
	"regexp"
	"strconv"
)

// The exec modes of wsm-fs (ADR 0020). The tenant API runs every command
// as "wsm-fs exec", so a sandbox image needs no shell, no timeout and no
// kill of its own:
//
//	wsm-fs exec <pidfile> <timeout-seconds> -- <argv...>
//	wsm-fs stop <pidfile> <grace-seconds>
//	wsm-fs ready
//
// exec starts argv in a new process group, writes the group's ID to the
// PID file, and waits. At the deadline it sends TERM to the group, and KILL
// ExecKillAfter seconds later; it then exits with ExitTimeout. Otherwise
// it exits with the command's code, or 128 plus the signal that ended it.
// Processes the command leaves behind are not killed when it exits
// normally.
//
// stop sends TERM to the group in the PID file, then KILL after the grace
// period, and prints one word: none (no PID file), gone (no such
// process), term (the group ended after TERM) or kill.
//
// ready exits 0; the tenant API runs it to see that a new sandbox accepts
// execs.
const (
	OpExec  = "exec"
	OpStop  = "stop"
	OpReady = "ready"
)

// Exit codes of wsm-fs exec, as timeout(1) and shells use them.
const (
	ExitTimeout     = 124 // the deadline passed
	ExitSetupFailed = 125 // wsm-fs could not set up the exec
	ExitCannotRun   = 126 // the command exists but cannot run
	ExitNotFound    = 127 // the command does not exist
)

// Limits of the exec modes.
const (
	MaxExecTimeout = 4 * 60 * 60 // seconds
	ExecKillAfter  = 10          // seconds between TERM and KILL at the deadline
	MaxStopGrace   = 60          // seconds
)

// ExecPIDDir holds the PID files of execs inside a sandbox.
const ExecPIDDir = "/tmp"

var pidFileName = regexp.MustCompile(`^\.wsm-exec-[0-9a-f]{16}\.pid$`)

// ValidPIDFileName reports whether name is the base name of an exec PID
// file: ".wsm-exec-" and 16 lowercase hex characters, then ".pid".
func ValidPIDFileName(name string) bool { return pidFileName.MatchString(name) }

// PIDFile returns the PID file for a token of 16 lowercase hex characters.
func PIDFile(token string) string { return ExecPIDDir + "/.wsm-exec-" + token + ".pid" }

// ExecArgv returns the command that runs argv under wsm-fs exec.
func ExecArgv(pidFile string, timeoutSeconds int, argv []string) []string {
	out := []string{Binary, OpExec, pidFile, strconv.Itoa(timeoutSeconds), "--"}
	return append(out, argv...)
}

// StopArgv returns the command that stops the exec with pidFile.
func StopArgv(pidFile string, graceSeconds int) []string {
	return []string{Binary, OpStop, pidFile, strconv.Itoa(graceSeconds)}
}

// ReadyArgv returns the command that checks a sandbox accepts execs.
func ReadyArgv() []string { return []string{Binary, OpReady} }
