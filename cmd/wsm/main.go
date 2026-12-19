// Command wsm is the workspace manager: "wsm serve" runs the manager, the
// other subcommands are CLI clients of its API.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"syscall"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// env is what every subcommand gets: arguments, streams and context. There
// is no global state; everything a command needs comes through here.
type env struct {
	ctx    context.Context
	args   []string
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string
}

type command struct {
	usage string
	run   func(e env) error
}

func commands() map[string]command {
	return map[string]command{
		"version": {"version", func(e env) error {
			fmt.Fprintf(e.stdout, "wsm %s\n", version)
			return nil
		}},
		"admin-token": {"admin-token create --name NAME [--expires DURATION] | list | revoke NAME", runAdminToken},
		"audit":       {"audit verify [--db PATH]", runAudit},
		"doctor":      {"doctor [--project SLUG] [--json]", runDoctor},
		"auth":        {"auth enroll", runAuth},
		"serve":       {"serve [--db PATH] [--socket PATH] [--helper-socket PATH] [--dashboard-host HOST --dashboard-addr ADDR] [--preview-domain DOMAIN --preview-addr ADDR] [--board-domain DOMAIN --board-addr ADDR] [--hook-domain DOMAIN --hook-addr ADDR] [--admin-mcp-host HOST --admin-mcp-addr ADDR]", runServe},
		"project":     {"project create --slug SLUG (--image REF | --containerfile PATH) [--repo SSH-URL [--branch BASE]] [--name NAME] [--cpus N] [--memory SIZE] [--pids N] [--app-port PORT] | image SLUG | key SLUG | list | delete SLUG | block list SLUG | block set SLUG BLOCK --tag TAG [--tag TAG]... [--profile NAME] | block remove SLUG BLOCK | set SLUG --max-sandboxes N | custody SLUG [--name NAME --email EMAIL [--sensitive PATTERN... | --default-sensitive]] | config get SLUG | config apply SLUG --file PATH [--dry-run] [--revision REV]", runProject},
		"push":        {"push list PROJECT | diff|approve PROJECT ID | changes PROJECT ID --comment TEXT", runPush},
		"service":     {"service list", runService},
		"controlroom": {"controlroom create|show|delete|start|stop|board PROJECT | list | build | provision PROJECT [--wait DURATION] | env-deny PROJECT (NAME... | --none) | egress PROJECT [--dns] (CIDR:PORT... | --none) | images PROJECT IMAGE_ID S3_IMAGE_ID", runControlRoom},
		"sandbox":     {"sandbox create|start|stop|recreate|delete PROJECT/SANDBOX | list [PROJECT]", runSandbox},
		"shell":       {"shell PROJECT/SANDBOX", runShell},
	}
}

// usageError makes main print the usage and exit with code 2.
type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmds := commands()
	if len(args) == 0 {
		printUsage(stderr, cmds)
		return 2
	}
	name := args[0]
	if name == "--version" {
		name = "version"
	}
	cmd, ok := cmds[name]
	if !ok {
		fmt.Fprintf(stderr, "wsm: unknown command %q\n", args[0])
		printUsage(stderr, cmds)
		return 2
	}
	err := cmd.run(env{ctx: ctx, args: args[1:], stdin: stdin, stdout: stdout, stderr: stderr, getenv: os.Getenv})
	if err == nil {
		return 0
	}
	if u, ok := err.(usageError); ok {
		if u.msg != "" {
			fmt.Fprintf(stderr, "wsm: %s\n", u.msg)
		}
		fmt.Fprintf(stderr, "usage: wsm %s\n", cmd.usage)
		return 2
	}
	if c, ok := err.(exitCode); ok {
		return int(c)
	}
	fmt.Fprintf(stderr, "wsm: %v\n", err)
	return 1
}

// exitCode ends the command with a code and no further message.
type exitCode int

func (c exitCode) Error() string { return fmt.Sprintf("exit code %d", int(c)) }

func printUsage(w io.Writer, cmds map[string]command) {
	names := make([]string, 0, len(cmds))
	for n := range cmds {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Fprintln(w, "usage:")
	for _, n := range names {
		fmt.Fprintf(w, "  wsm %s\n", cmds[n].usage)
	}
}
