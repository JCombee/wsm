package main

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/JCombee/wsm/internal/api"
)

// runProjectCustody shows or sets a project's git custody (ADR 0029):
// "project custody SLUG" or "project custody SLUG --name N --email E
// [--sensitive PATTERN... | --default-sensitive]". Without either, the
// project keeps its sensitive paths.
func runProjectCustody(e env, c *api.Client, args []string) error {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return usageError{"want a project"}
	}
	project := args[0]
	if len(args) == 1 {
		cu, err := c.Custody(e.ctx, project)
		if err != nil {
			return err
		}
		printCustody(e, project, cu)
		return nil
	}
	fs := newFlags("project custody")
	name := fs.String("name", "", "committer name of re-signed commits")
	email := fs.String("email", "", "committer e-mail of re-signed commits: the owner's verified forge address")
	var sensitive multiFlag
	fs.Var(&sensitive, "sensitive", "a sensitive path pattern; repeat for more; replaces the project's list")
	defaults := fs.Bool("default-sensitive", false, "go back to wsm's default list of sensitive paths")
	if err := fs.Parse(args[1:]); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() != 0 || *name == "" || *email == "" {
		return usageError{"--name and --email are required"}
	}
	if *defaults && len(sensitive) > 0 {
		return usageError{"--sensitive and --default-sensitive exclude each other"}
	}
	req := api.SetCustodyRequest{CommitterName: *name, CommitterEmail: *email, DefaultSensitive: *defaults}
	if len(sensitive) > 0 {
		req.Sensitive = sensitive
	}
	cu, err := c.SetCustody(e.ctx, project, req)
	if err != nil {
		return err
	}
	printCustody(e, project, cu)
	fmt.Fprintln(e.stdout, "add the signing key to the forge account of the committer address as a signing key,")
	fmt.Fprintln(e.stdout, "and give the deploy key write access: wsm pushes agent/<sandbox> branches with it")
	return nil
}

func printCustody(e env, project string, cu api.Custody) {
	if cu.SigningKey == "" {
		fmt.Fprintf(e.stdout, "project %s: git custody not set up\n", project)
	} else {
		fmt.Fprintf(e.stdout, "project %s: committer %s <%s>\n", project, cu.CommitterName, cu.CommitterEmail)
		fmt.Fprintf(e.stdout, "signing key: %s\n", cu.SigningKey)
	}
	kind := "custom"
	if cu.Default {
		kind = "default"
	}
	fmt.Fprintf(e.stdout, "sensitive paths (%s): %s\n", kind, strings.Join(cu.Sensitive, " "))
}

// multiFlag collects a repeated flag.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// runPush serves "push list PROJECT | diff|approve PROJECT ID | changes
// PROJECT ID --comment TEXT".
func runPush(e env) error {
	if len(e.args) == 0 {
		return usageError{"want a push subcommand"}
	}
	c := apiClient(e)
	sub, args := e.args[0], e.args[1:]
	switch sub {
	case "list":
		if len(args) != 1 {
			return usageError{"want exactly one project"}
		}
		list, err := c.Pushes(e.ctx, args[0])
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(e.stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSANDBOX\tSTATE\tREMOTE\tCOMMITS\tSENSITIVE\tCREATED")
		for _, r := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", r.ID, r.SandboxSlug, r.State, r.RemoteBranch, r.Commits,
				strings.Join(r.Sensitive, ","), r.CreatedAt.Format("2006-01-02 15:04"))
		}
		return tw.Flush()
	case "diff":
		if len(args) != 2 {
			return usageError{"want a project and a request ID"}
		}
		diff, truncated, err := c.PushDiff(e.ctx, args[0], args[1])
		if err != nil {
			return err
		}
		// The diff comes from a sandbox: strip what a terminal would act on.
		fmt.Fprint(e.stdout, terminalSafe(diff))
		if truncated {
			fmt.Fprintln(e.stdout, "\n(diff truncated: only the stat is shown)")
		}
		return nil
	case "approve":
		if len(args) != 2 {
			return usageError{"want a project and a request ID"}
		}
		r, err := c.ApprovePush(e.ctx, args[0], args[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "push request %s: %s: %s\n", r.ID, r.State, r.Detail)
		return nil
	case "changes":
		if len(args) < 2 {
			return usageError{"want a project, a request ID and --comment TEXT"}
		}
		fs := newFlags("push changes")
		comment := fs.String("comment", "", "what the agent should change")
		if err := fs.Parse(args[2:]); err != nil {
			return usageError{err.Error()}
		}
		if fs.NArg() != 0 || *comment == "" {
			return usageError{"--comment TEXT is required"}
		}
		r, err := c.RequestPushChanges(e.ctx, args[0], args[1], *comment)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "push request %s: %s\n", r.ID, r.State)
		return nil
	default:
		return usageError{fmt.Sprintf("unknown push subcommand %q", sub)}
	}
}

// terminalSafe replaces control characters other than newline and tab, so
// a diff cannot drive the terminal.
func terminalSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}
