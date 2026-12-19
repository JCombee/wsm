package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/JCombee/wsm/internal/api"
	"github.com/JCombee/wsm/internal/projectconfig"
)

// runProjectConfig implements "wsm project config get|apply" (ADR 0034).
func runProjectConfig(e env, c *api.Client, args []string) error {
	if len(args) < 2 || strings.HasPrefix(args[1], "-") {
		return usageError{"want get or apply, then a project"}
	}
	sub, project, args := args[0], args[1], args[2:]
	switch sub {
	case "get":
		if len(args) != 0 {
			return usageError{"unexpected arguments"}
		}
		y, _, err := c.ProjectConfig(e.ctx, project)
		if err != nil {
			return err
		}
		_, err = e.stdout.Write(y)
		return err
	case "apply":
		fs := newFlags("project config apply")
		file := fs.String("file", "", "the config document, or - for standard input")
		dryRun := fs.Bool("dry-run", false, "show the changes and change nothing")
		revision := fs.String("revision", "", "the revision the document is based on (default: the current one)")
		if err := fs.Parse(args); err != nil {
			return usageError{err.Error()}
		}
		if fs.NArg() != 0 || *file == "" {
			return usageError{"--file is required"}
		}
		body, err := readConfigFile(e, *file)
		if err != nil {
			return err
		}
		rev := *revision
		if rev == "" {
			// The CLI is the owner (ADR 0005): it takes the current revision.
			if _, rev, err = c.ProjectConfig(e.ctx, project); err != nil {
				return err
			}
		}
		res, err := c.ApplyProjectConfig(e.ctx, project, body, rev, *dryRun)
		if err != nil {
			return err
		}
		printConfigResult(e, project, res)
		return nil
	}
	return usageError{fmt.Sprintf("unknown config subcommand %q", sub)}
}

func readConfigFile(e env, path string) ([]byte, error) {
	var r io.Reader = e.stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, projectconfig.MaxInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > projectconfig.MaxInput {
		return nil, fmt.Errorf("the config is larger than %d KiB", projectconfig.MaxInput>>10)
	}
	return data, nil
}

func printConfigResult(e env, project string, res api.ConfigApplied) {
	switch {
	case res.NoChanges:
		fmt.Fprintf(e.stdout, "project %s: no changes (revision %s)\n", project, short(res.NewRevision))
		return
	case res.DryRun:
		fmt.Fprintf(e.stdout, "project %s: would change %d fields\n", project, len(res.Changes))
	default:
		fmt.Fprintf(e.stdout, "project %s: changed %d fields (revision %s -> %s)\n", project, len(res.Changes),
			short(res.OldRevision), short(res.NewRevision))
	}
	for _, c := range res.Changes {
		fmt.Fprintf(e.stdout, "  %s: %q -> %q\n", c.Path, c.Old, c.New)
	}
}

func short(rev string) string {
	if len(rev) > 12 {
		return rev[:12]
	}
	return rev
}
