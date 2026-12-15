package main

import (
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/JCombee/wsm/internal/api"
)

// runAdminToken implements "wsm admin-token": the bearer tokens of the
// admin MCP (ADR 0033). They are made and revoked here and nowhere else.
func runAdminToken(e env) error {
	if len(e.args) == 0 {
		return usageError{"missing admin-token subcommand"}
	}
	c := apiClient(e)
	switch sub, args := e.args[0], e.args[1:]; sub {
	case "create":
		fs := newFlags("admin-token create")
		name := fs.String("name", "", "token name, 1 to 40 lowercase letters, digits or dashes")
		expires := fs.String("expires", "", "lifetime, such as 720h (default: no expiry)")
		if err := fs.Parse(args); err != nil {
			return usageError{err.Error()}
		}
		if fs.NArg() != 0 || *name == "" {
			return usageError{"want: admin-token create --name NAME [--expires DURATION]"}
		}
		if *expires != "" {
			if d, err := time.ParseDuration(*expires); err != nil || d <= 0 {
				return usageError{"--expires must be a positive duration such as 720h"}
			}
		}
		t, err := c.CreateAdminToken(e.ctx, api.CreateAdminTokenRequest{Name: *name, ExpiresIn: *expires})
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stderr, "token %q created. This is the only time it is shown; store it now.\n", t.Name)
		if t.ExpiresAt != nil {
			fmt.Fprintf(e.stderr, "it expires at %s\n", t.ExpiresAt.Format(time.RFC3339))
		}
		// The value alone on stdout, so $(wsm admin-token create ...) works.
		fmt.Fprintln(e.stdout, t.Token)
		return nil
	case "list":
		if len(args) != 0 {
			return usageError{"want: admin-token list"}
		}
		ts, err := c.AdminTokens(e.ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(e.stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tSTATE\tCREATED\tEXPIRES\tLAST USED")
		for _, t := range ts {
			state := "active"
			switch {
			case t.RevokedAt != nil:
				state = "revoked"
			case !t.Active:
				state = "expired"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", t.Name, state, t.CreatedAt.Format(time.RFC3339),
				optTime(t.ExpiresAt, "never"), optTime(t.LastUsedAt, "-"))
		}
		return tw.Flush()
	case "revoke":
		if len(args) != 1 {
			return usageError{"want: admin-token revoke NAME"}
		}
		if err := c.RevokeAdminToken(e.ctx, args[0]); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "token %q revoked\n", args[0])
		return nil
	default:
		return usageError{fmt.Sprintf("unknown admin-token subcommand %q", sub)}
	}
}

func optTime(t *time.Time, none string) string {
	if t == nil {
		return none
	}
	return t.Format(time.RFC3339)
}
