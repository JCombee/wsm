package main

import (
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/JCombee/wsm/internal/api"
)

// runControlRoom manages control rooms: a project's control-room user, its
// tenant socket, its ceiling (env_deny, egress, images) and its pod
// (ADR 0020, 0023, 0025).
func runControlRoom(e env) error {
	if len(e.args) == 0 {
		return usageError{"missing controlroom subcommand"}
	}
	c := apiClient(e)
	sub, args := e.args[0], e.args[1:]
	switch sub {
	case "list":
		if len(args) != 0 {
			return usageError{"unexpected arguments"}
		}
		crs, err := c.ControlRooms(e.ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(e.stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PROJECT\tUSER\tUID\tSOCKET\tENV_DENY")
		for _, cr := range crs {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%d names\n", cr.Project, cr.LinuxUser, cr.LinuxUID, socketState(cr), len(cr.EnvDeny))
		}
		return tw.Flush()
	case "create", "show", "delete", "start", "stop":
		if len(args) != 1 {
			return usageError{"want exactly one project"}
		}
		switch sub {
		case "create":
			cr, err := c.CreateControlRoom(e.ctx, args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "control room of %s created: user %s (uid %d), tenant socket %s\n",
				cr.Project, cr.LinuxUser, cr.LinuxUID, socketState(cr))
			return nil
		case "show":
			cr, err := c.ControlRoom(e.ctx, args[0])
			if err != nil {
				return err
			}
			printControlRoom(e, cr)
			return nil
		case "start":
			if err := c.StartControlRoom(e.ctx, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "pod of the control room of %s starting; the first start can take minutes\n", args[0])
			return nil
		case "stop":
			if err := c.StopControlRoom(e.ctx, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "pod of the control room of %s stopped\n", args[0])
			return nil
		default:
			if err := c.DeleteControlRoom(e.ctx, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "control room of %s deleted\n", args[0])
			return nil
		}
	case "egress":
		if len(args) < 1 {
			return usageError{"want a project and CIDR:PORT rules, or --none"}
		}
		dns := false
		var allow []string
		for _, a := range args[1:] {
			switch {
			case a == "--dns":
				dns = true
			case a == "--none":
				allow = append(allow, a)
			case strings.HasPrefix(a, "-"):
				return usageError{fmt.Sprintf("unknown flag %q", a)}
			default:
				allow = append(allow, a)
			}
		}
		switch {
		case len(allow) == 1 && allow[0] == "--none":
			allow = []string{}
		case len(allow) == 0:
			return usageError{"give the CIDR:PORT rules to allow, or --none to allow nothing"}
		case slices.Contains(allow, "--none"):
			return usageError{"--none takes no rules"}
		}
		cr, err := c.SetControlRoomEgress(e.ctx, args[0], allow, dns)
		if err != nil {
			return err
		}
		printControlRoom(e, cr)
		return nil
	case "board":
		if len(args) != 1 {
			return usageError{"want exactly one project"}
		}
		st, err := c.ControlRoomBoard(e.ctx, args[0])
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "board of %s on 127.0.0.1:%d: %s\n", args[0], st.Port, st.Status)
		if st.Detail != "" {
			fmt.Fprintf(e.stdout, "  %s\n", st.Detail)
		}
		return nil
	case "provision":
		if len(args) < 1 || strings.HasPrefix(args[0], "-") {
			return usageError{"want a project, then optionally --wait DURATION"}
		}
		fs := newFlags("controlroom provision")
		wait := fs.Duration("wait", 10*time.Minute, "how long to wait for the board to become ready")
		if err := fs.Parse(args[1:]); err != nil {
			return usageError{err.Error()}
		}
		if fs.NArg() != 0 || *wait < 0 || *wait > 30*time.Minute {
			return usageError{"--wait must be between 0 and 30m"}
		}
		out, err := c.ProvisionControlRoom(e.ctx, args[0], *wait)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "control room of %s: company %s, owner provisioned\n", args[0], out.CompanyID)
		return nil
	case "build":
		if len(args) != 0 {
			return usageError{"unexpected arguments"}
		}
		fmt.Fprintln(e.stderr, "building the control room image; this takes minutes")
		b, err := c.BuildControlRoomImages(e.ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "control room image  %s\nobject store image  %s\n", b.Image, b.S3Image)
		fmt.Fprintf(e.stdout, "approve them per project: wsm controlroom images PROJECT %s %s\n", b.Image, b.S3Image)
		return nil
	case "images":
		if len(args) != 3 {
			return usageError{"want a project, the control room image ID and the object store image ID"}
		}
		cr, err := c.SetControlRoomImages(e.ctx, args[0], args[1], args[2])
		if err != nil {
			return err
		}
		printControlRoom(e, cr)
		return nil
	case "env-deny":
		if len(args) < 1 {
			return usageError{"want a project and the names, or --none"}
		}
		names := args[1:]
		if len(names) == 1 && names[0] == "--none" {
			names = []string{}
		} else if len(names) == 0 {
			return usageError{"give the names to strip, or --none to strip nothing"}
		}
		cr, err := c.SetEnvDeny(e.ctx, args[0], names)
		if err != nil {
			return err
		}
		printControlRoom(e, cr)
		return nil
	default:
		return usageError{fmt.Sprintf("unknown controlroom subcommand %q", sub)}
	}
}

func socketState(cr api.ControlRoom) string {
	if cr.Open {
		return cr.Socket
	}
	return "closed"
}

func printControlRoom(e env, cr api.ControlRoom) {
	fmt.Fprintf(e.stdout, "project:  %s\nuser:     %s (uid %d)\nsocket:   %s\nenv_deny: %s\n",
		cr.Project, cr.LinuxUser, cr.LinuxUID, socketState(cr), strings.Join(cr.EnvDeny, " "))
	egress := strings.Join(cr.Egress, " ")
	if egress == "" {
		egress = "closed"
	}
	pod := "stopped"
	if cr.PodEnabled {
		pod = "enabled"
	}
	fmt.Fprintf(e.stdout, "egress:   %s (dns %t)\nimages:   %s / %s\npod:      %s, board on 127.0.0.1:%d\n",
		egress, cr.EgressDNS, orNone(cr.Image), orNone(cr.S3Image), pod, cr.BoardPort)
	if cr.BoardURL != "" {
		fmt.Fprintf(e.stdout, "board:    %s\n", cr.BoardURL)
	}
	if cr.HookURL != "" {
		fmt.Fprintf(e.stdout, "webhooks: %s\n", cr.HookURL)
	}
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
