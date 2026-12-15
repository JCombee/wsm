package main

import (
	"github.com/JCombee/wsm/internal/doctor"
	"github.com/JCombee/wsm/web"
)

// runDoctor implements "wsm doctor": a read-only check of the host and,
// with --project, of one project (ADR 0032).
func runDoctor(e env) error {
	fs := newFlags("doctor")
	asJSON := fs.Bool("json", false, "print the results as JSON")
	project := fs.String("project", "", "also check this project")
	if err := fs.Parse(e.args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() != 0 {
		return usageError{"unexpected arguments"}
	}
	rs := doctor.Run(e.ctx, doctor.Config{
		Sys:             doctor.OS{},
		API:             apiClient(e),
		ParseServeFlags: doctorServeFlags,
		Version:         version,
		Project:         *project,
		Frontend:        web.Dist(),
	})
	write := doctor.WriteText
	if *asJSON {
		write = doctor.WriteJSON
	}
	if err := write(e.stdout, version, rs); err != nil {
		return err
	}
	if doctor.Failed(rs) {
		return exitCode(1)
	}
	return nil
}

// doctorServeFlags runs serve's own parser for doctor.
func doctorServeFlags(args []string) (doctor.ServeConfig, error) {
	c, err := parseServeFlags(args)
	if err != nil {
		return doctor.ServeConfig{}, err
	}
	out := doctor.ServeConfig{DashboardHost: c.dashHost, PreviewDomain: c.previewDomain,
		BoardDomain: c.boardDomain, HookDomain: c.hookDomain, AdminMCPHost: c.adminHost}
	for _, l := range c.listeners() {
		out.Listeners = append(out.Listeners, doctor.Listener{Name: l.name, Domain: l.domain, Addr: l.addr})
	}
	return out, nil
}
