package doctor

import (
	"context"
	"fmt"
	"slices"

	"github.com/JCombee/wsm/internal/api"
)

const paperclipGuide = "docs/guide/paperclip.md"

// checkProject adds the checks of one project: its image, its sandbox
// count, its repository and custody, and its control room.
func (r *runner) checkProject(ctx context.Context) []Result {
	slug := r.cfg.Project
	if r.api == nil {
		return one(skip("project", "%s: %s", slug, firstNonEmpty(r.apiSkip, "no API")))
	}
	ctx, cancel := context.WithTimeout(ctx, 2*apiTimeout)
	defer cancel()
	ps, err := r.api.Projects(ctx)
	if err != nil {
		return one(fail("project", "see journalctl -u wsm", "listing projects failed: %v", err))
	}
	i := slices.IndexFunc(ps, func(p api.Project) bool { return p.Slug == slug })
	if i < 0 {
		return one(fail("project", "wsm project create --slug "+slug+" ...; see "+paperclipGuide, "project %s does not exist", slug))
	}
	p := ps[i]
	out := []Result{ok("project", "project %s exists (user %s)", slug, p.LinuxUser)}

	st, err := r.api.ProjectStatus(ctx, slug)
	if err != nil {
		return append(out, fail("project-status", "see journalctl -u wsm", "project status: %v", err))
	}
	if st.ImagePresent {
		out = append(out, ok("image", "image %s is present", st.Image))
	} else {
		out = append(out, warn("image", "wsm project image "+slug+" (pulls or builds it now)",
			"image %s is not built or pulled yet; the first sandbox waits for it", st.Image))
	}
	if st.Sandboxes >= st.MaxSandboxes {
		out = append(out, warn("sandboxes", fmt.Sprintf("wsm project set %s --max-sandboxes N, or delete sandboxes", slug),
			"%d of at most %d sandboxes: the control room cannot make another one", st.Sandboxes, st.MaxSandboxes))
	} else {
		out = append(out, ok("sandboxes", "%d of at most %d sandboxes", st.Sandboxes, st.MaxSandboxes))
	}
	out = append(out, r.checkRepo(ctx, p, st)...)
	return append(out, r.checkProjectControlRoom(ctx, slug)...)
}

// checkRepo: the repository, its deploy key and git custody. What only
// the forge knows stays a reminder.
func (r *runner) checkRepo(ctx context.Context, p api.Project, st api.ProjectStatus) []Result {
	if !st.Repo {
		return one(warn("repo", "a repository is set at creation: wsm project create --slug NEW --repo SSH-URL ...; see "+paperclipGuide,
			"project %s has no repository: Paperclip gets no origin and agents cannot push", p.Slug))
	}
	out := []Result{ok("repo", "repository %s, base branch %s", p.RepoURL, p.BaseBranch)}
	if !st.DeployKey {
		out = append(out, fail("deploy-key", "recreate the project with --repo; see "+troubleshooter, "project %s has a repository but no deploy key", p.Slug))
	} else {
		out = append(out, ok("deploy-key", "the deploy key exists (wsm project key %s prints its public part)", p.Slug))
	}
	c, err := r.api.Custody(ctx, p.Slug)
	switch {
	case err != nil:
		out = append(out, fail("custody", "see journalctl -u wsm", "custody: %v", err))
	case c.CommitterName == "" || c.CommitterEmail == "" || c.SigningKey == "":
		out = append(out, warn("custody", fmt.Sprintf("wsm project custody %s --name NAME --email EMAIL; see %s", p.Slug, paperclipGuide),
			"git custody is not set up: push requests cannot be approved"))
	default:
		out = append(out, ok("custody", "commits are re-signed as %s <%s>", c.CommitterName, c.CommitterEmail))
	}
	out = append(out, warn("forge", "check it on the forge; see "+paperclipGuide,
		"doctor cannot check this from the host: the deploy key needs write access to %s for push requests, and the signing key (wsm project custody %s) must be on the forge account of the committer email for a Verified badge",
		p.RepoURL, p.Slug))
	return out
}

// checkProjectControlRoom: the control room exists, runs, has approved
// images, and its board answers behind the front door.
func (r *runner) checkProjectControlRoom(ctx context.Context, slug string) []Result {
	cr, err := r.api.ControlRoom(ctx, slug)
	if err != nil {
		return one(warn("controlroom", "wsm controlroom create "+slug+"; see "+paperclipGuide, "project %s has no control room: %v", slug, err))
	}
	out := []Result{ok("controlroom", "control room user %s", cr.LinuxUser)}
	if cr.Image == "" || cr.S3Image == "" {
		out = append(out, warn("controlroom-images", "wsm controlroom build, then wsm controlroom images "+slug+" IMAGE_ID S3_IMAGE_ID",
			"the control room has no approved images"))
	} else {
		out = append(out, ok("controlroom-images", "images approved"))
	}
	if !cr.PodEnabled {
		out = append(out, warn("controlroom-pod", "wsm controlroom start "+slug, "the control room is stopped"))
	} else {
		out = append(out, ok("controlroom-pod", "the control room is enabled"))
	}
	if !cr.Open {
		out = append(out, fail("tenant-socket", "sudo systemctl restart wsm; see journalctl -u wsm", "the control room's tenant socket is not open"))
	} else {
		out = append(out, ok("tenant-socket", "the tenant socket is open"))
	}
	if cr.PodEnabled {
		b, err := r.api.ControlRoomBoard(ctx, slug)
		switch {
		case err != nil:
			out = append(out, fail("board", "wsm controlroom board "+slug+"; see journalctl -u wsm", "board status: %v", err))
		case b.Status == "ok":
			out = append(out, ok("board", "Paperclip answers on 127.0.0.1:%d", b.Port))
		case b.Status == "starting":
			out = append(out, warn("board", "wait, then wsm controlroom board "+slug, "Paperclip is still starting"))
		default:
			out = append(out, fail("board", "wsm controlroom stop "+slug+" && wsm controlroom start "+slug+"; see "+troubleshooter,
				"Paperclip does not answer: %s %s", b.Status, b.Detail))
		}
	}
	if cr.BoardURL == "" || cr.HookURL == "" {
		out = append(out, warn("front-door", envFix+"; the control room learns the URLs at its next start",
			"the control room has no board or webhook URL: the board is not reachable through the front door"))
	} else {
		out = append(out, ok("front-door", "board %s, webhooks %s", cr.BoardURL, cr.HookURL))
	}
	return append(out, warn("paperclip", "in the board: add an AI connection, and point the project's workspace at file:///paperclip/wsm/origin.git; see "+paperclipGuide,
		"doctor cannot check Paperclip's own settings without reading its secrets"))
}
