package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/podman"
)

// Reasons a sandbox shows drift (ADR 0034).
const (
	DriftImage   = "image"
	DriftLimits  = "limits"
	DriftAppPort = "app_port"
	DriftEnv     = "env"
	// DriftSpec is any other part of the pod or container: names, user,
	// volumes, mounts, hardening.
	DriftSpec = "spec"
	// DriftUnknown is a sandbox from before migration 00016, which has no
	// record of what it was made from.
	DriftUnknown = "unknown"
)

// specParts holds one hash per part of what a sandbox is made from. It is
// stored as JSON next to the sandbox, so the API can say what changed.
type specParts struct {
	Image   string `json:"image"`
	Limits  string `json:"limits"`
	AppPort string `json:"app_port"`
	Env     string `json:"env"`
	Spec    string `json:"spec"`
}

func hashOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		// The specs are plain data; a failure is a programming error.
		panic(fmt.Sprintf("hash spec: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// EffectiveLimits returns the limits a sandbox gets when it is made now:
// its own where it has them, but never above the project's.
func EffectiveLimits(p db.Project, sb db.Sandbox) (cpuMillis, memBytes, pids int64) {
	cpuMillis, memBytes, pids = Limits(p, sb)
	return min(cpuMillis, p.CPUMillis), min(memBytes, p.MemBytes), min(pids, p.PidsLimit)
}

// partsOf computes the parts of a sandbox made now from p, with the image
// imageID. The MCP token is not part of it: it changes at every recreate.
// The host port is not either, only whether the app port is published.
func partsOf(p db.Project, sb db.Sandbox, imageID string, h Host) specParts {
	cpu, mem, pids := EffectiveLimits(p, sb)
	pod := PodSpec(p, sb)
	pod.PortMappings = nil
	work := WorkSpec(p, sb, nil, "", h)
	env := work.Env
	work.Env, work.Resources, work.Image = nil, nil, ""
	return specParts{
		Image:   imageID,
		Limits:  fmt.Sprintf("cpu=%d mem=%d pids=%d", cpu, mem, pids),
		AppPort: fmt.Sprintf("%d", p.AppPort),
		Env:     hashOf(env),
		Spec: hashOf(struct {
			Pod  podman.PodSpec
			Work podman.ContainerSpec
		}{pod, work}),
	}
}

// SpecHash returns the hash of a set of parts.
func (sp specParts) hash() string { return hashOf(sp) }

// Spec returns the hash and the JSON parts of a sandbox made now from p.
func Spec(p db.Project, sb db.Sandbox, imageID string, h Host) (hash, parts string) {
	sp := partsOf(p, sb, imageID, h)
	b, _ := json.Marshal(sp)
	return sp.hash(), string(b)
}

// Drift returns the reasons the sandbox differs from one made now, or nil
// when it does not. imageID is the ID of the project's image now, empty
// when the image is not present.
func Drift(p db.Project, sb db.Sandbox, imageID string, h Host) []string {
	if sb.SpecHash == "" || sb.SpecParts == "" {
		return []string{DriftUnknown}
	}
	var old specParts
	if err := json.Unmarshal([]byte(sb.SpecParts), &old); err != nil {
		return []string{DriftUnknown}
	}
	cur := partsOf(p, sb, imageID, h)
	var out []string
	for _, c := range []struct {
		reason   string
		old, cur string
	}{
		{DriftImage, old.Image, cur.Image},
		{DriftLimits, old.Limits, cur.Limits},
		{DriftAppPort, old.AppPort, cur.AppPort},
		{DriftEnv, old.Env, cur.Env},
		{DriftSpec, old.Spec, cur.Spec},
	} {
		if c.old != c.cur {
			out = append(out, c.reason)
		}
	}
	if imageID == "" && (len(out) == 0 || out[0] != DriftImage) {
		out = append([]string{DriftImage}, out...)
	}
	return out
}

// recordSpec stores what the sandbox's pod and container were made from. A
// failure is logged and leaves the sandbox with "unknown" drift: the
// sandbox itself is fine.
func (m *Manager) recordSpec(ctx context.Context, pc *podman.Client, p db.Project, sb db.Sandbox) {
	id, err := pc.ImageID(ctx, ProjectImage(p))
	if err != nil {
		m.logf("sandbox %s/%s: record spec: %v", p.Slug, sb.Slug, err)
		return
	}
	hash, parts := Spec(p, sb, id, m.Host)
	if err := m.Store.SetSandboxSpec(ctx, sb.ID, hash, parts, id); err != nil {
		m.logf("sandbox %s/%s: record spec: %v", p.Slug, sb.Slug, err)
	}
}

// CurrentImageID returns the ID of a project's image in its user's
// storage, empty when it is not there.
func (m *Manager) CurrentImageID(ctx context.Context, p db.Project) (string, error) {
	pc := m.Podman(p.LinuxUID)
	defer pc.Close()
	id, err := pc.ImageID(ctx, ProjectImage(p))
	if podman.IsNotFound(err) {
		return "", nil
	}
	return id, err
}

// SandboxDrift returns the drift reasons of each of a project's sandboxes
// that has any, by sandbox ID.
func (m *Manager) SandboxDrift(ctx context.Context, p db.Project, sbs []db.Sandbox) (map[string][]string, error) {
	imageID, err := m.CurrentImageID(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("image of project %s: %w", p.Slug, err)
	}
	out := map[string][]string{}
	for _, sb := range sbs {
		if r := Drift(p, sb, imageID, m.Host); len(r) > 0 {
			out[sb.ID] = r
		}
	}
	return out, nil
}
