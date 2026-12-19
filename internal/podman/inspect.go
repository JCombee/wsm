package podman

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ErrNotFound is returned by PodInspect for a pod Podman does not have.
var ErrNotFound = errors.New("not found")

// maxInspectContainers caps the containers PodInspect reports; a wsm pod
// has one workspace container (and the infra container).
const maxInspectContainers = 32

// maxNameLen caps a container name taken from Podman.
const maxNameLen = 128

var inspectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// podStates are the pod and container states PodInspect passes on; Podman
// has these and no others, and anything else comes out as "unknown".
var podStates = map[string]bool{
	"created": true, "configured": true, "running": true, "paused": true, "stopping": true, "stopped": true,
	"exited": true, "degraded": true, "dead": true, "removing": true, "error": true, "initialized": true,
}

// StateUnknown is the state PodInspect reports for a state it does not
// know, and StateMissing for a container that is gone.
const (
	StateUnknown = "unknown"
	StateMissing = "missing"
)

// ContainerStatus is what PodInspect reports about one container.
type ContainerStatus struct {
	Name     string
	State    string
	ExitCode int
	// StartedAt is zero for a container that has not started.
	StartedAt time.Time
}

// PodStatus is what PodInspect reports about a pod.
type PodStatus struct {
	Name       string
	State      string
	Containers []ContainerStatus
}

func cleanState(s string) string {
	s = strings.ToLower(s)
	if podStates[s] {
		return s
	}
	return StateUnknown
}

// PodInspect returns the state of a pod and its containers. The answer is
// untrusted: bodies are limited to MaxResponse, decoded into fixed
// structs, and every value is checked against an allowlist or a length.
// A pod Podman does not have gives ErrNotFound.
func (c *Client) PodInspect(ctx context.Context, name string) (PodStatus, error) {
	var pod struct {
		Name       string `json:"Name"`
		State      string `json:"State"`
		Containers []struct {
			Name  string `json:"Name"`
			State string `json:"State"`
		} `json:"Containers"`
	}
	err := c.do(ctx, http.MethodGet, "/pods/"+url.PathEscape(name)+"/json", nil, nil, &pod)
	if IsNotFound(err) {
		return PodStatus{}, fmt.Errorf("pod %s: %w", name, ErrNotFound)
	}
	if err != nil {
		return PodStatus{}, err
	}
	if len(pod.Name) > maxNameLen || len(pod.Containers) > maxInspectContainers {
		return PodStatus{}, fmt.Errorf("pod %s: answer is out of bounds", name)
	}
	out := PodStatus{Name: name, State: cleanState(pod.State)}
	for _, ct := range pod.Containers {
		if len(ct.Name) > maxNameLen || !inspectName.MatchString(ct.Name) {
			return PodStatus{}, fmt.Errorf("pod %s: invalid container name", name)
		}
		cs := ContainerStatus{Name: ct.Name, State: cleanState(ct.State)}
		var in struct {
			State struct {
				Status    string `json:"Status"`
				ExitCode  int    `json:"ExitCode"`
				StartedAt string `json:"StartedAt"`
			} `json:"State"`
		}
		err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(ct.Name)+"/json", nil, nil, &in)
		switch {
		case IsNotFound(err):
			cs.State = StateMissing
		case err != nil:
			return PodStatus{}, err
		default:
			cs.State = cleanState(in.State.Status)
			cs.ExitCode = in.State.ExitCode
			if t, err := time.Parse(time.RFC3339Nano, in.State.StartedAt); err == nil && t.Year() > 1 {
				cs.StartedAt = t.UTC()
			}
		}
		out.Containers = append(out.Containers, cs)
	}
	return out, nil
}
