package helper

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/cruid"
)

// maxStatusValue caps every value of a unit status, in bytes.
const maxStatusValue = 64

// UnitStatus is the state of one user unit of a control room's pod, as
// systemd reports it (ADR 0034). Every field is checked against an
// allowlist or a pattern and at most maxStatusValue bytes.
type UnitStatus struct {
	Name        string `json:"name"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Result      string `json:"result"`
	// Since is when the unit's main process started, as systemd prints it;
	// empty when it never ran.
	Since string `json:"since"`
}

// StateUnknown is the value for a state systemd reports that is not in the
// allowlist.
const StateUnknown = "unknown"

var (
	activeStates = map[string]bool{"active": true, "reloading": true, "inactive": true, "failed": true,
		"activating": true, "deactivating": true, "maintenance": true, "refreshing": true, StateUnknown: true}
	results = map[string]bool{"": true, "success": true, "resources": true, "timeout": true, "exit-code": true,
		"signal": true, "core-dump": true, "watchdog": true, "start-limit-hit": true, "protocol": true,
		"oom-kill": true, "skip-condition": true, StateUnknown: true}
	subStatePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	sincePattern    = regexp.MustCompile(`^([A-Za-z]{3} \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [A-Za-z0-9+-]{1,10})?$`)
)

// valid reports whether the status has the values it may have.
func (u UnitStatus) valid() error {
	switch {
	case !activeStates[u.ActiveState]:
		return fmt.Errorf("unit %s: invalid active state", u.Name)
	case u.SubState != StateUnknown && !subStatePattern.MatchString(u.SubState):
		return fmt.Errorf("unit %s: invalid sub state", u.Name)
	case !results[u.Result]:
		return fmt.Errorf("unit %s: invalid result", u.Name)
	case !sincePattern.MatchString(u.Since):
		return fmt.Errorf("unit %s: invalid start time", u.Name)
	}
	return nil
}

// checkUnitStatuses checks that got has exactly the fixed units, in order,
// each with valid values.
func checkUnitStatuses(got []UnitStatus) error {
	want := controlroom.StatusUnits()
	if len(got) != len(want) {
		return fmt.Errorf("got %d units, want %d", len(got), len(want))
	}
	for i, u := range got {
		if u.Name != want[i] {
			return fmt.Errorf("unit %d is %q, want %q", i, u.Name, want[i])
		}
		if err := u.valid(); err != nil {
			return err
		}
	}
	return nil
}

// statusProperties are the properties asked of systemctl, besides the
// unit's name (Id), which ties each block of the answer to its unit.
var statusProperties = []string{"Id", "ActiveState", "SubState", "Result", "ExecMainStartTimestamp"}

// parseUnitStatuses reads the output of systemctl show for the fixed
// units: one block of KEY=VALUE lines per unit, in the order asked. Any
// other key, a repeated key, a value over maxStatusValue bytes or another
// unit's name is an error; a state that is not in the allowlist becomes
// StateUnknown.
func parseUnitStatuses(out string) ([]UnitStatus, error) {
	want := controlroom.StatusUnits()
	blocks := strings.Split(strings.TrimSpace(out), "\n\n")
	if len(blocks) != len(want) {
		return nil, fmt.Errorf("systemctl answered %d units, want %d", len(blocks), len(want))
	}
	allowed := map[string]bool{}
	for _, p := range statusProperties {
		allowed[p] = true
	}
	res := make([]UnitStatus, 0, len(want))
	for i, block := range blocks {
		kv := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(block), "\n") {
			k, v, ok := strings.Cut(line, "=")
			switch {
			case !ok || !allowed[k]:
				return nil, fmt.Errorf("systemctl answered an unexpected property for unit %d", i)
			case len(v) > maxStatusValue:
				return nil, fmt.Errorf("systemctl answered a value over %d bytes for %s", maxStatusValue, k)
			}
			if _, dup := kv[k]; dup {
				return nil, fmt.Errorf("systemctl answered %s twice for unit %d", k, i)
			}
			kv[k] = v
		}
		if kv["Id"] != want[i] {
			return nil, fmt.Errorf("systemctl answered unit %q where %q was asked", kv["Id"], want[i])
		}
		u := UnitStatus{Name: want[i], ActiveState: kv["ActiveState"], SubState: kv["SubState"], Result: kv["Result"]}
		if !activeStates[u.ActiveState] {
			u.ActiveState = StateUnknown
		}
		if !subStatePattern.MatchString(u.SubState) {
			u.SubState = StateUnknown
		}
		if !results[u.Result] {
			u.Result = StateUnknown
		}
		if since := kv["ExecMainStartTimestamp"]; sincePattern.MatchString(since) {
			u.Since = since
		}
		res = append(res, u)
	}
	return res, nil
}

// ControlRoomStatus reads the state of the fixed units of the pod of
// control room crUID with systemctl --user show. It asks nothing else and
// takes nothing but the control-room UID.
func (o *SystemOps) ControlRoomStatus(ctx context.Context, crUID int) ([]UnitStatus, error) {
	if !cruid.Valid(crUID) {
		return nil, fmt.Errorf("control-room uid %d is outside %d-%d", crUID, cruid.Min, cruid.Max)
	}
	a := controlRoomAccount(crUID)
	if o.runSystemctl == nil {
		u, err := lookupAccount(a.name, crUID, a.home)
		if err != nil {
			return nil, err
		}
		if u == nil {
			return nil, fmt.Errorf("control-room user %s does not exist", a.name)
		}
	}
	args := []string{"show"}
	for _, p := range statusProperties {
		args = append(args, "-p", p)
	}
	args = append(args, "--")
	args = append(args, controlroom.StatusUnits()...)
	out, err := o.systemctl(ctx, a, args...)
	if err != nil {
		return nil, fmt.Errorf("systemctl show for %s: %w", a.name, err)
	}
	return parseUnitStatuses(out)
}
