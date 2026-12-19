package helper

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/controlroom"
)

// showOutput is what systemctl --user show prints for the fixed units.
func showOutput(mut func(i int, kv map[string]string)) string {
	var blocks []string
	for i, name := range controlroom.StatusUnits() {
		kv := map[string]string{"Id": name, "ActiveState": "active", "SubState": "running", "Result": "success",
			"ExecMainStartTimestamp": "Sat 2026-12-19 10:00:00 UTC"}
		if mut != nil {
			mut(i, kv)
		}
		var lines []string
		for _, k := range statusProperties {
			if v, ok := kv[k]; ok {
				lines = append(lines, k+"="+v)
			}
		}
		for k, v := range kv {
			if !slicesContains(statusProperties, k) {
				lines = append(lines, k+"="+v)
			}
		}
		blocks = append(blocks, strings.Join(lines, "\n"))
	}
	return strings.Join(blocks, "\n\n") + "\n"
}

func slicesContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestParseUnitStatuses(t *testing.T) {
	got, err := parseUnitStatuses(showOutput(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkUnitStatuses(got); err != nil {
		t.Fatal(err)
	}
	if got[0].Name != controlroom.PodService || got[4].Name != "wsm-cr-paperclip.service" ||
		got[2].ActiveState != "active" || got[2].Since != "Sat 2026-12-19 10:00:00 UTC" {
		t.Errorf("statuses: %+v", got)
	}

	// A unit that never ran has no start time.
	got, err = parseUnitStatuses(showOutput(func(i int, kv map[string]string) {
		if i == 3 {
			kv["ActiveState"], kv["SubState"], kv["ExecMainStartTimestamp"] = "inactive", "dead", ""
		}
	}))
	if err != nil || got[3].ActiveState != "inactive" || got[3].Since != "" {
		t.Fatalf("a unit that never ran: %+v %v", got, err)
	}

	// A state that is not in the allowlist becomes "unknown".
	got, err = parseUnitStatuses(showOutput(func(i int, kv map[string]string) {
		if i == 1 {
			kv["ActiveState"], kv["SubState"], kv["Result"] = "exploding", "Not A State!", "mystery"
		}
	}))
	if err != nil || got[1].ActiveState != "unknown" || got[1].SubState != "unknown" || got[1].Result != "unknown" {
		t.Fatalf("unknown states: %+v %v", got[1], err)
	}

	for name, tc := range map[string]struct {
		out  string
		want string
	}{
		"extra property":   {showOutput(func(i int, kv map[string]string) { kv["ExecStart"] = "x" }), "unexpected property"},
		"value over 64":    {showOutput(func(i int, kv map[string]string) { kv["SubState"] = strings.Repeat("a", 65) }), "over 64 bytes"},
		"other unit":       {showOutput(func(i int, kv map[string]string) { kv["Id"] = "ssh.service" }), "where"},
		"too few units":    {strings.SplitN(showOutput(nil), "\n\n", 2)[0], "answered 1 units"},
		"line without key": {showOutput(func(i int, kv map[string]string) { kv["junk"] = "" }), "unexpected property"},
		"empty":            {"", "answered 1 units"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseUnitStatuses(tc.out); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parse: %v, want %q", err, tc.want)
			}
		})
	}
	// A repeated property is refused.
	dup := strings.Replace(showOutput(nil), "Result=success\n", "Result=success\nResult=success\n", 1)
	if _, err := parseUnitStatuses(dup); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate property: %v", err)
	}
}

func TestControlRoomStatusRequests(t *testing.T) {
	ok := `{"type":"control_room_status","cr_uid":60600}`
	if _, err := DecodeRequest(strings.NewReader(ok)); err != nil {
		t.Fatalf("valid request: %v", err)
	}
	for name, msg := range map[string]string{
		"without cr_uid":     `{"type":"control_room_status"}`,
		"with a unit":        `{"type":"control_room_status","cr_uid":60600,"unit":"ssh.service"}`,
		"with a service":     `{"type":"control_room_status","cr_uid":60600,"service":"mariadb"}`,
		"with a uid":         `{"type":"control_room_status","cr_uid":60600,"uid":50000}`,
		"with a project uid": `{"type":"control_room_status","cr_uid":50000}`,
		"uid out of range":   `{"type":"control_room_status","cr_uid":99999999}`,
		"cr_uid as string":   `{"type":"control_room_status","cr_uid":"60600"}`,
		"uid as a name":      `{"type":"control_room_status","cr_uid":"wsm-cr-60600"}`,
		"twice":              `{"type":"control_room_status","cr_uid":60600,"cr_uid":60601}`,
		"upper case field":   `{"type":"control_room_status","CR_UID":60600}`,
		"empty extra field":  `{"type":"control_room_status","cr_uid":60600,"image":""}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeRequest(strings.NewReader(msg)); err == nil {
				t.Errorf("%s was accepted", msg)
			}
		})
	}
}

func TestControlRoomStatusOps(t *testing.T) {
	var gotArgs []string
	ops := &SystemOps{runSystemctl: func(_ context.Context, a account, args ...string) (string, error) {
		gotArgs = args
		if a.name != "wsm-cr-60600" {
			t.Errorf("ran as %s", a.name)
		}
		return showOutput(nil), nil
	}}
	got, err := ops.ControlRoomStatus(context.Background(), 60600)
	if err != nil || len(got) != 5 {
		t.Fatalf("status: %+v %v", got, err)
	}
	// Only the fixed units and the fixed properties are asked.
	want := "show -p Id -p ActiveState -p SubState -p Result -p ExecMainStartTimestamp -- " + strings.Join(controlroom.StatusUnits(), " ")
	if strings.Join(gotArgs, " ") != want {
		t.Errorf("systemctl args:\n%s\nwant\n%s", strings.Join(gotArgs, " "), want)
	}
	if _, err := ops.ControlRoomStatus(context.Background(), 50000); err == nil {
		t.Error("a project uid was accepted")
	}
}

func TestControlRoomStatusServer(t *testing.T) {
	units := []UnitStatus{}
	for _, n := range controlroom.StatusUnits() {
		units = append(units, UnitStatus{Name: n, ActiveState: "active", SubState: "running", Result: "success"})
	}
	ops := &fakeOps{units: units}
	srv := &Server{Ops: ops, AllowedUID: uint32(os.Getuid()), Logf: func(string, ...any) {}}
	resp := rawExchange(t, srv, []byte(`{"type":"control_room_status","cr_uid":60600}`))
	var r Response
	if err := json.Unmarshal([]byte(resp), &r); err != nil || !r.OK || len(r.Units) != 5 {
		t.Fatalf("response %s: %+v %v", resp, r, err)
	}
	if len(resp) > MaxMessage {
		t.Errorf("response is %d bytes", len(resp))
	}
	if calls := ops.Calls(); len(calls) != 1 || calls[0] != "status wsm-cr-60600" {
		t.Errorf("calls %v", calls)
	}
	// A request with an extra field never reaches the operation.
	before := len(ops.Calls())
	resp = rawExchange(t, srv, []byte(`{"type":"control_room_status","cr_uid":60600,"unit":"x"}`))
	if !strings.Contains(resp, `unknown field \"unit\"`) || len(ops.Calls()) != before {
		t.Errorf("extra field: %s", resp)
	}
}

func TestClientChecksStatusUnits(t *testing.T) {
	good := []UnitStatus{}
	for _, n := range controlroom.StatusUnits() {
		good = append(good, UnitStatus{Name: n, ActiveState: "active", SubState: "running", Result: "success"})
	}
	if err := checkUnitStatuses(good); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func([]UnitStatus) []UnitStatus{
		"missing unit": func(u []UnitStatus) []UnitStatus { return u[:4] },
		"other name":   func(u []UnitStatus) []UnitStatus { u[2].Name = "ssh.service"; return u },
		"bad state":    func(u []UnitStatus) []UnitStatus { u[1].ActiveState = "bad"; return u },
		"bad since":    func(u []UnitStatus) []UnitStatus { u[1].Since = "yesterday"; return u },
	} {
		t.Run(name, func(t *testing.T) {
			c := append([]UnitStatus(nil), good...)
			if err := checkUnitStatuses(mut(c)); err == nil {
				t.Error("accepted")
			}
		})
	}
}
