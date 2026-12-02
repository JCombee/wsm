package helper

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/netpolicy"
)

const (
	podImage   = "1111111111111111111111111111111111111111111111111111111111111111"
	podS3Image = "2222222222222222222222222222222222222222222222222222222222222222"
)

func TestControlRoomPodRequests(t *testing.T) {
	secrets, err := controlroom.NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(secrets)
	sec := string(raw)
	// A set with one bad value, and one with an unknown field.
	bad := secrets
	bad.DBPassword = "short"
	rawBad, _ := json.Marshal(bad)
	extra := strings.TrimSuffix(sec, "}") + `,"extra":"x"}`

	ops := &fakeOps{}
	srv := &Server{Ops: ops, AllowedUID: uint32(os.Getuid()), Logf: func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		for _, v := range secrets.Values() {
			if strings.Contains(line, v) {
				t.Errorf("helper log holds a secret: %s", line)
			}
		}
	}}
	ensure := func(fields string) string { return `{"type":"ensure_control_room_pod",` + fields + `}` }
	all := `"uid":50000,"cr_uid":60600,"image":"` + podImage + `","s3_image":"` + podS3Image + `"`
	tests := []struct {
		name string
		msg  string
	}{
		{"ensure without secrets", ensure(all)},
		{"ensure without image", ensure(`"uid":50000,"cr_uid":60600,"s3_image":"` + podS3Image + `","secrets":` + sec)},
		{"ensure without uid", ensure(`"cr_uid":60600,"image":"` + podImage + `","s3_image":"` + podS3Image + `","secrets":` + sec)},
		{"ensure with an image name", ensure(`"uid":50000,"cr_uid":60600,"image":"localhost/cr:1","s3_image":"` + podS3Image + `","secrets":` + sec)},
		{"ensure with a short image ID", ensure(`"uid":50000,"cr_uid":60600,"image":"` + podImage[:12] + `","s3_image":"` + podS3Image + `","secrets":` + sec)},
		{"ensure with sha256: prefix", ensure(`"uid":50000,"cr_uid":60600,"image":"sha256:` + podImage + `","s3_image":"` + podS3Image + `","secrets":` + sec)},
		{"ensure with a bad secret", ensure(all + `,"secrets":` + string(rawBad))},
		{"ensure with an unknown secret field", ensure(all + `,"secrets":` + extra)},
		{"ensure with secrets as a string", ensure(all + `,"secrets":"x"`)},
		{"ensure with egress", ensure(all + `,"secrets":` + sec + `,"egress":[]`)},
		{"ensure with a port", ensure(all + `,"secrets":` + sec + `,"port":20000`)},
		{"ensure with a unit", ensure(all + `,"secrets":` + sec + `,"unit":"x"`)},
		{"ensure with a URL as host", ensure(all + `,"secrets":` + sec + `,"hosts":{"board":"https://a.test"}`)},
		{"ensure with a path as host", ensure(all + `,"secrets":` + sec + `,"hosts":{"hook":"/etc/passwd"}`)},
		{"ensure with an upper-case host", ensure(all + `,"secrets":` + sec + `,"hosts":{"board":"A.test"}`)},
		{"ensure with an unknown host field", ensure(all + `,"secrets":` + sec + `,"hosts":{"board":"a.test","env":"x"}`)},
		{"hosts on a start request", `{"type":"start_control_room","cr_uid":60600,"hosts":{"board":"a.test"}}`},
		{"start without cr_uid", `{"type":"start_control_room"}`},
		{"start with uid", `{"type":"start_control_room","cr_uid":60600,"uid":50000}`},
		{"start with a project uid", `{"type":"start_control_room","cr_uid":50000}`},
		{"stop with image", `{"type":"stop_control_room","cr_uid":60600,"image":"` + podImage + `"}`},
		{"egress without dns", `{"type":"set_control_room_egress","cr_uid":60600,"egress":[]}`},
		{"egress without list", `{"type":"set_control_room_egress","cr_uid":60600,"dns":false}`},
		{"egress null list", `{"type":"set_control_room_egress","cr_uid":60600,"egress":null,"dns":false}`},
		{"egress loopback", `{"type":"set_control_room_egress","cr_uid":60600,"egress":["127.0.0.1:443"],"dns":false}`},
		{"egress host bits", `{"type":"set_control_room_egress","cr_uid":60600,"egress":["192.0.2.1/24:443"],"dns":false}`},
		{"egress ipv6", `{"type":"set_control_room_egress","cr_uid":60600,"egress":["[2001:db8::1]:443"],"dns":false}`},
		{"egress port 0", `{"type":"set_control_room_egress","cr_uid":60600,"egress":["192.0.2.1:0"],"dns":false}`},
		{"egress twice", `{"type":"set_control_room_egress","cr_uid":60600,"egress":["192.0.2.1:443","192.0.2.1:443"],"dns":false}`},
		{"egress as objects", `{"type":"set_control_room_egress","cr_uid":60600,"egress":[{"cidr":"192.0.2.0/24","port":443}],"dns":false}`},
		{"egress dns as string", `{"type":"set_control_room_egress","cr_uid":60600,"egress":[],"dns":"yes"}`},
		{"egress with uid", `{"type":"set_control_room_egress","cr_uid":60600,"uid":50000,"egress":[],"dns":false}`},
		{"egress on a project request", `{"type":"create_project_user","uid":50000,"egress":[]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(ops.Calls())
			resp := rawExchange(t, srv, []byte(tt.msg))
			if !strings.Contains(resp, `"ok":false`) || !strings.Contains(resp, "invalid request") {
				t.Errorf("response %q, want an invalid-request error", resp)
			}
			for _, v := range secrets.Values() {
				if strings.Contains(resp, v) {
					t.Errorf("response holds a secret: %s", resp)
				}
			}
			if after := ops.Calls(); len(after) != before {
				t.Errorf("operation ran: %v", after[before:])
			}
		})
	}

	// Controls: valid requests reach the operations, an empty allowlist too.
	puid, crUID := 50000, 60600
	f, tr := false, true
	none, some := []string{}, []string{"192.0.2.0/24:443", "198.51.100.7:8443"}
	for _, req := range []Request{
		{Type: TypeEnsureControlRoomPod, UID: &puid, CRUID: &crUID, Image: podImage, S3Image: podS3Image, Secrets: &secrets},
		{Type: TypeEnsureControlRoomPod, UID: &puid, CRUID: &crUID, Image: podImage, S3Image: podS3Image, Secrets: &secrets,
			Hosts: &controlroom.PodHosts{Board: "shop.wsm-board.test", Hook: "shop.wsm-hooks.test"}},
		{Type: TypeStartControlRoom, CRUID: &crUID},
		{Type: TypeStopControlRoom, CRUID: &crUID},
		{Type: TypeSetControlRoomEgress, CRUID: &crUID, Egress: &none, DNS: &f},
		{Type: TypeSetControlRoomEgress, CRUID: &crUID, Egress: &some, DNS: &tr},
	} {
		if err := clientDo(t, srv, req); err != nil {
			t.Fatalf("valid %s: %v", req.Type, err)
		}
	}
	want := []string{
		"ensure pod wsm-cr-60600 for 50000 1111 2222",
		"ensure pod wsm-cr-60600 for 50000 1111 2222",
		"start pod wsm-cr-60600",
		"stop pod wsm-cr-60600",
		"egress wsm-cr-60600 [] dns=false",
		"egress wsm-cr-60600 [192.0.2.0/24 port 443 198.51.100.7/32 port 8443] dns=true",
	}
	if got := ops.Calls(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestControlRoomPodRequestSize keeps the largest requests below MaxMessage.
func TestControlRoomPodRequestSize(t *testing.T) {
	secrets, err := controlroom.NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	puid, crUID := 59999, 61099
	ensure, _ := json.Marshal(Request{Type: TypeEnsureControlRoomPod, UID: &puid, CRUID: &crUID,
		Image: podImage, S3Image: podS3Image, Secrets: &secrets})
	var rules []string
	for i := range netpolicy.MaxEgressRules {
		rules = append(rules, fmt.Sprintf("203.0.%d.%d/32:65535", 100+i/100, 100+i%100))
	}
	dns := true
	egress, _ := json.Marshal(Request{Type: TypeSetControlRoomEgress, CRUID: &crUID, Egress: &rules, DNS: &dns})
	for name, b := range map[string][]byte{"ensure": ensure, "egress": egress} {
		if len(b) > MaxMessage {
			t.Errorf("largest %s request is %d bytes, above %d", name, len(b), MaxMessage)
		}
		if _, err := DecodeRequest(strings.NewReader(string(b))); err != nil {
			t.Errorf("largest %s request: %v", name, err)
		}
	}
}

func TestSetControlRoomEgress(t *testing.T) {
	wsm0 := netip.MustParseAddr("10.255.0.1")
	var scripts []string
	o := &SystemOps{WSM0Addr: wsm0, runNft: func(_ context.Context, script string) error {
		scripts = append(scripts, script)
		return nil
	}}
	rules := []netpolicy.EgressRule{{CIDR: netip.MustParsePrefix("192.0.2.0/24"), Port: 443}}
	if err := o.SetControlRoomEgress(context.Background(), 60601, rules, true); err != nil {
		t.Fatal(err)
	}
	want, _ := netpolicy.CREgressScript(60601, rules, true, wsm0)
	if len(scripts) != 1 || scripts[0] != want {
		t.Errorf("scripts = %q, want %q", scripts, want)
	}
	// wsm0 is refused here, where the helper knows it.
	bad := []netpolicy.EgressRule{{CIDR: netip.MustParsePrefix("10.255.0.1/32"), Port: 7443}}
	if err := o.SetControlRoomEgress(context.Background(), 60601, bad, false); err == nil {
		t.Error("an allowlist with wsm0 was applied")
	}
	if err := o.SetControlRoomEgress(context.Background(), 50000, nil, false); err == nil {
		t.Error("a project uid was accepted")
	}
	if len(scripts) != 1 {
		t.Errorf("refused allowlists reached nft: %q", scripts[1:])
	}
}

func TestControlRoomUnits(t *testing.T) {
	units, err := ControlRoomUnits(60605, 50012, podImage, podS3Image, controlroom.PodHosts{})
	if err != nil {
		t.Fatal(err)
	}
	var paperclip, pod string
	for _, u := range units {
		switch u.Name {
		case controlroom.PaperclipContainer + ".container":
			paperclip = u.Content
		case controlroom.PodName + ".pod":
			pod = u.Content
		}
	}
	if !strings.Contains(paperclip, "\nVolume=/run/wsm/tenant/50012/tenant.sock:"+controlroom.TenantSocketMount+"\n") {
		t.Errorf("Paperclip does not mount its own tenant socket:\n%s", paperclip)
	}
	if !strings.Contains(pod, "PublishPort=127.0.0.1:21005:3100") || strings.Contains(pod, "[Install]") {
		t.Errorf("pod unit:\n%s", pod)
	}
	for _, tt := range []struct{ cr, p int }{{50000, 50012}, {60605, 60600}, {61100, 50012}} {
		if _, err := ControlRoomUnits(tt.cr, tt.p, podImage, podS3Image, controlroom.PodHosts{}); err == nil {
			t.Errorf("ControlRoomUnits(%d, %d): no error", tt.cr, tt.p)
		}
	}
}

func TestControlRoomUnitsWithHosts(t *testing.T) {
	hosts := controlroom.PodHosts{Board: "shop.wsm-board.test", Hook: "shop.wsm-hooks.test"}
	units, err := ControlRoomUnits(60605, 50012, podImage, podS3Image, hosts)
	if err != nil {
		t.Fatal(err)
	}
	var pc string
	for _, u := range units {
		if u.Name == controlroom.PaperclipContainer+".container" {
			pc = u.Content
		}
	}
	for _, want := range []string{"PAPERCLIP_MANAGED_RUNTIME_PUBLIC_URL=https://shop.wsm-board.test",
		"PAPERCLIP_CHAT_WEBHOOK_PUBLIC_URL=https://shop.wsm-hooks.test"} {
		if !strings.Contains(pc, want) {
			t.Errorf("Paperclip unit lacks %s:\n%s", want, pc)
		}
	}
	if _, err := ControlRoomUnits(60605, 50012, podImage, podS3Image, controlroom.PodHosts{Board: "a test"}); err == nil {
		t.Error("a bad board host was accepted")
	}
}
