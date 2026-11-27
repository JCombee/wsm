package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
)

func TestImageRequests(t *testing.T) {
	ops := &fakeOps{}
	srv := &Server{Ops: ops, AllowedUID: uint32(os.Getuid()), Logf: t.Logf}
	transfer := func(fields string) string { return `{"type":"transfer_control_room_images",` + fields + `}` }
	both := `"image":"` + podImage + `","s3_image":"` + podS3Image + `"`
	for _, tt := range []struct{ name, msg string }{
		{"build with a cr_uid", `{"type":"build_control_room_images","cr_uid":60600}`},
		{"build with an image", `{"type":"build_control_room_images","image":"` + podImage + `"}`},
		{"build with a path", `{"type":"build_control_room_images","context":"/tmp"}`},
		{"transfer without cr_uid", transfer(both)},
		{"transfer without the object store image", transfer(`"cr_uid":60600,"image":"` + podImage + `"`)},
		{"transfer with a project uid", transfer(`"cr_uid":50000,` + both)},
		{"transfer with uid", transfer(`"cr_uid":60600,"uid":50000,` + both)},
		{"transfer with an image name", transfer(`"cr_uid":60600,"image":"localhost/wsm-control-room:build","s3_image":"` + podS3Image + `"`)},
		{"transfer with a short ID", transfer(`"cr_uid":60600,"image":"` + podImage[:12] + `","s3_image":"` + podS3Image + `"`)},
		{"transfer with secrets", transfer(`"cr_uid":60600,` + both + `,"secrets":{}`)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := len(ops.Calls())
			resp := rawExchange(t, srv, []byte(tt.msg))
			if !strings.Contains(resp, `"ok":false`) || !strings.Contains(resp, "invalid request") {
				t.Errorf("response %q, want an invalid-request error", resp)
			}
			if after := ops.Calls(); len(after) != before {
				t.Errorf("operation ran: %v", after[before:])
			}
		})
	}

	// A build answers with both IDs; a transfer reaches its operation.
	resp := rawExchange(t, srv, []byte(`{"type":"build_control_room_images"}`))
	var got Response
	if err := json.Unmarshal([]byte(resp), &got); err != nil || !got.OK || got.Image != podImage || got.S3Image != podS3Image {
		t.Errorf("build response %q (%v)", resp, err)
	}
	crUID := 60600
	if err := clientDo(t, srv, Request{Type: TypeTransferControlRoomImages, CRUID: &crUID, Image: podImage, S3Image: podS3Image}); err != nil {
		t.Fatalf("valid transfer: %v", err)
	}
	if calls := ops.Calls(); len(calls) != 2 || calls[0] != "build images" || calls[1] != "transfer 60600 111111111111 222222222222" {
		t.Errorf("calls %v", calls)
	}
}

// TestImageOpsDoNotBlock: a build takes minutes, and other operations go
// on meanwhile; a second image operation waits for the first.
func TestImageOpsDoNotBlock(t *testing.T) {
	ops := &fakeOps{build: make(chan struct{})}
	srv := &Server{Ops: ops, AllowedUID: uint32(os.Getuid()), Logf: t.Logf}
	built := make(chan string, 1)
	go func() { built <- rawExchange(t, srv, []byte(`{"type":"build_control_room_images"}`)) }()
	// Wait until the build holds the image lock.
	deadline := time.Now().Add(5 * time.Second)
	for srv.imageMu.TryLock() {
		srv.imageMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the build did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	uid := 50000
	if err := clientDo(t, srv, Request{Type: TypeCreateProjectUser, UID: &uid}); err != nil {
		t.Fatalf("create during a build: %v", err)
	}
	transferred := make(chan error, 1)
	crUID := 60600
	go func() {
		transferred <- clientDo(t, srv, Request{Type: TypeTransferControlRoomImages, CRUID: &crUID, Image: podImage, S3Image: podS3Image})
	}()
	select {
	case err := <-transferred:
		t.Fatalf("transfer finished during the build: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(ops.build)
	if resp := <-built; !strings.Contains(resp, `"ok":true`) {
		t.Errorf("build response %q", resp)
	}
	if err := <-transferred; err != nil {
		t.Errorf("transfer after the build: %v", err)
	}
	calls := ops.Calls()
	if len(calls) != 3 || calls[0] != "create wsm-p-50000" || calls[1] != "build images" {
		t.Errorf("calls %v", calls)
	}
}

// fakeStores is the podman of several accounts: per account, which
// references name which image ID.
type fakeStores struct {
	t       *testing.T
	refs    map[string]map[string]string // account -> reference -> ID
	calls   []string
	fail    map[string]error // "account verb" -> error
	warn    bool             // podman prints a warning before its output
	arrival string           // when set, a moved image arrives under this ID
}

// resolve finds a reference or a full ID in a store, as podman does.
func resolve(store map[string]string, ref string) (string, bool) {
	if id, ok := store[ref]; ok {
		return id, true
	}
	for _, id := range store {
		if id == ref {
			return id, true
		}
	}
	return "", false
}

func (f *fakeStores) podman(_ context.Context, a account, stdin *strings.Reader, args ...string) (string, error) {
	if stdin != nil {
		f.t.Errorf("podman %v got stdin", args)
	}
	f.calls = append(f.calls, a.name+" "+strings.Join(args, " "))
	if err := f.fail[a.name+" "+args[0]]; err != nil {
		return "", err
	}
	store := f.refs[a.name]
	switch {
	case len(args) == 3 && args[0] == "image" && args[1] == "exists":
		if _, ok := resolve(store, args[2]); !ok {
			return "", errors.New("exit status 1")
		}
		return "", nil
	case len(args) == 5 && args[0] == "image" && args[1] == "inspect" && args[3] == "{{.Id}}":
		id, ok := resolve(store, args[4])
		if !ok {
			return "Error: " + args[4] + ": image not known\n", errors.New("exit status 125")
		}
		out := id + "\n"
		if f.warn {
			out = "time=\"x\" level=warning msg=\"The cgroupv2 manager is set to systemd\"\n" + out
		}
		return out, nil
	case len(args) == 3 && args[0] == "tag":
		id, ok := resolve(store, args[1])
		if !ok {
			return "", errors.New("image not known")
		}
		store[args[2]] = id
		return "", nil
	case len(args) == 3 && args[0] == "image" && args[1] == "prune":
		return "", nil
	}
	f.t.Errorf("unexpected podman %v as %s", args, a.name)
	return "", errors.New("unexpected")
}

func (f *fakeStores) long(_ context.Context, a account, args ...string) (string, error) {
	f.calls = append(f.calls, a.name+" "+strings.Join(args, " "))
	if err := f.fail[a.name+" "+args[0]]; err != nil {
		return "", err
	}
	store := f.refs[a.name]
	switch args[0] {
	case "pull":
		ref := args[len(args)-1]
		store[ref] = fmt.Sprintf("%064x", len(store)+0xa0)
	case "build":
		store[BuildTag] = strings.Repeat("c", 64)
	default:
		f.t.Errorf("unexpected long podman %v", args)
	}
	return "", nil
}

func (f *fakeStores) transfer(_ context.Context, from, to account, id string) error {
	f.calls = append(f.calls, fmt.Sprintf("move %.12s %s -> %s", id, from.name, to.name))
	if _, ok := resolve(f.refs[from.name], id); !ok {
		f.t.Errorf("moved %.12s, which %s does not have", id, from.name)
	}
	got := id
	if f.arrival != "" {
		got = f.arrival
	}
	f.refs[to.name][got] = got
	return nil
}

var (
	testBuildAccount = account{name: BuildUser, uid: 990, home: BuildHome}
	testCRAccount    = account{name: "wsm-cr-60600", uid: 60600, home: "/home/wsm-cr-60600"}
)

func (f *fakeStores) ops() *SystemOps {
	return &SystemOps{
		Logf:                  f.t.Logf,
		runPodman:             f.podman,
		runPodmanLong:         f.long,
		runTransfer:           f.transfer,
		checkContextFn:        func() error { return nil },
		lookupBuildUser:       func(context.Context) (account, error) { return testBuildAccount, nil },
		lookupControlRoomUser: func(context.Context, int) (account, error) { return testCRAccount, nil },
	}
}

func TestBuildControlRoomImages(t *testing.T) {
	f := &fakeStores{t: t, warn: true, refs: map[string]map[string]string{BuildUser: {}}}
	image, s3Image, err := f.ops().BuildControlRoomImages(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if image != strings.Repeat("c", 64) || !controlroom.ValidImageID(s3Image) {
		t.Errorf("IDs %q %q", image, s3Image)
	}
	want := []string{
		"wsm-build image exists " + controlroom.BaseImage,
		"wsm-build pull --quiet " + controlroom.BaseImage,
		"wsm-build image exists " + controlroom.S3ImageRef,
		"wsm-build pull --quiet " + controlroom.S3ImageRef,
		"wsm-build build --pull=never --layers --tag " + BuildTag + " --file " + BuildContextDir + "/deploy/controlroom/Containerfile " + BuildContextDir,
		"wsm-build image inspect --format {{.Id}} " + BuildTag,
		"wsm-build tag " + image + " localhost/wsm-control-room:cccccccccccc",
		"wsm-build image inspect --format {{.Id}} " + controlroom.S3ImageRef,
		"wsm-build image prune --force",
	}
	if strings.Join(f.calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(f.calls, "\n"), strings.Join(want, "\n"))
	}
	// A second build pulls nothing.
	f.calls = nil
	if _, _, err := f.ops().BuildControlRoomImages(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, " pull ") {
			t.Errorf("second build pulled: %s", c)
		}
	}

	// Failures stop the build, and nothing is tagged or pruned.
	for _, tt := range []struct{ name, fail string }{
		{"context", ""},
		{"pull", "wsm-build pull"},
		{"build", "wsm-build build"},
		{"inspect", "wsm-build image"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeStores{t: t, refs: map[string]map[string]string{BuildUser: {}}, fail: map[string]error{}}
			ops := f.ops()
			if tt.fail == "" {
				ops.checkContextFn = func() error { return errors.New("not root's") }
			} else {
				f.fail[tt.fail] = errors.New("boom")
			}
			if _, _, err := ops.BuildControlRoomImages(context.Background()); err == nil {
				t.Fatal("build succeeded")
			}
			for _, c := range f.calls {
				if strings.Contains(c, " tag ") || strings.Contains(c, " prune ") {
					t.Errorf("ran %q after a failure", c)
				}
			}
		})
	}
}

func TestTransferControlRoomImages(t *testing.T) {
	built := func() map[string]map[string]string {
		return map[string]map[string]string{
			BuildUser:      {podImage: podImage, podS3Image: podS3Image},
			"wsm-cr-60600": {},
		}
	}
	t.Run("moves both, checks them and tags them", func(t *testing.T) {
		f := &fakeStores{t: t, warn: true, refs: built()}
		if err := f.ops().TransferControlRoomImages(context.Background(), 60600, podImage, podS3Image); err != nil {
			t.Fatal(err)
		}
		moves := 0
		for _, c := range f.calls {
			if strings.HasPrefix(c, "move ") {
				moves++
			}
		}
		cr := f.refs["wsm-cr-60600"]
		if moves != 2 || cr[ApprovedImageTag] != podImage || cr[ApprovedS3ImageTag] != podS3Image {
			t.Errorf("moves %d, store %v, calls %v", moves, cr, f.calls)
		}
		// Again: nothing moves, and the build user is not even asked.
		f.calls = nil
		if err := f.ops().TransferControlRoomImages(context.Background(), 60600, podImage, podS3Image); err != nil {
			t.Fatal(err)
		}
		for _, c := range f.calls {
			if strings.HasPrefix(c, "move ") || strings.HasPrefix(c, BuildUser) {
				t.Errorf("second transfer ran %q", c)
			}
		}
	})
	t.Run("an image the build user lacks", func(t *testing.T) {
		refs := built()
		delete(refs[BuildUser], podImage)
		f := &fakeStores{t: t, refs: refs}
		err := f.ops().TransferControlRoomImages(context.Background(), 60600, podImage, podS3Image)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("err %v, want ErrNotFound", err)
		}
		if len(refs["wsm-cr-60600"]) != 0 {
			t.Errorf("control room got %v", refs["wsm-cr-60600"])
		}
	})
	t.Run("an image that arrives under another ID", func(t *testing.T) {
		f := &fakeStores{t: t, refs: built(), arrival: strings.Repeat("d", 64)}
		err := f.ops().TransferControlRoomImages(context.Background(), 60600, podImage, podS3Image)
		if err == nil {
			t.Fatal("transfer succeeded")
		}
		if _, ok := f.refs["wsm-cr-60600"][ApprovedImageTag]; ok {
			t.Error("the wrong image got the approved tag")
		}
	})
	t.Run("invalid input", func(t *testing.T) {
		f := &fakeStores{t: t, refs: built()}
		for _, c := range []struct {
			uid       int
			image, s3 string
		}{
			{50000, podImage, podS3Image},
			{60600, podImage[:12], podS3Image},
			{60600, podImage, "sha256:" + podS3Image[7:]},
		} {
			if err := f.ops().TransferControlRoomImages(context.Background(), c.uid, c.image, c.s3); err == nil {
				t.Errorf("transfer %d %q %q succeeded", c.uid, c.image, c.s3)
			}
		}
		if len(f.calls) != 0 {
			t.Errorf("podman ran: %v", f.calls)
		}
	})
}

func TestCheckBuildContext(t *testing.T) {
	me := uint32(os.Getuid())
	mk := func(t *testing.T) string {
		dir := filepath.Join(t.TempDir(), "ctx")
		for _, d := range []string{"deploy/controlroom", "integrations/paperclip-provider/src"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range []string{"deploy/controlroom/Containerfile", "integrations/paperclip-provider/src/plugin.ts"} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(filepath.Dir(dir), 0o755); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	if err := checkBuildContext(mk(t), me); err != nil {
		t.Fatalf("clean context: %v", err)
	}
	if me != 0 {
		if err := checkBuildContext(mk(t), 0); err == nil {
			t.Error("a context of another owner passed")
		}
	}
	for _, tt := range []struct {
		name  string
		spoil func(dir string) error
	}{
		{"group-writable file", func(dir string) error {
			return os.Chmod(filepath.Join(dir, "deploy/controlroom/Containerfile"), 0o664)
		}},
		{"world-writable directory", func(dir string) error {
			return os.Chmod(filepath.Join(dir, "integrations"), 0o757)
		}},
		{"symlink", func(dir string) error {
			return os.Symlink("/etc/shadow", filepath.Join(dir, "deploy/controlroom/shadow"))
		}},
		{"fifo", func(dir string) error {
			return syscall.Mkfifo(filepath.Join(dir, "deploy/controlroom/fifo"), 0o644)
		}},
		{"missing", func(dir string) error { return os.RemoveAll(dir) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := mk(t)
			if err := tt.spoil(dir); err != nil {
				t.Fatal(err)
			}
			if err := checkBuildContext(dir, me); err == nil {
				t.Error("spoiled context passed")
			}
		})
	}
}

func TestTailBuffer(t *testing.T) {
	var b tailBuffer
	b.Write([]byte(strings.Repeat("a", maxToolOutput)))
	b.Write([]byte("the end"))
	if s := b.String(); len(s) != maxToolOutput || !strings.HasSuffix(s, "the end") {
		t.Errorf("kept %d bytes ending %q", len(s), lastBytes(s, 10))
	}
	if lastBytes("abc", 5) != "abc" || lastBytes("abcdef", 2) != "ef" {
		t.Error("lastBytes")
	}
}
