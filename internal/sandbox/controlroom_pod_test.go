package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/helper"
	"github.com/JCombee/wsm/internal/netpolicy"
)

type fakePods struct {
	mu           sync.Mutex
	calls        []string
	secrets      controlroom.Secrets
	failEgress   bool
	failTransfer error
	hosts        controlroom.PodHosts
}

func (f *fakePods) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakePods) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

func (f *fakePods) EnsureControlRoomPod(_ context.Context, crUID, projectUID int, image, s3Image string, hosts controlroom.PodHosts, s controlroom.Secrets) error {
	f.mu.Lock()
	f.hosts = hosts
	f.secrets = s
	f.mu.Unlock()
	f.record(fmt.Sprintf("ensure %d %d %.4s %.4s", crUID, projectUID, image, s3Image))
	return nil
}

func (f *fakePods) BuildControlRoomImages(context.Context) (string, string, error) {
	f.record("build")
	return strings.Repeat("c", 64), strings.Repeat("d", 64), nil
}

func (f *fakePods) TransferControlRoomImages(_ context.Context, crUID int, image, s3Image string) error {
	f.record(fmt.Sprintf("transfer %d %.4s %.4s", crUID, image, s3Image))
	return f.failTransfer
}

func (f *fakePods) StartControlRoom(_ context.Context, crUID int) error {
	f.record(fmt.Sprintf("start %d", crUID))
	return nil
}

func (f *fakePods) StopControlRoom(_ context.Context, crUID int) error {
	f.record(fmt.Sprintf("stop %d", crUID))
	return nil
}

func (f *fakePods) SetControlRoomEgress(_ context.Context, crUID int, rules []netpolicy.EgressRule, dns bool) error {
	var specs []string
	for _, r := range rules {
		specs = append(specs, r.Spec())
	}
	f.record(fmt.Sprintf("egress %d [%s] %t", crUID, strings.Join(specs, " "), dns))
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failEgress {
		return errors.New("nft failed")
	}
	return nil
}

func rules(t *testing.T, specs ...string) []netpolicy.EgressRule {
	t.Helper()
	var out []netpolicy.EgressRule
	for _, s := range specs {
		r, err := netpolicy.ParseEgressRule(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestControlRoomPod(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	pods := &fakePods{}
	m.ControlRoomUsers, m.Tenants, m.ControlRoomPods = &fakeCRUsers{}, &fakeTenants{}, pods
	p := newProjectFor(t, m)
	uid := cruid.Min
	if _, err := m.CreateControlRoom(ctx, "app", crName); err != nil {
		t.Fatal(err)
	}
	// A new control room starts closed.
	if got, want := pods.take(), []string{fmt.Sprintf("egress %d [] false", uid)}; !slices.Equal(got, want) {
		t.Errorf("calls after create = %q, want %q", got, want)
	}

	// Egress: wsm0 and loopback are refused before anything is stored.
	for _, bad := range [][]netpolicy.EgressRule{
		{{CIDR: netip.MustParsePrefix(netpolicy.DefaultWSM0Addr + "/32"), Port: 7443}},
		rules(t, "127.0.0.1:80"),
	} {
		if err := m.SetControlRoomEgress(ctx, "app", bad, false); !errors.Is(err, ErrInvalid) {
			t.Errorf("egress %v: err = %v, want ErrInvalid", bad, err)
		}
	}
	if err := m.SetControlRoomEgress(ctx, "app", rules(t, "198.51.100.7:443", "192.0.2.0/24:443"), true); err != nil {
		t.Fatal(err)
	}
	if got, want := pods.take(), []string{fmt.Sprintf("egress %d [192.0.2.0/24:443 198.51.100.7/32:443] true", uid)}; !slices.Equal(got, want) {
		t.Errorf("egress calls = %q, want %q (sorted, from the store)", got, want)
	}
	if err := m.SetControlRoomEgress(ctx, "nope", nil, false); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("egress of a missing project: err = %v", err)
	}

	// The pod needs approved images.
	if err := m.StartControlRoom(ctx, "app"); !errors.Is(err, ErrNoImages) {
		t.Errorf("start without images: err = %v, want ErrNoImages", err)
	}
	img, s3img := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := m.SetControlRoomImages(ctx, "app", "localhost/cr:1", s3img); !errors.Is(err, ErrInvalid) {
		t.Errorf("image by name: err = %v, want ErrInvalid", err)
	}
	if err := m.SetControlRoomImages(ctx, "app", img, s3img); err != nil {
		t.Fatal(err)
	}
	if err := m.StartControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	// The images move before the lock, and once more (a quick check)
	// right before the units.
	transfer := fmt.Sprintf("transfer %d aaaa bbbb", uid)
	egress := fmt.Sprintf("egress %d [192.0.2.0/24:443 198.51.100.7/32:443] true", uid)
	want := []string{
		transfer,
		egress,
		transfer,
		fmt.Sprintf("ensure %d %d aaaa bbbb", uid, p.LinuxUID),
		fmt.Sprintf("start %d", uid),
	}
	if got := pods.take(); !slices.Equal(got, want) {
		t.Errorf("start calls = %q, want %q", got, want)
	}
	s, ok, err := m.ControlRoomSecrets(ctx, p.ID)
	if err != nil || !ok || pods.secrets != s {
		t.Errorf("the pod got other secrets than the control room's (ok %v, err %v)", ok, err)
	}
	if _, cr, _ := m.ControlRoom(ctx, "app"); !cr.PodEnabled {
		t.Error("pod not enabled after start")
	}
	if pods.hosts != (controlroom.PodHosts{}) {
		t.Errorf("hosts without front door = %+v", pods.hosts)
	}
	// With the front door, the pod learns its public hosts (ADR 0028).
	m.Host.BoardDomain, m.Host.HookDomain = "wsm-board.test", "wsm-hooks.test"
	if err := m.StartControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	pods.take()
	if want := (controlroom.PodHosts{Board: "app.wsm-board.test", Hook: "app.wsm-hooks.test"}); pods.hosts != want {
		t.Errorf("hosts = %+v, want %+v", pods.hosts, want)
	}

	// A restart of wsm applies the egress again and starts the pod.
	if n, err := m.RestoreControlRooms(ctx); err != nil || n != 0 {
		t.Fatalf("restore: %d failed, %v", n, err)
	}
	if got := pods.take(); !slices.Equal(got, want) {
		t.Errorf("restore calls = %q, want %q", got, want)
	}

	if err := m.StopControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if got, want := pods.take(), []string{fmt.Sprintf("stop %d", uid)}; !slices.Equal(got, want) {
		t.Errorf("stop calls = %q, want %q", got, want)
	}
	if _, cr, _ := m.ControlRoom(ctx, "app"); cr.PodEnabled {
		t.Error("pod still enabled after stop")
	}
	// A stopped pod stays down after a restart; its egress comes back.
	if n, err := m.RestoreControlRooms(ctx); err != nil || n != 0 {
		t.Fatalf("restore: %d failed, %v", n, err)
	}
	if got := pods.take(); !slices.Equal(got, []string{egress}) {
		t.Errorf("restore of a stopped pod = %q, want only %q", got, egress)
	}

	// No pod starts without its egress.
	pods.failEgress = true
	if err := m.StartControlRoom(ctx, "app"); err == nil {
		t.Fatal("start with failing egress: no error")
	}
	if got := pods.take(); !slices.Equal(got, []string{transfer, egress}) {
		t.Errorf("calls with failing egress = %q, want only the transfer and the egress", got)
	}
	if n, _ := m.RestoreControlRooms(ctx); n != 1 {
		t.Errorf("restore with failing egress: %d failed, want 1", n)
	}
	pods.failEgress = false
	pods.take()

	// Images the build user lacks: no pod, and a clear error.
	pods.failTransfer = fmt.Errorf("helper transfer_control_room_images: %w: wsm-build has no image", helper.ErrNotFound)
	if err := m.StartControlRoom(ctx, "app"); !errors.Is(err, ErrNotBuilt) {
		t.Errorf("start without built images: err = %v, want ErrNotBuilt", err)
	}
	if got := pods.take(); !slices.Equal(got, []string{transfer}) {
		t.Errorf("calls without built images = %q, want only the transfer", got)
	}
	if n, _ := m.RestoreControlRooms(ctx); n != 1 {
		t.Errorf("restore without built images: %d failed, want 1", n)
	}
	if got := pods.take(); !slices.Equal(got, []string{transfer}) {
		t.Errorf("restore without built images = %q, want only the transfer", got)
	}
}

func TestBuildControlRoomImages(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	if _, err := m.BuildControlRoomImages(ctx); !errors.Is(err, ErrNoControlRooms) {
		t.Errorf("build without the helper: err = %v, want ErrNoControlRooms", err)
	}
	pods := &fakePods{}
	m.ControlRoomPods = pods
	got, err := m.BuildControlRoomImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Image != strings.Repeat("c", 64) || got.S3Image != strings.Repeat("d", 64) {
		t.Errorf("build = %+v", got)
	}
	if calls := pods.take(); !slices.Equal(calls, []string{"build"}) {
		t.Errorf("build calls = %q", calls)
	}
}

func TestControlRoomPodWithoutSecretsYet(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	pods := &fakePods{}
	m.ControlRoomUsers, m.Tenants, m.ControlRoomPods = &fakeCRUsers{}, &fakeTenants{}, pods
	p := newProjectFor(t, m)
	// A control room from before P2 has no secrets: the first start makes them.
	box := m.Secrets
	m.Secrets = nil
	if _, err := m.CreateControlRoom(ctx, "app", crName); err != nil {
		t.Fatal(err)
	}
	m.Secrets = box
	if _, ok, _ := m.ControlRoomSecrets(ctx, p.ID); ok {
		t.Fatal("secrets made without a key")
	}
	if err := m.SetControlRoomImages(ctx, "app", strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := m.StartControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	s, ok, err := m.ControlRoomSecrets(ctx, p.ID)
	if err != nil || !ok || pods.secrets != s {
		t.Errorf("first start: secrets ok %v, err %v, handed to the pod %v", ok, err, pods.secrets == s)
	}
}

func TestControlRoomPodsNeedTheHelper(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	m.ControlRoomUsers, m.Tenants = &fakeCRUsers{}, &fakeTenants{}
	newProjectFor(t, m)
	if _, err := m.CreateControlRoom(ctx, "app", crName); err != nil {
		t.Fatal(err)
	}
	if err := m.StartControlRoom(ctx, "app"); !errors.Is(err, ErrNoControlRooms) {
		t.Errorf("start without the helper: err = %v, want ErrNoControlRooms", err)
	}
	if err := m.StopControlRoom(ctx, "app"); !errors.Is(err, ErrNoControlRooms) {
		t.Errorf("stop without the helper: err = %v, want ErrNoControlRooms", err)
	}
	// The ceiling can still change; it is applied once there is a helper.
	if err := m.SetControlRoomEgress(ctx, "app", rules(t, "192.0.2.0/24:443"), false); err != nil {
		t.Errorf("egress without the helper: %v", err)
	}
	if n, err := m.RestoreControlRooms(ctx); n != 0 || err != nil {
		t.Errorf("restore without the helper: %d, %v", n, err)
	}
}

// fakeBoard is a control room's Paperclip: health answers in order (the
// last one repeats), and provisioning is not ready notReady times.
type fakeBoard struct {
	mu        sync.Mutex
	health    []string
	notReady  int
	operators []controlroom.Operator
	tokens    []string
}

func (f *fakeBoard) Health(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.health[0]
	if len(f.health) > 1 {
		f.health = f.health[1:]
	}
	if h == "down" {
		return "", errors.New("connection refused")
	}
	return h, nil
}

func (f *fakeBoard) Provision(_ context.Context, op controlroom.Operator, s controlroom.Secrets) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.operators = append(f.operators, op)
	f.tokens = append(f.tokens, s.TenantToken)
	if f.notReady > 0 {
		f.notReady--
		return "", fmt.Errorf("%w: starting", controlroom.ErrBoardNotReady)
	}
	return "company-1", nil
}

func TestControlRoomBoard(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	board := &fakeBoard{health: []string{"starting", "down", "ok"}, notReady: 2}
	var boardUID int
	m.ControlRoomUsers, m.Tenants, m.ControlRoomPods = &fakeCRUsers{}, &fakeTenants{}, &fakePods{}
	m.Boards = func(uid int) ControlRoomBoard { boardUID = uid; return board }
	m.BoardPoll = time.Millisecond
	p := newProjectFor(t, m)
	// A control room without secrets yet cannot be provisioned.
	box := m.Secrets
	m.Secrets = nil
	cr, err := m.CreateControlRoom(ctx, "app", crName)
	if err != nil {
		t.Fatal(err)
	}
	m.Secrets = box
	if _, err := m.ProvisionControlRoom(ctx, "app", time.Second); !errors.Is(err, ErrState) {
		t.Errorf("provision without secrets: err = %v, want ErrState", err)
	}

	for _, want := range []BoardState{
		{Port: 21000, Status: "starting"},
		{Port: 21000, Status: "down", Detail: "connection refused"},
		{Port: 21000, Status: "ok"},
	} {
		got, err := m.ControlRoomBoard(ctx, "app")
		if err != nil || got != want {
			t.Errorf("board = %+v, %v; want %+v", got, err, want)
		}
	}
	if boardUID != cr.LinuxUID {
		t.Errorf("board of uid %d, want %d", boardUID, cr.LinuxUID)
	}
	if _, err := m.ControlRoomBoard(ctx, "nope"); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("board of a missing project: err = %v", err)
	}

	// With secrets: it waits for the board, then provisions as the owner.
	if err := m.SetControlRoomImages(ctx, "app", strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := m.StartControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	id, err := m.ProvisionControlRoom(ctx, "app", time.Second)
	if err != nil || id != "company-1" {
		t.Fatalf("provision = %q, %v", id, err)
	}
	s, _, _ := m.ControlRoomSecrets(ctx, p.ID)
	if len(board.operators) != 3 || board.tokens[2] != s.TenantToken {
		t.Errorf("%d provisioning attempts, token from the control room: %v", len(board.operators), board.tokens[len(board.tokens)-1] == s.TenantToken)
	}
	if op := board.operators[2]; op.StackID != p.ID || op.UserID != controlroom.OwnerUserID || op.CompanyName == "" {
		t.Errorf("operator %+v", op)
	}

	// A board that stays down: ErrState once the wait is over.
	board.notReady = 1 << 30
	if _, err := m.ProvisionControlRoom(ctx, "app", 0); !errors.Is(err, ErrState) {
		t.Errorf("provision of a board that is not ready: err = %v, want ErrState", err)
	}
}

// startWithSecrets creates a control room whose stored secrets are s, starts
// it, and returns what the pod got and what is stored afterwards.
func startWithSecrets(t *testing.T, s controlroom.Secrets) (handed, stored controlroom.Secrets) {
	t.Helper()
	ctx := context.Background()
	m, _, _ := newManager(t)
	pods := &fakePods{}
	m.ControlRoomUsers, m.Tenants, m.ControlRoomPods = &fakeCRUsers{}, &fakeTenants{}, pods
	p := newProjectFor(t, m)
	if _, err := m.CreateControlRoom(ctx, "app", crName); err != nil {
		t.Fatal(err)
	}
	old, err := m.Store.ControlRoomSecrets(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal(m.Secrets, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Store.ReplaceControlRoomSecrets(ctx, p.ID, old, sealed); err != nil {
		t.Fatal(err)
	}
	if err := m.SetControlRoomImages(ctx, "app", strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := m.StartControlRoom(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	stored, ok, err := m.ControlRoomSecrets(ctx, p.ID)
	if err != nil || !ok {
		t.Fatalf("stored secrets: ok %v err %v", ok, err)
	}
	return pods.secrets, stored
}

// Secrets sealed before the runner ingress get their TLS material at the
// next start, and the pod receives it (ADR 0035).
func TestControlRoomStartMakesRunnerIngress(t *testing.T) {
	s, err := controlroom.NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	old := s.WithIngress(controlroom.Ingress{})
	handed, stored := startWithSecrets(t, old)
	if handed.Ingress().Empty() || handed != stored {
		t.Fatalf("the pod got ingress %v, stored equal %v", !handed.Ingress().Empty(), handed == stored)
	}
	if err := handed.Ingress().Validate(); err != nil {
		t.Error(err)
	}
	if handed.DBPassword != s.DBPassword || handed.TenantToken != s.TenantToken {
		t.Error("the other secrets changed")
	}
}

// A certificate with less than 30 days left is renewed at a start, with a new
// CA; a fresh one is left alone.
func TestControlRoomStartRenewsRunnerIngress(t *testing.T) {
	s, err := controlroom.NewSecrets()
	if err != nil {
		t.Fatal(err)
	}
	soon, err := controlroom.NewIngress(time.Now().Add(-(controlroom.IngressCertValidity - 10*24*time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	s = s.WithIngress(soon)
	handed, stored := startWithSecrets(t, s)
	if handed != stored || handed.IngressCert == soon.CertPEM || handed.IngressCA == soon.CAPEM || handed.Ingress().NeedsRenewal(time.Now()) {
		t.Errorf("the certificate with 10 days left was not renewed")
	}

	fresh, _ := controlroom.NewSecrets()
	handed, stored = startWithSecrets(t, fresh)
	if handed != fresh || stored != fresh {
		t.Error("fresh ingress material was replaced")
	}
}
