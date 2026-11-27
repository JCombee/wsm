package sdsocket

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// placeFiles duplicates pipes' read ends to consecutive descriptors from
// first and returns the write ends, in order.
func placeFiles(t *testing.T, first, n int) []*os.File {
	t.Helper()
	var writers []*os.File
	for i := range n {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Dup3(int(r.Fd()), first+i, 0); err != nil {
			t.Fatal(err)
		}
		r.Close()
		writers = append(writers, w)
		t.Cleanup(func() { w.Close(); syscall.Close(first + i) })
	}
	return writers
}

func setListen(t *testing.T, pid int, fds, names string, withNames bool) {
	t.Helper()
	t.Setenv("LISTEN_PID", strconv.Itoa(pid))
	t.Setenv("LISTEN_PIDFDID", "12345")
	t.Setenv("LISTEN_FDS", fds)
	if withNames {
		t.Setenv("LISTEN_FDNAMES", names)
	} else {
		t.Setenv("LISTEN_FDNAMES", "")
		os.Unsetenv("LISTEN_FDNAMES")
	}
}

func TestFromEnvNames(t *testing.T) {
	const first = 200
	writers := placeFiles(t, first, 4)
	setListen(t, os.Getpid(), "4", "wsm.socket:tenant-aaaa:tenant-bbbb:tenant-aaaa", true)
	p, err := fromEnv(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"LISTEN_PID", "LISTEN_PIDFDID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, ok := os.LookupEnv(v); ok {
			t.Errorf("%s still set", v)
		}
	}
	if got := p.Names(); !slices.Equal(got, []string{"wsm.socket", "tenant-aaaa", "tenant-bbbb", "tenant-aaaa"}) {
		t.Fatalf("names %q", got)
	}
	tenants := p.TakePrefix("tenant-")
	if len(tenants) != 2 || tenants["tenant-aaaa"] == nil || tenants["tenant-bbbb"] == nil {
		t.Fatalf("TakePrefix %v", tenants)
	}
	// The first "tenant-aaaa" is the one kept: fd 201, fed by writer 1.
	writers[1].Write([]byte("x"))
	writers[1].Close()
	if b, _ := io.ReadAll(tenants["tenant-aaaa"]); string(b) != "x" {
		t.Errorf("tenant-aaaa reads %q, want the first descriptor's data", b)
	}
	flags, err := fcntlGetFD(first)
	if err != nil || flags&syscall.FD_CLOEXEC == 0 {
		t.Errorf("fd %d has no FD_CLOEXEC: %d, %v", first, flags, err)
	}
	if f := p.Take("wsm.socket"); f == nil {
		t.Error("Take(wsm.socket) = nil")
	}
	if left := p.Close(); len(left) != 0 {
		t.Errorf("left %q", left)
	}
}

func fcntlGetFD(fd int) (int, error) {
	r, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(r), nil
}

func TestFromEnvEdgeCases(t *testing.T) {
	const first = 220
	placeFiles(t, first, 2)
	// Another process's descriptors.
	setListen(t, os.Getpid()+1, "2", "a:b", true)
	if p, err := fromEnv(first); err != nil || len(p.Names()) != 0 {
		t.Errorf("other pid: %v, %v", p.Names(), err)
	}
	// No names.
	setListen(t, os.Getpid(), "2", "", false)
	p, err := fromEnv(first)
	if err != nil || !slices.Equal(p.Names(), []string{UnknownName, UnknownName}) {
		t.Errorf("no names: %v, %v", p.Names(), err)
	}
	// Wrong name count and a bad count.
	setListen(t, os.Getpid(), "2", "a", true)
	if _, err := fromEnv(first); err == nil {
		t.Error("name count mismatch accepted")
	}
	setListen(t, os.Getpid(), "-1", "", false)
	if _, err := fromEnv(first); err == nil {
		t.Error("LISTEN_FDS=-1 accepted")
	}
	// Without socket activation.
	os.Unsetenv("LISTEN_PID")
	if p, err := fromEnv(first); err != nil || len(p.Names()) != 0 {
		t.Errorf("no activation: %v, %v", p.Names(), err)
	}
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{
		"tenant-abcdefghijkl":    true,
		"wsm.socket":             true,
		"":                       false,
		"a:b":                    false,
		"with space":             false,
		"tab\t":                  false,
		strings.Repeat("a", 255): true,
		strings.Repeat("a", 256): false,
		"café":                   false,
	} {
		if got := ValidName(name); got != want {
			t.Errorf("ValidName(%q) = %v, want %v", name, got, want)
		}
	}
}

func skipWithoutSockets(t *testing.T, err error) {
	t.Helper()
	if err != nil && (errors.Is(err, syscall.EPERM) || strings.Contains(err.Error(), "operation not permitted")) {
		t.Skipf("unix sockets not permitted here: %v", err)
	}
}

func nonblocking(t *testing.T, ln *net.UnixListener) bool {
	t.Helper()
	rc, err := ln.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags uintptr
	rc.Control(func(fd uintptr) {
		flags, _, _ = syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
	})
	return flags&syscall.O_NONBLOCK != 0
}

func TestFDStoreMessages(t *testing.T) {
	dir := t.TempDir()
	notify := filepath.Join(dir, "notify")
	rx, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notify, Net: "unixgram"})
	skipWithoutSockets(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "tenant.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !nonblocking(t, ln) {
		t.Fatal("listener starts blocking")
	}
	f, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	store := &FDStore{Socket: notify}
	if err := store.Store("tenant-abcdefghijkl", f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if !nonblocking(t, ln) {
		t.Error("Store put the listener into blocking mode")
	}
	buf, oob := make([]byte, 512), make([]byte, 128)
	n, oobn, _, _, err := rx.ReadMsgUnix(buf, oob)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n]); got != "FDSTORE=1\nFDNAME=tenant-abcdefghijkl\nFDPOLL=0" {
		t.Errorf("message %q", got)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("control messages %v, %v", msgs, err)
	}
	fds, err := syscall.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("rights %v, %v", fds, err)
	}
	// The passed descriptor is the same listening socket.
	got, err := fileListener(os.NewFile(uintptr(fds[0]), "passed"))
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	if got.Addr().String() != ln.Addr().String() {
		t.Errorf("passed socket bound to %q, want %q", got.Addr(), ln.Addr())
	}

	if err := store.Remove("tenant-abcdefghijkl"); err != nil {
		t.Fatal(err)
	}
	n, oobn, _, _, err = rx.ReadMsgUnix(buf, oob)
	if err != nil || string(buf[:n]) != "FDSTOREREMOVE=1\nFDNAME=tenant-abcdefghijkl" || oobn != 0 {
		t.Errorf("remove message %q oob %d, %v", buf[:n], oobn, err)
	}
	if err := store.Remove("bad:name"); err == nil {
		t.Error("invalid name accepted")
	}
	if err := (&FDStore{Socket: "vsock:2:1"}).Remove("x"); err == nil {
		t.Error("vsock socket accepted")
	}
	var nilStore *FDStore
	if err := nilStore.Remove("x"); err == nil {
		t.Error("nil store accepted")
	}
}

func TestPassedListen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "api.sock")
	p := &Passed{}
	ln, err := p.Listen("wsm.socket", path, 0o660)
	skipWithoutSockets(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode().Perm() != 0o660 || fi.Mode()&os.ModeSocket == 0 {
		t.Errorf("socket %v, %v", fi, err)
	}
	// A passed socket under the unit's name wins over the path.
	f, _ := ln.File()
	p2 := &Passed{files: []namedFile{{"tenant-x", nil}, {"wsm.socket", f}}}
	ln2, err := p2.Listen("wsm.socket", filepath.Join(dir, "other.sock"), 0o660)
	if err != nil || ln2.Addr().String() != path {
		t.Fatalf("passed listener %v, %v", ln2, err)
	}
	ln2.Close()
	if _, err := os.Lstat(filepath.Join(dir, "other.sock")); !os.IsNotExist(err) {
		t.Error("Listen created the path although a socket was passed")
	}
	if NewFDStore() != nil && os.Getenv("NOTIFY_SOCKET") == "" {
		t.Error("NewFDStore without NOTIFY_SOCKET")
	}
}
