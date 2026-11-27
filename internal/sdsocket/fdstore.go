package sdsocket

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// FDStore keeps file descriptors in systemd's fd store for this service
// (sd_pid_notify_with_fds with FDSTORE=1, ADR 0021). systemd passes them
// back at the next start, named, through LISTEN_FDS and LISTEN_FDNAMES.
// The unit needs NotifyAccess=main and FileDescriptorStoreMax= above 0.
type FDStore struct {
	// Socket is the notification socket: a path, or an abstract name
	// starting with "@".
	Socket string
}

// NewFDStore returns the fd store of the service manager that started this
// process, or nil when NOTIFY_SOCKET is not set. The variable is left
// alone: later notifications need it too.
func NewFDStore() *FDStore {
	s := os.Getenv("NOTIFY_SOCKET")
	if s == "" {
		return nil
	}
	return &FDStore{Socket: s}
}

// ValidName reports whether name is a valid fd store name: 1-255 printable
// ASCII characters without ':'.
func ValidName(name string) bool {
	if name == "" || len(name) > 255 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x21 || c > 0x7e || c == ':' {
			return false
		}
	}
	return true
}

// Store puts a duplicate of f into the fd store under name. systemd does
// not poll it, so it stays until Remove.
func (s *FDStore) Store(name string, f *os.File) error {
	if !ValidName(name) {
		return fmt.Errorf("fd store: invalid name %q", name)
	}
	msg := "FDSTORE=1\nFDNAME=" + name + "\nFDPOLL=0"
	// f.Fd() would put the shared open file description into blocking
	// mode, and with it the listener this file duplicates.
	rc, err := f.SyscallConn()
	if err != nil {
		return fmt.Errorf("fd store: %w", err)
	}
	var sendErr error
	if err := rc.Control(func(fd uintptr) {
		sendErr = s.send(msg, syscall.UnixRights(int(fd)))
	}); err != nil {
		return fmt.Errorf("fd store: %w", err)
	}
	return sendErr
}

// Remove drops every descriptor stored under name.
func (s *FDStore) Remove(name string) error {
	if !ValidName(name) {
		return fmt.Errorf("fd store: invalid name %q", name)
	}
	return s.send("FDSTOREREMOVE=1\nFDNAME="+name, nil)
}

// send writes one notification datagram with oob as ancillary data.
func (s *FDStore) send(msg string, oob []byte) error {
	if s == nil || s.Socket == "" {
		return errors.New("fd store: no notification socket")
	}
	if !strings.HasPrefix(s.Socket, "/") && !strings.HasPrefix(s.Socket, "@") {
		return fmt.Errorf("fd store: unsupported notification socket %q", s.Socket)
	}
	// An unconnected datagram socket with an explicit destination: Go's
	// UnixConn refuses ancillary data on a connected datagram socket.
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("fd store: %w", err)
	}
	defer syscall.Close(fd)
	// The address form "@name" is an abstract socket; syscall maps it.
	if err := syscall.Sendmsg(fd, []byte(msg), oob, &syscall.SockaddrUnix{Name: s.Socket}, 0); err != nil {
		return fmt.Errorf("fd store: %w", err)
	}
	return nil
}
