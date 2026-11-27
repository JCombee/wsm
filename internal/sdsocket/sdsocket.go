// Package sdsocket picks up the unix sockets systemd opened for the process
// (socket activation) or kept for it (the fd store), or opens one itself.
//
// With socket activation the owner, group and mode of the socket file come
// from the .socket unit, so the daemon never has to chown a path in a
// directory another user can write to.
package sdsocket

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// firstFD is the first file descriptor systemd passes (SD_LISTEN_FDS_START).
const firstFD = 3

// maxPassed caps LISTEN_FDS.
const maxPassed = 4096

// UnknownName is the name of a passed descriptor when systemd sent no
// LISTEN_FDNAMES.
const UnknownName = "unknown"

// Passed holds the file descriptors systemd passed to this process:
// sockets of .socket units, named after the unit (e.g. "wsm.socket")
// unless FileDescriptorName= says otherwise, and files from the fd store,
// named as they were stored.
type Passed struct {
	files []namedFile
}

type namedFile struct {
	name string
	f    *os.File
}

// FromEnv takes the descriptors systemd passed, when LISTEN_PID names this
// process, and clears LISTEN_PID, LISTEN_PIDFDID, LISTEN_FDS and
// LISTEN_FDNAMES, so child processes do not see them. Every descriptor gets FD_CLOEXEC. Without
// socket activation it returns an empty Passed.
func FromEnv() (*Passed, error) { return fromEnv(firstFD) }

// fromEnv is FromEnv with the first descriptor at first; tests move it.
func fromEnv(first int) (*Passed, error) {
	p := &Passed{}
	pid, err := strconv.Atoi(os.Getenv("LISTEN_PID"))
	if err != nil || pid != os.Getpid() {
		return p, nil
	}
	defer func() {
		os.Unsetenv("LISTEN_PID")
		os.Unsetenv("LISTEN_PIDFDID")
		os.Unsetenv("LISTEN_FDS")
		os.Unsetenv("LISTEN_FDNAMES")
	}()
	n, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || n < 0 || n > maxPassed {
		return nil, fmt.Errorf("socket activation: LISTEN_FDS=%q", os.Getenv("LISTEN_FDS"))
	}
	names := make([]string, n)
	if v, ok := os.LookupEnv("LISTEN_FDNAMES"); ok && n > 0 {
		got := strings.Split(v, ":")
		if len(got) != n {
			return nil, fmt.Errorf("socket activation: %d names for %d descriptors", len(got), n)
		}
		copy(names, got)
	}
	for i := range n {
		fd := first + i
		syscall.CloseOnExec(fd)
		name := names[i]
		if name == "" {
			name = UnknownName
		}
		p.files = append(p.files, namedFile{name: name, f: os.NewFile(uintptr(fd), name)})
	}
	return p, nil
}

// Names returns the names of the descriptors not taken yet, in order.
func (p *Passed) Names() []string {
	out := make([]string, 0, len(p.files))
	for _, nf := range p.files {
		out = append(out, nf.name)
	}
	return out
}

// Take removes and returns the first descriptor named name, or nil.
func (p *Passed) Take(name string) *os.File {
	for i, nf := range p.files {
		if nf.name == name {
			p.files = append(p.files[:i], p.files[i+1:]...)
			return nf.f
		}
	}
	return nil
}

// TakePrefix removes and returns every descriptor whose name starts with
// prefix, by name. Of several with one name it keeps the first and closes
// the others.
func (p *Passed) TakePrefix(prefix string) map[string]*os.File {
	out := map[string]*os.File{}
	rest := p.files[:0]
	for _, nf := range p.files {
		if !strings.HasPrefix(nf.name, prefix) {
			rest = append(rest, nf)
			continue
		}
		if _, dup := out[nf.name]; dup {
			nf.f.Close()
			continue
		}
		out[nf.name] = nf.f
	}
	p.files = rest
	return out
}

// Close closes the descriptors not taken and returns their names.
func (p *Passed) Close() []string {
	names := p.Names()
	for _, nf := range p.files {
		nf.f.Close()
	}
	p.files = nil
	return names
}

// Listen returns the socket systemd passed under name. When systemd sent no
// names and exactly one descriptor, that one counts. Without such a
// socket it removes a stale socket at path and listens there with mode.
func (p *Passed) Listen(name, path string, mode os.FileMode) (*net.UnixListener, error) {
	f := p.Take(name)
	if f == nil && len(p.files) == 1 && p.files[0].name == UnknownName {
		f = p.Take(UnknownName)
	}
	if f != nil {
		defer f.Close()
		return fileListener(f)
	}
	return listenPath(path, mode)
}

// Listen returns the one socket systemd passed, when LISTEN_PID names this
// process. Otherwise it removes a stale socket at path and listens there
// with the given mode.
func Listen(path string, mode os.FileMode) (*net.UnixListener, error) {
	p, err := FromEnv()
	if err != nil {
		return nil, err
	}
	switch len(p.files) {
	case 0:
		return listenPath(path, mode)
	case 1:
		f := p.files[0].f
		p.files = nil
		defer f.Close()
		return fileListener(f)
	}
	names := p.Close()
	return nil, fmt.Errorf("socket activation: want exactly 1 socket, got %d (%s)", len(names), strings.Join(names, ", "))
}

func fileListener(f *os.File) (*net.UnixListener, error) {
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("socket activation: %w", err)
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		l.Close()
		return nil, errors.New("socket activation: passed socket is not a unix socket")
	}
	return ul, nil
}

func listenPath(path string, mode os.FileMode) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("listen %s: exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("listen %s: %w", path, err)
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, fmt.Errorf("listen %s: %w", path, err)
	}
	return ln, nil
}
