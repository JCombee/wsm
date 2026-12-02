package custody

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/JCombee/wsm/internal/gitmgr"
)

// The bundle header limits. A bundle from a sandbox is untrusted input.
const (
	maxHeaderBytes = 64 << 10
	maxHeaderLine  = 4 << 10
	maxPrereqs     = 1000
)

// BundleHeader is a v2 git bundle header: prerequisites, refs, and then
// the pack. v3 (capabilities such as another object format or a filter) is
// refused.
type BundleHeader struct {
	Prereqs []string
	Refs    []BundleRef
	// Size is the length of the header; the pack starts there.
	Size int64
}

// BundleRef is one ref a bundle carries.
type BundleRef struct {
	OID  string
	Name string
}

// ParseBundleHeader reads a bundle's header strictly and checks that a pack
// follows. It reads past the header only to peek at the pack signature.
func ParseBundleHeader(r *bufio.Reader) (*BundleHeader, error) {
	h := &BundleHeader{}
	readLine := func() (string, error) {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) || len(line) > maxHeaderLine {
			return "", errors.New("bundle header line too long")
		}
		if err != nil {
			return "", errors.New("bundle header ends early")
		}
		h.Size += int64(len(line))
		if h.Size > maxHeaderBytes {
			return "", errors.New("bundle header too long")
		}
		if bytes.IndexByte(line, 0) >= 0 || bytes.IndexByte(line, '\r') >= 0 {
			return "", errors.New("bundle header has a NUL or CR byte")
		}
		return string(line[:len(line)-1]), nil
	}
	first, err := readLine()
	if err != nil {
		return nil, err
	}
	if first != "# v2 git bundle" {
		return nil, fmt.Errorf("not a v2 git bundle (%q)", gitmgr.Sanitize(clip(first, 40)))
	}
	for {
		line, err := readLine()
		if err != nil {
			return nil, err
		}
		if line == "" {
			break
		}
		if rest, ok := strings.CutPrefix(line, "-"); ok {
			oid, _, _ := strings.Cut(rest, " ")
			if !oidPattern.MatchString(oid) {
				return nil, errors.New("bundle has an invalid prerequisite")
			}
			if len(h.Prereqs) == maxPrereqs {
				return nil, errors.New("bundle has too many prerequisites")
			}
			h.Prereqs = append(h.Prereqs, oid)
			continue
		}
		oid, name, ok := strings.Cut(line, " ")
		if !ok || !oidPattern.MatchString(oid) {
			return nil, errors.New("bundle has an invalid ref line")
		}
		branch, ok := strings.CutPrefix(name, "refs/heads/")
		if !ok || gitmgr.ValidBranch(branch) != nil {
			return nil, fmt.Errorf("bundle carries ref %q; only refs/heads/<branch> is accepted", gitmgr.Sanitize(clip(name, 80)))
		}
		if len(h.Refs) == 1 {
			return nil, errors.New("bundle carries more than one ref")
		}
		h.Refs = append(h.Refs, BundleRef{OID: oid, Name: name})
	}
	if len(h.Refs) != 1 {
		return nil, errors.New("bundle carries no ref")
	}
	sig, err := r.Peek(4)
	if err != nil || string(sig) != "PACK" {
		return nil, errors.New("bundle has no pack after its header")
	}
	return h, nil
}

// limitedWriter fails once more than max bytes have been written, so a
// sandbox cannot fill the manager's disk.
type limitedWriter struct {
	w    io.Writer
	max  int64
	n    int64
	over bool
}

// ErrTooLarge is returned when a bundle exceeds its limit.
var ErrTooLarge = errors.New("bundle exceeds the size limit")

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n+int64(len(p)) > l.max {
		l.over = true
		return 0, ErrTooLarge
	}
	n, err := l.w.Write(p)
	l.n += int64(n)
	return n, err
}
