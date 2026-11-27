package tenant

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

// Archives from a sandbox are untrusted input (CLAUDE.md invariant 8). The
// tenant API reads them strictly and writes them out again canonically, so
// a control room receives only what wsm parsed: relative names inside the
// root, files, directories and symlinks that stay inside, no owners, no
// special bits, no pax tricks. Spike 07 did this check in the plugin;
// here it moves into wsm (plan §13.5).

// ArchiveLimits bound one archive.
type ArchiveLimits struct {
	// MaxBytes caps the file content. The archive read from the sandbox may
	// add the headers of MaxEntries members on top (rawLimit).
	MaxBytes int64
	// MaxEntries caps the members.
	MaxEntries int
}

// DefaultArchiveLimits are the limits of the provider plugin's own reader
// (DEFAULT_TAR_LIMITS in integrations/paperclip-provider/src/tar.ts), so
// wsm refuses no archive on size that the plugin would take.
var DefaultArchiveLimits = ArchiveLimits{MaxBytes: 2 << 30, MaxEntries: 200000}

// rawLimit caps the archive bytes read from the sandbox: the content, three
// blocks per member for its headers, and some room for the end.
func (l ArchiveLimits) rawLimit() int64 {
	return l.MaxBytes + 512*(3*int64(l.MaxEntries)+64) + maxArchiveTrailer
}

const (
	maxArchivePath    = 4096
	maxArchiveSegment = 255
	// maxArchiveTrailer caps the zeros after the end marker. GNU tar pads
	// its output to a record of 10 KiB.
	maxArchiveTrailer = 64 << 10
)

// ArchiveStats count what an archive held.
type ArchiveStats struct {
	Files, Dirs, Symlinks int
	Bytes                 int64
}

// ErrArchive marks an archive that breaks the rules.
var ErrArchive = errors.New("archive refused")

func archiveErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrArchive, fmt.Sprintf(format, args...))
}

// countingReader counts the bytes read through it, fails past max, and
// keeps the last two blocks it read.
type countingReader struct {
	r    io.Reader
	n    int64
	max  int64
	last []byte
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if n >= 1024 {
		c.last = append(c.last[:0], p[n-1024:n]...)
	} else {
		c.last = append(c.last, p[:n]...)
		if over := len(c.last) - 1024; over > 0 {
			copy(c.last, c.last[over:])
			c.last = c.last[:1024]
		}
	}
	if c.n > c.max {
		return n, archiveErr("the archive exceeds %d bytes", c.max)
	}
	return n, err
}

// endMarker reports whether the archive ended with its end marker, two
// zero blocks at a block boundary. archive/tar also ends cleanly on an
// archive cut off at a header, which a tar killed in the sandbox leaves.
func (c *countingReader) endMarker() bool {
	if c.n%512 != 0 || len(c.last) < 1024 {
		return false
	}
	for _, b := range c.last {
		if b != 0 {
			return false
		}
	}
	return true
}

// CopyArchive reads a tar stream from src, checks every member and writes
// a canonical tar of the same tree to dst. The root entry ("." or "./")
// is dropped. It reads src to its end: after the end marker only zeros may
// follow. On an error dst holds a truncated archive without an end marker,
// which every tar reader refuses.
func CopyArchive(dst io.Writer, src io.Reader, lim ArchiveLimits) (ArchiveStats, error) {
	var st ArchiveStats
	in := &countingReader{r: src, max: lim.rawLimit()}
	tr := tar.NewReader(in)
	tw := tar.NewWriter(dst)
	// kinds holds the type of every member so far. A member below a symlink
	// would be written through it on extraction, so it is refused, as is one
	// below a file.
	kinds := map[string]byte{}
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			if !in.endMarker() {
				return st, archiveErr("truncated archive (no end marker)")
			}
			if err := zerosOnly(in); err != nil {
				return st, err
			}
			break
		}
		if err != nil {
			if errors.Is(err, ErrArchive) {
				return st, err
			}
			return st, archiveErr("%v", err)
		}
		if entries++; entries > lim.MaxEntries {
			return st, archiveErr("more than %d members", lim.MaxEntries)
		}
		for k := range hdr.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse") {
				return st, archiveErr("sparse files are not allowed")
			}
		}
		raw := hdr.Name
		if (raw == "." || raw == "./") && hdr.Typeflag == tar.TypeDir {
			continue // the root
		}
		name, err := cleanArchiveName(raw)
		if err != nil {
			return st, err
		}
		if _, dup := kinds[name]; dup {
			return st, archiveErr("member %q appears twice", name)
		}
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			switch kinds[dir] {
			case tar.TypeSymlink:
				return st, archiveErr("member %q lies below the symlink %q", name, dir)
			case tar.TypeReg:
				return st, archiveErr("member %q lies below the file %q", name, dir)
			}
		}
		out := &tar.Header{
			Name:    name,
			Mode:    hdr.Mode & 0o777,
			ModTime: hdr.ModTime.Truncate(time.Second),
			Format:  tar.FormatPAX,
		}
		switch hdr.Typeflag {
		case tar.TypeReg, '\x00': // '\x00' is the old form of a regular file
			if hdr.Size < 0 || st.Bytes+hdr.Size > lim.MaxBytes {
				return st, archiveErr("file content exceeds %d bytes", lim.MaxBytes)
			}
			out.Typeflag, out.Size = tar.TypeReg, hdr.Size
			if err := tw.WriteHeader(out); err != nil {
				return st, err
			}
			n, err := io.Copy(tw, io.LimitReader(tr, hdr.Size))
			if err != nil {
				if errors.Is(err, ErrArchive) {
					return st, err
				}
				return st, archiveErr("%s: %v", name, err)
			}
			if n != hdr.Size {
				return st, archiveErr("%s: truncated", name)
			}
			st.Files++
			st.Bytes += n
			kinds[name] = tar.TypeReg
		case tar.TypeDir:
			out.Typeflag, out.Name = tar.TypeDir, name+"/"
			if err := tw.WriteHeader(out); err != nil {
				return st, err
			}
			st.Dirs++
			kinds[name] = tar.TypeDir
		case tar.TypeSymlink:
			if err := checkArchiveLink(name, hdr.Linkname); err != nil {
				return st, err
			}
			out.Typeflag, out.Linkname, out.Mode = tar.TypeSymlink, hdr.Linkname, 0o777
			if err := tw.WriteHeader(out); err != nil {
				return st, err
			}
			st.Symlinks++
			kinds[name] = tar.TypeSymlink
		default:
			return st, archiveErr("member %q has type %q; only files, directories and symlinks pass", name, hdr.Typeflag)
		}
	}
	if err := tw.Close(); err != nil {
		return st, err
	}
	return st, nil
}

// zerosOnly reads r to its end and fails on anything but zeros, or on more
// than maxArchiveTrailer bytes.
func zerosOnly(r io.Reader) error {
	buf := make([]byte, 4096)
	var n int64
	for {
		k, err := r.Read(buf)
		n += int64(k)
		if n > maxArchiveTrailer {
			return archiveErr("more than %d bytes after the end marker", maxArchiveTrailer)
		}
		for _, b := range buf[:k] {
			if b != 0 {
				return archiveErr("data after the end of the archive")
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			if errors.Is(err, ErrArchive) {
				return err
			}
			return archiveErr("%v", err)
		}
	}
}

// cleanArchiveName checks a member name and returns it without "./" in
// front and without a trailing slash.
func cleanArchiveName(raw string) (string, error) {
	if len(raw) > maxArchivePath {
		return "", archiveErr("member name too long")
	}
	if strings.ContainsRune(raw, 0) {
		return "", archiveErr("member name holds a NUL byte")
	}
	if !utf8.ValidString(raw) {
		return "", archiveErr("member name is not valid UTF-8")
	}
	if strings.HasPrefix(raw, "/") {
		return "", archiveErr("absolute member name %.100q", raw)
	}
	name := strings.TrimSuffix(raw, "/")
	for strings.HasPrefix(name, "./") {
		name = name[2:]
	}
	if name == "" {
		return "", archiveErr("empty member name")
	}
	for _, seg := range strings.Split(name, "/") {
		switch {
		case seg == "..":
			return "", archiveErr("member name with .. %.100q", raw)
		case seg == "" || seg == ".":
			return "", archiveErr("member name with an empty or . segment %.100q", raw)
		case len(seg) > maxArchiveSegment:
			return "", archiveErr("member name segment too long")
		}
	}
	return name, nil
}

// checkArchiveLink checks the target of symlink name: relative, and inside
// the root. ".." may only lead the target: after a normal segment it could
// climb through another symlink.
func checkArchiveLink(name, target string) error {
	if target == "" || len(target) > maxArchivePath || strings.ContainsRune(target, 0) || !utf8.ValidString(target) {
		return archiveErr("symlink %s has a bad target", name)
	}
	if strings.HasPrefix(target, "/") {
		return archiveErr("symlink %s points to an absolute path", name)
	}
	descended := false
	for _, seg := range strings.Split(target, "/") {
		switch seg {
		case "..":
			if descended {
				return archiveErr("symlink %s has .. after a path segment", name)
			}
		case "", ".":
		default:
			descended = true
		}
	}
	resolved := path.Join(path.Dir(name), target)
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return archiveErr("symlink %s points out of the root", name)
	}
	return nil
}
