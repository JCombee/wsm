package tenant

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// member is one entry of a test archive.
type member struct {
	name, link string
	typ        byte
	body       string
	mode       int64
	pax        map[string]string
}

func mkTar(t *testing.T, ms ...member) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, m := range ms {
		h := &tar.Header{Name: m.name, Linkname: m.link, Typeflag: m.typ, Mode: m.mode, Size: int64(len(m.body)),
			ModTime: time.Unix(1700000000, 0), Uid: 1000, Gid: 1000, Uname: "agent", PAXRecords: m.pax, Format: tar.FormatPAX}
		if m.typ != tar.TypeReg {
			h.Size = 0
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("write %q: %v", m.name, err)
		}
		if m.typ == tar.TypeReg {
			io.WriteString(tw, m.body)
		}
	}
	tw.Close()
	return b.Bytes()
}

func TestCopyArchive(t *testing.T) {
	src := mkTar(t,
		member{name: "./", typ: tar.TypeDir, mode: 0o755},
		member{name: "./src/", typ: tar.TypeDir, mode: 0o2755},
		member{name: "./src/main.go", typ: tar.TypeReg, body: "package main\n", mode: 0o4755},
		member{name: "./link", typ: tar.TypeSymlink, link: "src/main.go"},
		member{name: "./src/up", typ: tar.TypeSymlink, link: "../link"},
		member{name: "./src/self", typ: tar.TypeSymlink, link: "."},
	)
	var out bytes.Buffer
	st, err := CopyArchive(&out, bytes.NewReader(src), DefaultArchiveLimits)
	if err != nil {
		t.Fatal(err)
	}
	if st != (ArchiveStats{Files: 1, Dirs: 1, Symlinks: 3, Bytes: 13}) {
		t.Errorf("stats %+v", st)
	}
	// The output is canonical: clean names, no owners, no special bits.
	tr := tar.NewReader(&out)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Mode&^0o777 != 0 {
			t.Errorf("%s: uid %d gid %d uname %q mode %o", h.Name, h.Uid, h.Gid, h.Uname, h.Mode)
		}
		if h.Name == "src/main.go" {
			body, _ := io.ReadAll(tr)
			if string(body) != "package main\n" || h.Mode != 0o755 {
				t.Errorf("main.go: %q mode %o", body, h.Mode)
			}
		}
	}
	if got := strings.Join(names, " "); got != "src/ src/main.go link src/up src/self" {
		t.Errorf("names %q", got)
	}
}

func TestCopyArchiveRefuses(t *testing.T) {
	big := strings.Repeat("x", 2048)
	for _, tt := range []struct {
		name string
		ms   []member
		lim  ArchiveLimits
	}{
		{"absolute name", []member{{name: "/etc/passwd", typ: tar.TypeReg, body: "x"}}, DefaultArchiveLimits},
		{"dot-dot", []member{{name: "a/../../x", typ: tar.TypeReg, body: "x"}}, DefaultArchiveLimits},
		{"leading dot-dot", []member{{name: "../x", typ: tar.TypeReg, body: "x"}}, DefaultArchiveLimits},
		{"empty segment", []member{{name: "a//b", typ: tar.TypeReg, body: "x"}}, DefaultArchiveLimits},
		{"dot segment", []member{{name: "a/./b", typ: tar.TypeReg, body: "x"}}, DefaultArchiveLimits},
		{"long segment", []member{{name: strings.Repeat("a", 256), typ: tar.TypeReg}}, DefaultArchiveLimits},
		{"absolute symlink", []member{{name: "l", typ: tar.TypeSymlink, link: "/etc"}}, DefaultArchiveLimits},
		{"escaping symlink", []member{{name: "l", typ: tar.TypeSymlink, link: "../x"}}, DefaultArchiveLimits},
		{"deep escaping symlink", []member{{name: "a/l", typ: tar.TypeSymlink, link: "../../x"}}, DefaultArchiveLimits},
		{"dot-dot after a segment", []member{{name: "l", typ: tar.TypeSymlink, link: "a/../b"}}, DefaultArchiveLimits},
		{"empty symlink", []member{{name: "l", typ: tar.TypeSymlink, link: ""}}, DefaultArchiveLimits},
		{"name not UTF-8", []member{{name: "a\xff", typ: tar.TypeReg, body: "x"}}, DefaultArchiveLimits},
		{"target not UTF-8", []member{{name: "l", typ: tar.TypeSymlink, link: "a\xff"}}, DefaultArchiveLimits},
		{"hard link", []member{{name: "f", typ: tar.TypeReg, body: "x"}, {name: "h", typ: tar.TypeLink, link: "f"}}, DefaultArchiveLimits},
		{"device", []member{{name: "null", typ: tar.TypeChar}}, DefaultArchiveLimits},
		{"fifo", []member{{name: "p", typ: tar.TypeFifo}}, DefaultArchiveLimits},
		{"twice", []member{{name: "f", typ: tar.TypeReg, body: "x"}, {name: "./f", typ: tar.TypeReg, body: "y"}}, DefaultArchiveLimits},
		{"symlink then a directory of the same name", []member{{name: "d", typ: tar.TypeSymlink, link: "e"}, {name: "d", typ: tar.TypeDir}}, DefaultArchiveLimits},
		{"member below a symlink", []member{{name: "d", typ: tar.TypeSymlink, link: "e"}, {name: "d/x", typ: tar.TypeReg, body: "x"}}, DefaultArchiveLimits},
		// d/a points at the root, so d/a/a would land at the root and point
		// one level above it.
		{"climb through a symlink", []member{{name: "d/", typ: tar.TypeDir}, {name: "d/a", typ: tar.TypeSymlink, link: ".."},
			{name: "d/a/a", typ: tar.TypeSymlink, link: ".."}}, DefaultArchiveLimits},
		{"member below a file", []member{{name: "f", typ: tar.TypeReg, body: "x"}, {name: "f/x", typ: tar.TypeReg, body: "y"}}, DefaultArchiveLimits},
		{"too many members", []member{{name: "a", typ: tar.TypeReg}, {name: "b", typ: tar.TypeReg}}, ArchiveLimits{MaxBytes: 1 << 20, MaxEntries: 1}},
		{"too big", []member{{name: "a", typ: tar.TypeReg, body: big}}, ArchiveLimits{MaxBytes: 1024, MaxEntries: 10}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			_, err := CopyArchive(&out, bytes.NewReader(mkTar(t, tt.ms...)), tt.lim)
			if !errors.Is(err, ErrArchive) {
				t.Fatalf("err %v, want ErrArchive", err)
			}
			// What went out is no valid archive.
			tr := tar.NewReader(&out)
			for {
				if _, err := tr.Next(); err != nil {
					if err == io.EOF && out.Len() > 0 {
						t.Error("the refused archive has an end marker")
					}
					break
				}
			}
		})
	}
}

func TestCopyArchiveRawTricks(t *testing.T) {
	good := mkTar(t, member{name: "a", typ: tar.TypeReg, body: "hello"})
	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"truncated", good[:600]},
		{"no end marker", good[:1024]},
		{"garbage", bytes.Repeat([]byte{0xff}, 1024)},
		{"sparse pax", rawPAX(t, "GNU.sparse.major", "1")},
		{"data after the end", append(slices.Clone(good), 'x')},
		{"long trailer", append(slices.Clone(good), make([]byte, maxArchiveTrailer+1)...)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := CopyArchive(io.Discard, bytes.NewReader(tt.data), DefaultArchiveLimits); !errors.Is(err, ErrArchive) {
				t.Errorf("err %v, want ErrArchive", err)
			}
		})
	}
}

// TestCopyArchiveTrailer accepts the zeros GNU tar pads its record with.
func TestCopyArchiveTrailer(t *testing.T) {
	good := mkTar(t, member{name: "a", typ: tar.TypeReg, body: "hello"})
	padded := append(slices.Clone(good), make([]byte, 10240-len(good))...)
	st, err := CopyArchive(io.Discard, bytes.NewReader(padded), DefaultArchiveLimits)
	if err != nil || st.Files != 1 {
		t.Fatalf("stats %+v, err %v", st, err)
	}
}

// rawPAX builds an archive with a pax header record that tar.Writer would
// not write, followed by a regular file.
func rawPAX(t *testing.T, key, value string) []byte {
	t.Helper()
	rec := " " + key + "=" + value + "\n"
	for n := len(rec) + 1; ; n++ {
		if s := strings.Repeat("0", 0) + itoa(n) + rec; len(s) == n {
			rec = s
			break
		}
	}
	block := func(name string, typ byte, size int) []byte {
		h := make([]byte, 512)
		copy(h, name)
		copy(h[100:], "0000644\x00")
		copy(h[108:], "0000000\x00")
		copy(h[116:], "0000000\x00")
		copy(h[124:], []byte(octal(size, 11)+"\x00"))
		copy(h[136:], "00000000000\x00")
		h[156] = typ
		copy(h[257:], "ustar\x0000")
		for i := 148; i < 156; i++ {
			h[i] = ' '
		}
		sum := 0
		for _, c := range h {
			sum += int(c)
		}
		copy(h[148:], []byte(octal(sum, 6)+"\x00 "))
		return h
	}
	pad := func(b []byte) []byte { return append(b, make([]byte, (512-len(b)%512)%512)...) }
	var out []byte
	out = append(out, block("PaxHeader", 'x', len(rec))...)
	out = append(out, pad([]byte(rec))...)
	out = append(out, block("f", '0', 5)...)
	out = append(out, pad([]byte("hello"))...)
	return append(out, make([]byte, 1024)...)
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

func octal(n, width int) string {
	s := ""
	for ; n > 0; n /= 8 {
		s = string(rune('0'+n%8)) + s
	}
	for len(s) < width {
		s = "0" + s
	}
	return s
}
