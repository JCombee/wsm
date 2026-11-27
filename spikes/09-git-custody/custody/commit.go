package custody

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
)

// Commit is a commit object from a sandbox, parsed strictly. Only the
// headers git writes for an ordinary commit are accepted.
type Commit struct {
	Tree    string
	Parents []string
	// Author is the value after "author ", kept as the agent wrote it.
	Author string
	// CommitterWhen is the committer's "<seconds> <zone>", kept so that
	// re-signing is deterministic.
	CommitterWhen string
	// Encoding is the optional encoding header's value.
	Encoding string
	// Message is everything after the blank line, byte for byte.
	Message []byte
}

var (
	identPattern    = regexp.MustCompile(`^([^<>\n]*) <([^<>\n]*)> ([0-9]{1,15} [+-][0-9]{4})$`)
	encodingPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)
	namePattern     = regexp.MustCompile(`^[^<>\n\x00]{1,100}$`)
	emailPattern    = regexp.MustCompile(`^[^<>\s\x00]{1,200}$`)
)

// MaxParents caps the parents of one commit (an octopus merge).
const MaxParents = 16

// ParseCommit parses a raw commit object. It refuses NUL bytes, unknown or
// misordered headers, mergetag and continuation lines outside a signature.
// A signature (gpgsig, gpgsig-sha256) is dropped: re-signing replaces it.
func ParseCommit(raw []byte) (*Commit, error) {
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("commit contains a NUL byte")
	}
	end := bytes.Index(raw, []byte("\n\n"))
	if end < 0 {
		return nil, errors.New("commit has no blank line after its headers")
	}
	c := &Commit{Message: raw[end+2:]}
	lines := bytes.Split(raw[:end], []byte("\n"))
	i := 0
	next := func() (string, string, bool) {
		if i >= len(lines) {
			return "", "", false
		}
		k, v, _ := bytes.Cut(lines[i], []byte(" "))
		return string(k), string(v), true
	}
	if k, v, ok := next(); !ok || k != "tree" || !oidPattern.MatchString(v) {
		return nil, errors.New("commit does not start with a valid tree line")
	} else {
		c.Tree = v
		i++
	}
	for {
		k, v, ok := next()
		if !ok || k != "parent" {
			break
		}
		if !oidPattern.MatchString(v) {
			return nil, errors.New("commit has an invalid parent line")
		}
		if len(c.Parents) == MaxParents {
			return nil, fmt.Errorf("commit has more than %d parents", MaxParents)
		}
		c.Parents = append(c.Parents, v)
		i++
	}
	if k, v, ok := next(); !ok || k != "author" || !identPattern.MatchString(v) {
		return nil, errors.New("commit has no valid author line")
	} else {
		c.Author = v
		i++
	}
	if k, v, ok := next(); !ok || k != "committer" || !identPattern.MatchString(v) {
		return nil, errors.New("commit has no valid committer line")
	} else {
		c.CommitterWhen = identPattern.FindStringSubmatch(v)[3]
		i++
	}
	if k, v, ok := next(); ok && k == "encoding" {
		if !encodingPattern.MatchString(v) {
			return nil, errors.New("commit has an invalid encoding line")
		}
		c.Encoding = v
		i++
	}
	for i < len(lines) {
		k, _, _ := next()
		if k != "gpgsig" && k != "gpgsig-sha256" {
			if k == "mergetag" {
				return nil, errors.New("commit has a mergetag header, which custody does not re-sign")
			}
			if len(lines[i]) > 0 && lines[i][0] == ' ' {
				return nil, errors.New("commit has a continuation line outside a signature")
			}
			return nil, fmt.Errorf("commit has an unknown or misplaced header %q", Sanitize(clip(k, 40)))
		}
		i++
		for i < len(lines) && len(lines[i]) > 0 && lines[i][0] == ' ' {
			i++
		}
	}
	return c, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Owner is the committer identity that re-signed commits get.
type Owner struct {
	Name  string
	Email string
}

// Check refuses names and e-mail addresses that would break a header.
func (o Owner) Check() error {
	if !namePattern.MatchString(o.Name) || !emailPattern.MatchString(o.Email) {
		return errors.New("owner identity: invalid name or e-mail")
	}
	return nil
}

// Rewrite returns the commit without a signature, with the given parents
// and the owner as committer. The author, the committer date, the encoding
// and the message stay as they were.
func (c *Commit) Rewrite(parents []string, o Owner) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "tree %s\n", c.Tree)
	for _, p := range parents {
		fmt.Fprintf(&b, "parent %s\n", p)
	}
	fmt.Fprintf(&b, "author %s\n", c.Author)
	fmt.Fprintf(&b, "committer %s <%s> %s\n", o.Name, o.Email, c.CommitterWhen)
	if c.Encoding != "" {
		fmt.Fprintf(&b, "encoding %s\n", c.Encoding)
	}
	b.WriteByte('\n')
	b.Write(c.Message)
	return b.Bytes()
}

// AddSignature inserts an armored signature as a gpgsig header at the end
// of the headers, the way git's commit.c does: the first line follows
// "gpgsig ", every other line starts with a space.
func AddSignature(payload, armored []byte) ([]byte, error) {
	end := bytes.Index(payload, []byte("\n\n"))
	if end < 0 {
		return nil, errors.New("payload has no blank line after its headers")
	}
	if len(armored) == 0 || armored[len(armored)-1] != '\n' {
		return nil, errors.New("signature must end with a newline")
	}
	var hdr bytes.Buffer
	for n, line := range bytes.SplitAfter(armored, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		if n == 0 {
			hdr.WriteString("gpgsig")
		}
		hdr.WriteByte(' ')
		hdr.Write(line)
	}
	out := make([]byte, 0, len(payload)+hdr.Len())
	out = append(out, payload[:end+1]...)
	out = append(out, hdr.Bytes()...)
	out = append(out, payload[end+1:]...)
	return out, nil
}
