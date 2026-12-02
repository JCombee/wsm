package custody

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/JCombee/wsm/internal/gitmgr"
)

var (
	oidPattern     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	segPattern     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	requestPattern = regexp.MustCompile(`^pr-[0-9a-f]{12}$`)
)

// ValidRequestID reports whether s looks like a push request ID.
func ValidRequestID(s string) bool { return requestPattern.MatchString(s) }

// ValidRepoDir checks the repo argument of push_request: a path relative to
// /workspace, empty for /workspace itself. Each segment starts with a
// letter, digit or underscore, so "." and ".." cannot occur.
func ValidRepoDir(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > 200 {
		return errors.New("repo: longer than 200 bytes")
	}
	segs := strings.Split(s, "/")
	if len(segs) > 16 {
		return errors.New("repo: more than 16 segments")
	}
	for _, seg := range segs {
		if !segPattern.MatchString(seg) {
			return fmt.Errorf("repo: segment %q is not allowed; use a path relative to /workspace", gitmgr.Sanitize(seg))
		}
	}
	return nil
}

// The committer identity of re-signed commits.
var (
	namePattern  = regexp.MustCompile(`^[^<>\n\x00]{1,100}$`)
	emailPattern = regexp.MustCompile(`^[^<>\s\x00]{1,200}$`)
)
