package custody

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strings"
)

// DefaultSensitive is the requirements' default list of sensitive files
// (eisen, "Git, review en signing"), plus .gitmodules. A pattern without a
// slash matches a file name at any depth; a pattern with a slash matches
// from the repository root, and a trailing /** matches everything below.
var DefaultSensitive = []string{
	// CI/CD configuration, Deployer and Envoy.
	".gitlab-ci.yml", ".github/workflows/**", "bitbucket-pipelines.yml", "deploy.php", "Envoy.blade.php",
	// Environment templates and app configuration.
	".env.example", "app/etc/config.php",
	// Container and build files, and Husky's git hooks.
	"Dockerfile", "Dockerfile.*", "Containerfile", "Containerfile.*",
	"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml",
	"Makefile", ".husky/**",
	// Submodules: a gitlink is sensitive too (see Classify).
	".gitmodules",
}

// Policy decides which changes need the owner's review.
type Policy struct {
	Patterns []string
}

// Check refuses patterns that cannot match as intended.
func (p Policy) Check() error {
	for _, pat := range p.Patterns {
		if pat == "" || strings.HasPrefix(pat, "/") || strings.Contains(pat, "..") {
			return fmt.Errorf("sensitive pattern %q: must be relative", pat)
		}
		g := strings.TrimSuffix(pat, "/**")
		if strings.Contains(g, "**") {
			return fmt.Errorf("sensitive pattern %q: ** only as a trailing /**", pat)
		}
		if _, err := path.Match(g, ""); err != nil {
			return fmt.Errorf("sensitive pattern %q: %w", pat, err)
		}
	}
	return nil
}

// Sensitive reports whether a repository path matches a pattern.
func (p Policy) Sensitive(file string) bool {
	for _, pat := range p.Patterns {
		if dir, ok := strings.CutSuffix(pat, "/**"); ok {
			if strings.HasPrefix(file, dir+"/") {
				return true
			}
			continue
		}
		target := file
		if !strings.Contains(pat, "/") {
			target = path.Base(file)
		}
		if ok, _ := path.Match(pat, target); ok {
			return true
		}
	}
	return false
}

// Change is one entry of git diff-tree --raw.
type Change struct {
	OldMode, NewMode string
	Status           string
	Path             string
}

const (
	modeGitlink = "160000"
	modeSymlink = "120000"
)

// Verdict is the policy's view of a push request's new commits.
type Verdict struct {
	// Sensitive lists the sensitive paths, sorted and unique.
	Sensitive []string
	// Paths counts the distinct paths changed.
	Paths    int
	Symlinks int
}

// Classify applies the policy to changes. Gitlinks always need review.
func (p Policy) Classify(changes []Change) Verdict {
	seen := map[string]bool{}
	sens := map[string]bool{}
	var v Verdict
	for _, c := range changes {
		if !seen[c.Path] {
			seen[c.Path] = true
			v.Paths++
			if c.NewMode == modeSymlink {
				v.Symlinks++
			}
		}
		if p.Sensitive(c.Path) || c.OldMode == modeGitlink || c.NewMode == modeGitlink {
			sens[c.Path] = true
		}
	}
	for s := range sens {
		v.Sensitive = append(v.Sensitive, s)
	}
	sortStrings(v.Sensitive)
	return v
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ParseRawDiff parses the output of git diff-tree -r -z --raw
// --no-commit-id --no-renames: ":<old mode> <new mode> <old> <new>
// <status>" NUL "<path>" NUL, repeated.
func ParseRawDiff(out []byte) ([]Change, error) {
	var changes []Change
	fields := bytes.Split(out, []byte{0})
	for i := 0; i < len(fields); i++ {
		meta := fields[i]
		if len(meta) == 0 && i == len(fields)-1 {
			break
		}
		if len(meta) == 0 || meta[0] != ':' {
			return nil, fmt.Errorf("diff-tree: unexpected field %q", Sanitize(clip(string(meta), 60)))
		}
		parts := strings.Fields(string(meta[1:]))
		if len(parts) != 5 || len(parts[4]) != 1 {
			return nil, errors.New("diff-tree: malformed entry")
		}
		if i+1 >= len(fields) || len(fields[i+1]) == 0 {
			return nil, errors.New("diff-tree: entry without a path")
		}
		changes = append(changes, Change{OldMode: parts[0], NewMode: parts[1], Status: parts[4], Path: string(fields[i+1])})
		i++
	}
	return changes, nil
}
