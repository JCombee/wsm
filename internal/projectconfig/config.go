// Package projectconfig is the project ceiling as one strict YAML document
// (ADR 0034). It parses, validates, canonicalises and diffs documents; the
// Service in apply.go reads the current state into a document and applies a
// changed one.
//
// The document is strict: unknown fields, duplicate keys, anchors, aliases,
// explicit tags and more than one document are errors, and every error
// names the field it is about.
package projectconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/JCombee/wsm/internal/blocks"
	"github.com/JCombee/wsm/internal/custody"
	"github.com/JCombee/wsm/internal/db"
	"github.com/JCombee/wsm/internal/gitmgr"
	"github.com/JCombee/wsm/internal/netpolicy"
	"github.com/JCombee/wsm/internal/sandbox"
)

// Version is the only document version.
const Version = 1

// MaxInput caps a document, in bytes.
const MaxInput = 256 << 10

// Document is a project's ceiling. The sections Repo, Custody and
// ControlRoom, and the lists Services, EnvDeny and Egress, are optional: a
// document that leaves one out leaves that part of the project as it is,
// except Repo, where leaving it out means the project has no repository.
type Document struct {
	Version int    `yaml:"version"`
	Project string `yaml:"project"`
	Name    string `yaml:"name"`
	Image   Image  `yaml:"image"`
	Limits  Limits `yaml:"limits"`
	// AppPort is the app's port in the pod; 0 means no preview.
	AppPort      int              `yaml:"app_port"`
	MaxSandboxes *int             `yaml:"max_sandboxes"`
	Repo         *Repo            `yaml:"repo,omitempty"`
	Custody      *Custody         `yaml:"custody,omitempty"`
	Services     []ServiceCeiling `yaml:"services"`
	ControlRoom  *ControlRoom     `yaml:"control_room,omitempty"`
}

// Image is a registry reference or a Containerfile, exactly one.
type Image struct {
	Ref           string `yaml:"ref,omitempty"`
	Containerfile string `yaml:"containerfile,omitempty"`
}

// Limits are the limits of one sandbox. CPUs is "2", "1.5" or "1500m";
// Memory is bytes with an optional Ki, Mi or Gi suffix.
type Limits struct {
	CPUs   string `yaml:"cpus"`
	Memory string `yaml:"memory"`
	Pids   int64  `yaml:"pids"`
}

// Repo is the project's SSH repository.
type Repo struct {
	URL        string `yaml:"url"`
	BaseBranch string `yaml:"base_branch"`
}

// Custody is the git custody setup (ADR 0029).
type Custody struct {
	CommitterName  string    `yaml:"committer_name"`
	CommitterEmail string    `yaml:"committer_email"`
	Sensitive      Sensitive `yaml:"sensitive"`
}

// Sensitive is the list of sensitive paths: the word "default", or a list
// of patterns. Set is false while the document leaves it out.
type Sensitive struct {
	Set      bool
	Default  bool
	Patterns []string
}

// UnmarshalYAML reads "default" or a list of patterns.
func (s *Sensitive) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value != "default" {
			return fmt.Errorf("line %d: must be \"default\" or a list of patterns", n.Line)
		}
		*s = Sensitive{Set: true, Default: true}
		return nil
	case yaml.SequenceNode:
		var p []string
		if err := n.Decode(&p); err != nil {
			return err
		}
		*s = Sensitive{Set: true, Patterns: p}
		return nil
	}
	return fmt.Errorf("line %d: must be \"default\" or a list of patterns", n.Line)
}

// MarshalYAML writes "default" or the list.
func (s Sensitive) MarshalYAML() (any, error) {
	if s.Default || !s.Set {
		return "default", nil
	}
	return s.Patterns, nil
}

// ServiceCeiling is the ceiling of one block: the tags a project may use, the
// first being the default, and the profile its accounts get.
type ServiceCeiling struct {
	Block   string   `yaml:"block"`
	Tags    []string `yaml:"tags"`
	Profile string   `yaml:"profile"`
}

// ControlRoom is the part of the ceiling that belongs to the control room.
// The approved images are not in the document (CLAUDE.md invariant 16).
type ControlRoom struct {
	EnvDeny []string `yaml:"env_deny"`
	Egress  *Egress  `yaml:"egress"`
}

// Egress is the control room's allowlist as "cidr:port" strings, and the
// DNS switch (ADR 0025).
type Egress struct {
	DNS   bool     `yaml:"dns"`
	Allow []string `yaml:"allow"`
}

// FieldError is one problem, with the path of the field it is about.
type FieldError struct {
	Path string
	Msg  string
}

func (e FieldError) Error() string { return e.Path + ": " + e.Msg }

// Errors is a list of field errors. It is a sandbox.ErrInvalid.
type Errors []FieldError

func (e Errors) Error() string {
	parts := make([]string, len(e))
	for i, f := range e {
		parts[i] = f.Error()
	}
	return strings.Join(parts, "; ")
}

// Unwrap makes Errors a sandbox.ErrInvalid.
func (e Errors) Unwrap() error { return sandbox.ErrInvalid }

func (e *Errors) add(path, format string, args ...any) {
	*e = append(*e, FieldError{Path: path, Msg: fmt.Sprintf(format, args...)})
}

func (e Errors) orNil() error {
	if len(e) == 0 {
		return nil
	}
	return e
}

// Parse reads a document strictly. The result is not validated or
// canonical; call Canonicalize and Validate.
func Parse(data []byte) (*Document, error) {
	var errs Errors
	if len(data) > MaxInput {
		errs.add("input", "is %d bytes; at most %d KiB", len(data), MaxInput>>10)
		return nil, errs
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			errs.add("document", "is empty")
		} else {
			errs.add("document", "%s", cleanYAMLError(err))
		}
		return nil, errs
	}
	var second yaml.Node
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		errs.add("document", "holds more than one YAML document")
		return nil, errs
	}
	lines := map[int]string{}
	if len(root.Content) == 1 {
		walk(root.Content[0], reflect.TypeFor[Document](), "", lines, &errs)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	var doc Document
	dec = yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		var te *yaml.TypeError
		if errors.As(err, &te) {
			for _, m := range te.Errors {
				errs.add(pathForYAMLError(m, lines), "%s", typeMessage(m))
			}
		} else {
			errs.add("document", "%s", cleanYAMLError(err))
		}
		return nil, errs
	}
	return &doc, nil
}

var yamlLine = regexp.MustCompile(`^line (\d+): (.*)$`)

func pathForYAMLError(m string, lines map[int]string) string {
	if sub := yamlLine.FindStringSubmatch(m); sub != nil {
		n, _ := strconv.Atoi(sub[1])
		if p, ok := lines[n]; ok && p != "" {
			return p
		}
		return "line " + sub[1]
	}
	return "document"
}

func typeMessage(m string) string {
	if sub := yamlLine.FindStringSubmatch(m); sub != nil {
		return sub[2]
	}
	return m
}

func cleanYAMLError(err error) string {
	return strings.TrimPrefix(strings.ReplaceAll(err.Error(), "\n", " "), "yaml: ")
}

// plainTags are the explicit tags a document may use; they name the
// standard scalars.
var plainTags = map[string]bool{"!!str": true, "!!int": true, "!!bool": true, "!!null": true, "!!float": true}

var unmarshalerType = reflect.TypeFor[yaml.Unmarshaler]()

// walk checks a node against the Go type it decodes into: no anchors,
// aliases or explicit tags, no duplicate keys, no unknown fields. It
// records the path of every line, so errors the decoder reports by line
// number get a field path too.
func walk(n *yaml.Node, t reflect.Type, path string, lines map[int]string, errs *Errors) {
	at := path
	if at == "" {
		at = "document"
	}
	switch {
	case n.Kind == yaml.AliasNode:
		errs.add(at, "aliases are not allowed")
		return
	case n.Anchor != "":
		errs.add(at, "anchors are not allowed")
		return
	case n.Style&yaml.TaggedStyle != 0 && (n.Kind != yaml.ScalarNode || !plainTags[n.Tag]):
		errs.add(at, "explicit tags are not allowed")
		return
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	setLine := func(overwrite bool) {
		if _, ok := lines[n.Line]; overwrite || !ok {
			lines[n.Line] = path
		}
	}
	if reflect.PointerTo(t).Implements(unmarshalerType) {
		setLine(true)
		return
	}
	switch {
	case t.Kind() == reflect.Struct && n.Kind == yaml.MappingNode:
		fields := map[string]reflect.Type{}
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if name == "" || name == "-" {
				continue
			}
			fields[name] = f.Type
		}
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				errs.add(at, "line %d: keys must be plain words", k.Line)
				continue
			}
			sub := k.Value
			if path != "" {
				sub = path + "." + k.Value
			}
			if seen[k.Value] {
				errs.add(sub, "duplicate key")
				continue
			}
			seen[k.Value] = true
			ft, ok := fields[k.Value]
			if !ok {
				errs.add(sub, "unknown field")
				continue
			}
			walk(v, ft, sub, lines, errs)
		}
		setLine(false)
	case t.Kind() == reflect.Slice && n.Kind == yaml.SequenceNode:
		for i, item := range n.Content {
			walk(item, t.Elem(), fmt.Sprintf("%s[%d]", path, i), lines, errs)
		}
		setLine(false)
	default:
		setLine(true)
	}
}

// Marshal writes a document as YAML with a fixed field order.
func Marshal(d *Document) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(d); err != nil {
		return nil, fmt.Errorf("marshal project config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("marshal project config: %w", err)
	}
	return buf.Bytes(), nil
}

// Revision returns the revision of a document: the SHA-256 of its
// canonical form, as lowercase hex. Canonicalize first.
func Revision(d *Document) (string, error) {
	b, err := Marshal(d)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

var (
	cpuPattern = regexp.MustCompile(`^(\d+)(m|\.(\d{1,3}))?$`)
	memPattern = regexp.MustCompile(`^(\d+)(Ki|Mi|Gi)?$`)
)

// ParseCPUs reads "2", "1.5" or "1500m" as millicores.
func ParseCPUs(s string) (int64, error) {
	m := cpuPattern.FindStringSubmatch(s)
	if m == nil || len(m[1]) > 6 {
		return 0, fmt.Errorf("%q is not a CPU count; use 2, 1.5 or 1500m", s)
	}
	whole, _ := strconv.ParseInt(m[1], 10, 64)
	switch {
	case m[2] == "m":
		return whole, nil
	case m[3] != "":
		frac, _ := strconv.ParseInt((m[3] + "00")[:3], 10, 64)
		return whole*1000 + frac, nil
	}
	return whole * 1000, nil
}

// FormatCPUs is the canonical form of a CPU limit: whole CPUs as "2",
// anything else in millicores.
func FormatCPUs(millis int64) string {
	if millis%1000 == 0 {
		return strconv.FormatInt(millis/1000, 10)
	}
	return strconv.FormatInt(millis, 10) + "m"
}

// ParseMemory reads bytes with an optional Ki, Mi or Gi suffix.
func ParseMemory(s string) (int64, error) {
	m := memPattern.FindStringSubmatch(s)
	if m == nil || len(m[1]) > 15 {
		return 0, fmt.Errorf("%q is not a memory size; use 4Gi, 512Mi or bytes", s)
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	switch m[2] {
	case "Ki":
		n <<= 10
	case "Mi":
		n <<= 20
	case "Gi":
		n <<= 30
	}
	return n, nil
}

// FormatMemory is the canonical form of a memory limit: the largest of
// Gi, Mi and Ki that divides it, otherwise plain bytes.
func FormatMemory(b int64) string {
	for _, u := range []struct {
		shift  uint
		suffix string
	}{{30, "Gi"}, {20, "Mi"}, {10, "Ki"}} {
		if b > 0 && b%(1<<u.shift) == 0 {
			return strconv.FormatInt(b>>u.shift, 10) + u.suffix
		}
	}
	return strconv.FormatInt(b, 10)
}

// Canonicalize fills the defaults and writes every value in its canonical
// form: limits in their shortest form, the base branch, the profile of
// each service, and sorted lists where the order carries no meaning. A
// value that cannot be read stays as it is for Validate to report.
func (d *Document) Canonicalize() {
	if d.Name == "" {
		d.Name = d.Project
	}
	if d.Limits.CPUs == "" {
		d.Limits.CPUs = FormatCPUs(sandbox.DefaultCPUMillis)
	} else if n, err := ParseCPUs(d.Limits.CPUs); err == nil {
		d.Limits.CPUs = FormatCPUs(n)
	}
	if d.Limits.Memory == "" {
		d.Limits.Memory = FormatMemory(sandbox.DefaultMemBytes)
	} else if n, err := ParseMemory(d.Limits.Memory); err == nil {
		d.Limits.Memory = FormatMemory(n)
	}
	if d.Limits.Pids == 0 {
		d.Limits.Pids = sandbox.DefaultPids
	}
	if d.MaxSandboxes == nil {
		n := db.DefaultMaxSandboxes
		d.MaxSandboxes = &n
	}
	if d.Repo != nil && d.Repo.BaseBranch == "" {
		d.Repo.BaseBranch = gitmgr.DefaultBranch
	}
	if d.Services != nil {
		for i := range d.Services {
			s := &d.Services[i]
			if s.Profile == "" {
				if b, ok := blocks.Lookup(s.Block); ok {
					s.Profile = b.DefaultProfile()
				}
			}
		}
		slices.SortStableFunc(d.Services, func(a, b ServiceCeiling) int { return strings.Compare(a.Block, b.Block) })
	}
	if cr := d.ControlRoom; cr != nil {
		if cr.EnvDeny != nil {
			slices.Sort(cr.EnvDeny)
		}
		if cr.Egress != nil {
			if cr.Egress.Allow == nil {
				cr.Egress.Allow = []string{}
			}
			canon := make([]string, 0, len(cr.Egress.Allow))
			bad := false
			rules := make([]netpolicy.EgressRule, 0, len(cr.Egress.Allow))
			for _, a := range cr.Egress.Allow {
				r, err := netpolicy.ParseEgressRule(a)
				if err != nil {
					bad = true
					break
				}
				rules = append(rules, r)
			}
			if !bad {
				slices.SortFunc(rules, func(a, b netpolicy.EgressRule) int { return strings.Compare(a.Spec(), b.Spec()) })
				for _, r := range rules {
					canon = append(canon, r.Spec())
				}
				cr.Egress.Allow = canon
			}
		}
	}
}

// Validate checks a canonical document on its own, without the project's
// current state. It uses the validators of the routes it replaces.
func (d *Document) Validate() error {
	var errs Errors
	if d.Version != Version {
		errs.add("version", "must be %d", Version)
	}
	switch {
	case d.Project == "":
		errs.add("project", "is required")
	case !sandbox.ValidSlug(d.Project):
		errs.add("project", "%q: use 1-32 lowercase letters, digits and dashes, starting with a letter", d.Project)
	}
	if len(d.Name) > 100 {
		errs.add("name", "is longer than 100 bytes")
	}
	for _, r := range d.Name {
		if r < 0x20 || r == 0x7f {
			errs.add("name", "contains control characters")
			break
		}
	}
	switch {
	case d.Image.Ref != "" && d.Image.Containerfile != "":
		errs.add("image", "give a ref or a containerfile, not both")
	case d.Image.Ref == "" && d.Image.Containerfile == "":
		errs.add("image", "give a ref or a containerfile")
	case d.Image.Ref != "" && !sandbox.ValidImageRef(d.Image.Ref):
		errs.add("image.ref", "%q is not a valid image reference", d.Image.Ref)
	case d.Image.Containerfile != "":
		if err := db.ValidContainerfile(d.Image.Containerfile); err != nil {
			errs.add("image.containerfile", "%s", strings.TrimPrefix(err.Error(), db.ErrInvalid.Error()+": "))
		}
	}
	if n, err := ParseCPUs(d.Limits.CPUs); err != nil {
		errs.add("limits.cpus", "%s", err)
	} else if n < sandbox.MinCPUMillis || n > sandbox.MaxCPUMillis {
		errs.add("limits.cpus", "must be %s to %s", FormatCPUs(sandbox.MinCPUMillis), FormatCPUs(sandbox.MaxCPUMillis))
	}
	if n, err := ParseMemory(d.Limits.Memory); err != nil {
		errs.add("limits.memory", "%s", err)
	} else if n < sandbox.MinMemBytes {
		errs.add("limits.memory", "must be at least %s", FormatMemory(sandbox.MinMemBytes))
	} else if n > sandbox.MaxMemBytes {
		errs.add("limits.memory", "must be at most %s", FormatMemory(sandbox.MaxMemBytes))
	}
	if d.Limits.Pids < sandbox.MinPids || d.Limits.Pids > sandbox.MaxPids {
		errs.add("limits.pids", "must be %d to %d", sandbox.MinPids, sandbox.MaxPids)
	}
	if d.AppPort < 0 || d.AppPort > 65535 {
		errs.add("app_port", "must be 0 (no preview) or 1-65535")
	}
	if d.MaxSandboxes != nil && !db.ValidMaxSandboxes(*d.MaxSandboxes) {
		errs.add("max_sandboxes", "must be 0 to %d", db.MaxMaxSandboxes)
	}
	if d.Repo != nil {
		if err := gitmgr.ValidRepoURL(d.Repo.URL); err != nil {
			errs.add("repo.url", "%s", err)
		}
		if err := gitmgr.ValidBranch(d.Repo.BaseBranch); err != nil {
			errs.add("repo.base_branch", "%s", err)
		}
	}
	if c := d.Custody; c != nil {
		if d.Repo == nil {
			errs.add("custody", "needs a repo")
		}
		if err := (custody.Owner{Name: c.CommitterName, Email: c.CommitterEmail}).Check(); err != nil {
			errs.add("custody.committer_name", "committer_name and committer_email must be a valid name and e-mail address")
		}
		if c.Sensitive.Set && !c.Sensitive.Default {
			if n := len(c.Sensitive.Patterns); n == 0 || n > 200 {
				errs.add("custody.sensitive", "give 1-200 patterns, or \"default\"")
			} else if err := (custody.Policy{Patterns: c.Sensitive.Patterns}).Check(); err != nil {
				errs.add("custody.sensitive", "%s", err)
			}
		}
	}
	seen := map[string]bool{}
	for i, s := range d.Services {
		path := fmt.Sprintf("services[%d]", i)
		if seen[s.Block] {
			errs.add(path+".block", "%q is listed twice", s.Block)
		}
		seen[s.Block] = true
		if _, err := blocks.ValidateCeiling(s.Block, s.Profile, s.Tags); err != nil {
			errs.add(path, "%s", err)
		}
	}
	if cr := d.ControlRoom; cr != nil {
		if err := db.ValidEnvDeny(cr.EnvDeny); err != nil {
			errs.add("control_room.env_deny", "%s", strings.TrimPrefix(err.Error(), db.ErrInvalid.Error()+": "))
		}
		if cr.Egress != nil {
			rules, err := EgressRules(cr.Egress.Allow)
			if err != nil {
				errs.add("control_room.egress.allow", "%s", err)
			} else if err := sandbox.ValidEgress(rules); err != nil {
				errs.add("control_room.egress.allow", "%s", strings.TrimPrefix(err.Error(), sandbox.ErrInvalid.Error()+": "))
			}
		}
	}
	return errs.orNil()
}

// EgressRules parses "cidr:port" strings.
func EgressRules(allow []string) ([]netpolicy.EgressRule, error) {
	rules := make([]netpolicy.EgressRule, 0, len(allow))
	for _, a := range allow {
		r, err := netpolicy.ParseEgressRule(a)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// Change is one changed field. For the Containerfile, the values are sizes,
// not text.
type Change struct {
	Path string `json:"path"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

// flat lists the fields of a canonical document as path/value pairs. A
// section a document leaves out lists nothing.
func (d *Document) flat() map[string]string {
	m := map[string]string{
		"name":                d.Name,
		"image.ref":           d.Image.Ref,
		"image.containerfile": sizeOf(d.Image.Containerfile),
		"limits.cpus":         d.Limits.CPUs,
		"limits.memory":       d.Limits.Memory,
		"limits.pids":         strconv.FormatInt(d.Limits.Pids, 10),
		"app_port":            strconv.Itoa(d.AppPort),
	}
	if d.MaxSandboxes != nil {
		m["max_sandboxes"] = strconv.Itoa(*d.MaxSandboxes)
	}
	m["repo.url"], m["repo.base_branch"] = "", ""
	if d.Repo != nil {
		m["repo.url"], m["repo.base_branch"] = d.Repo.URL, d.Repo.BaseBranch
	}
	if c := d.Custody; c != nil {
		m["custody.committer_name"], m["custody.committer_email"] = c.CommitterName, c.CommitterEmail
		if c.Sensitive.Set {
			m["custody.sensitive"] = "default"
			if !c.Sensitive.Default {
				m["custody.sensitive"] = strings.Join(c.Sensitive.Patterns, " ")
			}
		}
	}
	if d.Services != nil {
		for _, s := range d.Services {
			m["services."+s.Block] = s.Profile + " [" + strings.Join(s.Tags, " ") + "]"
		}
	}
	if cr := d.ControlRoom; cr != nil {
		if cr.EnvDeny != nil {
			m["control_room.env_deny"] = strings.Join(cr.EnvDeny, " ")
		}
		if cr.Egress != nil {
			m["control_room.egress.dns"] = strconv.FormatBool(cr.Egress.DNS)
			m["control_room.egress.allow"] = strings.Join(cr.Egress.Allow, " ")
		}
	}
	return m
}

func sizeOf(containerfile string) string {
	if containerfile == "" {
		return ""
	}
	return strconv.Itoa(len(containerfile)) + " bytes, sha256 " + shortSum(containerfile)
}

func shortSum(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// Diff lists what changes when cur becomes want, sorted by path. Both
// must be canonical; fields a document leaves out never change. Services
// that want drops show as removed.
func Diff(cur, want *Document) []Change {
	c, w := cur.flat(), want.flat()
	if want.Services != nil {
		for k := range c {
			if strings.HasPrefix(k, "services.") {
				if _, ok := w[k]; !ok {
					w[k] = ""
				}
			}
		}
	}
	var out []Change
	for k, nv := range w {
		if c[k] != nv {
			out = append(out, Change{Path: k, Old: c[k], New: nv})
		}
	}
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// Paths returns the paths of changes.
func Paths(cs []Change) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Path
	}
	return out
}
