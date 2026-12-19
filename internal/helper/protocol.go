// Package helper holds the protocol, server and client of wsm-helper, the
// only component that runs as root (CLAUDE.md invariant 4, ADR 0004).
//
// The protocol is one JSON request per connection, answered by one JSON
// response. The client half-closes its side after the request. Requests are
// typed: there are no fields for paths, names, images or commands, only a
// request type and the fields that type needs: a project UID from the fixed
// range, a control-room UID from its own range, a service from the block
// catalog, a tag, a service port, a root password, and for a control room
// two image IDs, its secrets and its egress allowlist, each validated. The
// server derives everything else (user name, home, image, unit text, the
// tenant socket directory) from them.
package helper

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"strings"

	"github.com/JCombee/wsm/internal/blocks"
	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/netpolicy"
	"github.com/JCombee/wsm/internal/projectuid"
)

// DefaultSocket is where wsm-helper listens.
const DefaultSocket = "/run/wsm/helper.sock"

// MaxMessage caps a request or a response, in bytes.
const MaxMessage = 4096

// Request types.
const (
	TypeCreateProjectUser = "create_project_user"
	TypeDeleteProjectUser = "delete_project_user"
	TypeSetupWSM0         = "setup_wsm0"
	TypeApplyBaseRules    = "apply_base_rules"

	// Shared service instances (ADR 0013).
	TypePullServiceImage      = "pull_service_image"
	TypeEnsureServiceInstance = "ensure_service_instance"
	TypeAllowService          = "allow_service"
	TypeRevokeService         = "revoke_service"

	// Control-room users (ADR 0020).
	TypeCreateControlRoomUser = "create_control_room_user"
	TypeDeleteControlRoomUser = "delete_control_room_user"

	// Control-room pods (ADR 0023-0025).
	TypeEnsureControlRoomPod = "ensure_control_room_pod"
	TypeStartControlRoom     = "start_control_room"
	TypeStopControlRoom      = "stop_control_room"
	TypeSetControlRoomEgress = "set_control_room_egress"
	// TypeControlRoomStatus reads the state of the pod's units (ADR 0034).
	TypeControlRoomStatus = "control_room_status"

	// Control-room images (ADR 0023): a build as the build user, and the
	// move of approved images to a control room's user.
	TypeBuildControlRoomImages    = "build_control_room_images"
	TypeTransferControlRoomImages = "transfer_control_room_images"
)

// The account shared service instances run under (ADR 0013). Its name and
// home are fixed; its UID comes from passwd.
const (
	ServiceUser = "wsm-svc"
	ServiceHome = "/var/lib/wsm-svc"
)

// PasswordLen is the length of a service root password: 32 random bytes
// as base64url without padding.
const PasswordLen = 43

// Request is a typed request to wsm-helper.
type Request struct {
	Type string `json:"type"`
	UID  *int   `json:"uid,omitempty"`
	// CRUID is a control-room UID (internal/cruid).
	CRUID   *int   `json:"cr_uid,omitempty"`
	Service string `json:"service,omitempty"`
	Tag     string `json:"tag,omitempty"`
	Port    *int   `json:"port,omitempty"`
	// Password is the root password of a service instance. It is never
	// logged and never part of an error message.
	Password string `json:"password,omitempty"`
	// Image and S3Image are the approved images of a control room's pod,
	// as full image IDs (ADR 0023).
	Image   string `json:"image,omitempty"`
	S3Image string `json:"s3_image,omitempty"`
	// Secrets are a control room's own secrets (ADR 0024). They are never
	// logged and never part of an error message.
	Secrets *controlroom.Secrets `json:"secrets,omitempty"`
	// Egress is a control room's allowlist as CIDR:PORT strings, and DNS
	// says whether it may use the host resolvers (ADR 0025). Egress is a
	// pointer so that an empty allowlist still travels as [].
	Egress *[]string `json:"egress,omitempty"`
	DNS    *bool     `json:"dns,omitempty"`
	// Hosts are the public host names of a control room's board and
	// webhooks (ADR 0028): typed, validated DNS names, never URLs or
	// paths. Optional.
	Hosts *controlroom.PodHosts `json:"hosts,omitempty"`
}

// Response is the answer to one request.
type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Code classifies some errors; see CodeNotFound.
	Code string `json:"code,omitempty"`
	// Image and S3Image answer TypeBuildControlRoomImages: the IDs of the
	// images it built and pulled.
	Image   string `json:"image,omitempty"`
	S3Image string `json:"s3_image,omitempty"`
	// Units answers TypeControlRoomStatus: one entry per fixed unit.
	Units []UnitStatus `json:"units,omitempty"`
}

// CodeNotFound is the response code when the thing asked for does not
// exist, for example an image tag the registry does not know.
const CodeNotFound = "not_found"

// ErrNotFound is the error for a response with CodeNotFound. Ops return it
// (wrapped) to make the server answer with that code.
var ErrNotFound = errors.New("not found")

// UserName returns the Linux user name for a project UID. The name is only
// ever derived from the UID, never taken from input.
func UserName(uid int) string { return fmt.Sprintf("wsm-p-%d", uid) }

// ControlRoomUserName returns the Linux user name for a control-room UID,
// derived from the UID only.
func ControlRoomUserName(uid int) string { return fmt.Sprintf("wsm-cr-%d", uid) }

// Field names of a request besides "type".
const (
	fieldUID      = "uid"
	fieldCRUID    = "cr_uid"
	fieldService  = "service"
	fieldTag      = "tag"
	fieldPort     = "port"
	fieldPassword = "password"
	fieldImage    = "image"
	fieldS3Image  = "s3_image"
	fieldSecrets  = "secrets"
	fieldEgress   = "egress"
	fieldDNS      = "dns"
	fieldHosts    = "hosts"
)

// allFields lists every field besides "type", in the order Validate checks
// them.
var allFields = []string{fieldUID, fieldCRUID, fieldService, fieldTag, fieldPort, fieldPassword,
	fieldImage, fieldS3Image, fieldSecrets, fieldEgress, fieldDNS, fieldHosts}

// typeFields lists for each request type exactly the fields it takes. Every
// one of them is required, except those in optionalFields, and every other
// field is an error.
var typeFields = map[string][]string{
	TypeCreateProjectUser:     {fieldUID},
	TypeDeleteProjectUser:     {fieldUID},
	TypeSetupWSM0:             nil,
	TypeApplyBaseRules:        nil,
	TypePullServiceImage:      {fieldService, fieldTag},
	TypeEnsureServiceInstance: {fieldService, fieldTag, fieldPort, fieldPassword},
	TypeAllowService:          {fieldUID, fieldPort},
	TypeRevokeService:         {fieldUID, fieldPort},
	TypeCreateControlRoomUser: {fieldUID, fieldCRUID},
	TypeDeleteControlRoomUser: {fieldUID, fieldCRUID},
	TypeEnsureControlRoomPod:  {fieldUID, fieldCRUID, fieldImage, fieldS3Image, fieldSecrets, fieldHosts},
	TypeStartControlRoom:      {fieldCRUID},
	TypeStopControlRoom:       {fieldCRUID},
	TypeSetControlRoomEgress:  {fieldCRUID, fieldEgress, fieldDNS},
	TypeControlRoomStatus:     {fieldCRUID},

	TypeBuildControlRoomImages:    nil,
	TypeTransferControlRoomImages: {fieldCRUID, fieldImage, fieldS3Image},
}

// optionalFields lists the fields of a type that may be left out.
var optionalFields = map[string][]string{
	TypeEnsureControlRoomPod: {fieldHosts},
}

// present returns the fields of r that are set.
func (r Request) present() map[string]bool {
	return map[string]bool{
		fieldUID:      r.UID != nil,
		fieldCRUID:    r.CRUID != nil,
		fieldService:  r.Service != "",
		fieldTag:      r.Tag != "",
		fieldPort:     r.Port != nil,
		fieldPassword: r.Password != "",
		fieldImage:    r.Image != "",
		fieldS3Image:  r.S3Image != "",
		fieldSecrets:  r.Secrets != nil,
		fieldEgress:   r.Egress != nil,
		fieldDNS:      r.DNS != nil,
		fieldHosts:    r.Hosts != nil,
	}
}

// Validate checks a request against its type: exactly the fields of the
// type, each with a valid value.
func (r Request) Validate() error {
	fields, ok := typeFields[r.Type]
	if !ok {
		return fmt.Errorf("unknown request type %q", r.Type)
	}
	want := make(map[string]bool, len(fields))
	for _, f := range fields {
		want[f] = true
	}
	optional := map[string]bool{}
	for _, f := range optionalFields[r.Type] {
		optional[f] = true
	}
	present := r.present()
	for _, f := range allFields {
		has := present[f]
		switch {
		case want[f] && !has && !optional[f]:
			return fmt.Errorf("%s: %s is required", r.Type, f)
		case !want[f] && has:
			return fmt.Errorf("%s: takes no %s", r.Type, f)
		}
	}
	if r.UID != nil && !projectuid.Valid(*r.UID) {
		return fmt.Errorf("%s: uid %d is outside %d-%d", r.Type, *r.UID, projectuid.Min, projectuid.Max)
	}
	if r.CRUID != nil && !cruid.Valid(*r.CRUID) {
		return fmt.Errorf("%s: cr_uid %d is outside %d-%d", r.Type, *r.CRUID, cruid.Min, cruid.Max)
	}
	var blk blocks.Block
	if r.Service != "" {
		b, err := blocks.LookupShared(r.Service)
		if err != nil {
			return fmt.Errorf("%s: %w", r.Type, err)
		}
		blk = b
	}
	if r.Tag != "" {
		if blk.ID == "" {
			return fmt.Errorf("%s: a tag needs a service", r.Type)
		}
		if err := blk.ValidTag(r.Tag); err != nil {
			return fmt.Errorf("%s: %w", r.Type, err)
		}
	}
	if r.Port != nil && !netpolicy.ValidServicePort(*r.Port) {
		return fmt.Errorf("%s: port %d is outside %d-%d", r.Type, *r.Port,
			netpolicy.ServicePortMin, netpolicy.ServicePortMax)
	}
	if r.Password != "" && !ValidPassword(r.Password) {
		// The value itself never goes into the message.
		return fmt.Errorf("%s: password must be %d characters from [A-Za-z0-9_-]", r.Type, PasswordLen)
	}
	if r.Image != "" && !controlroom.ValidImageID(r.Image) {
		return fmt.Errorf("%s: image must be a full image ID", r.Type)
	}
	if r.S3Image != "" && !controlroom.ValidImageID(r.S3Image) {
		return fmt.Errorf("%s: s3_image must be a full image ID", r.Type)
	}
	if r.Secrets != nil {
		// Validate names the secret, never its value.
		if err := r.Secrets.Validate(); err != nil {
			return fmt.Errorf("%s: %w", r.Type, err)
		}
	}
	if r.Egress != nil {
		if _, err := r.EgressRules(); err != nil {
			return fmt.Errorf("%s: %w", r.Type, err)
		}
	}
	if r.Hosts != nil {
		if err := r.Hosts.Validate(); err != nil {
			return fmt.Errorf("%s: %w", r.Type, err)
		}
	}
	return nil
}

// EgressRules parses Egress and checks the allowlist as far as it can
// without knowing wsm0; the helper checks that part when it applies it.
func (r Request) EgressRules() ([]netpolicy.EgressRule, error) {
	if r.Egress == nil {
		return nil, nil
	}
	rules := make([]netpolicy.EgressRule, 0, len(*r.Egress))
	for _, s := range *r.Egress {
		rule, err := netpolicy.ParseEgressRule(s)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	if err := netpolicy.ValidateEgress(rules, netip.Addr{}); err != nil {
		return nil, err
	}
	return rules, nil
}

// ValidPassword reports whether p has the form of a service root password:
// PasswordLen characters of the base64url alphabet.
func ValidPassword(p string) bool {
	if len(p) != PasswordLen {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// DecodeRequest strictly parses and validates one request: a single JSON
// object of at most MaxMessage bytes with only known fields.
func DecodeRequest(r io.Reader) (Request, error) {
	var req Request
	data, err := io.ReadAll(io.LimitReader(r, MaxMessage+1))
	if err != nil {
		return req, fmt.Errorf("read request: %w", err)
	}
	if len(data) > MaxMessage {
		return req, fmt.Errorf("request exceeds %d bytes", MaxMessage)
	}
	keys, err := decodeStrictKeys(data, &req)
	if err != nil {
		return req, fmt.Errorf("decode request: %w", err)
	}
	// A field sent with an empty value ("service": "") decodes to the same
	// request as a missing one; it is still a field the type may not take.
	if fields, ok := typeFields[req.Type]; ok {
		allowed := map[string]bool{"type": true}
		for _, f := range fields {
			allowed[f] = true
		}
		for _, k := range keys {
			if !allowed[k] {
				return req, fmt.Errorf("%s: takes no %s", req.Type, k)
			}
		}
	}
	if err := req.Validate(); err != nil {
		return req, err
	}
	return req, nil
}

// decodeStrict decodes exactly one JSON object into v. Unknown fields are
// errors, and so are known fields in another case: encoding/json would
// otherwise accept "UID" for "uid".
func decodeStrict(data []byte, v any) error {
	_, err := decodeStrictKeys(data, v)
	return err
}

// decodeStrictKeys is decodeStrict that also returns the keys of the object.
func decodeStrictKeys(data []byte, v any) ([]string, error) {
	keys, err := topLevelKeys(data)
	if err != nil {
		return nil, err
	}
	allowed := jsonFieldNames(v)
	seen := make(map[string]bool, len(keys))
	for _, k := range keys {
		if !allowed[k] {
			return nil, fmt.Errorf("unknown field %q", k)
		}
		if seen[k] {
			return nil, fmt.Errorf("duplicate field %q", k)
		}
		seen[k] = true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the message")
	}
	return keys, nil
}

// topLevelKeys returns the keys of the JSON object in data, in order and
// with duplicates, which encoding/json would silently merge.
func topLevelKeys(data []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("message is not a JSON object")
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := tok.(string)
		if !ok {
			return nil, errors.New("object key is not a string")
		}
		keys = append(keys, k)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return keys, nil
}

// jsonFieldNames returns the JSON names of the fields of the struct v points to.
func jsonFieldNames(v any) map[string]bool {
	t := reflect.TypeOf(v).Elem()
	names := make(map[string]bool, t.NumField())
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names[name] = true
		}
	}
	return names
}
