package db

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/netpolicy"
)

// ControlRoom is one row of the control_rooms table: the control-room user
// of a project (ADR 0020).
type ControlRoom struct {
	ProjectID string
	LinuxUser string
	LinuxUID  int
	// EnvDeny lists the environment names the tenant API strips from every
	// exec. It is part of the ceiling and changes only through the API.
	EnvDeny []string
	// Egress is the control room's egress allowlist, sorted, and EgressDNS
	// says whether it may use the host resolvers (ADR 0025). Both are part
	// of the ceiling and change only through the API.
	Egress    []netpolicy.EgressRule
	EgressDNS bool
	// ImageID and S3ImageID are the approved images of the control room's
	// pod, as full image IDs; empty until the owner sets them (ADR 0023).
	ImageID   string
	S3ImageID string
	// PodEnabled says whether the owner wants the pod to run; wsm starts
	// it again after a reboot.
	PodEnabled bool
	CreatedAt  time.Time
}

// imageIDPattern is a full image ID: 64 lowercase hex characters.
var imageIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidImageID reports whether id is a full image ID.
func ValidImageID(id string) bool { return imageIDPattern.MatchString(id) }

// Limits of an env_deny list.
const (
	MaxEnvDeny     = 256
	MaxEnvNameSize = 256
)

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidEnvName reports whether name is a portable environment name of at
// most MaxEnvNameSize bytes.
func ValidEnvName(name string) bool {
	return len(name) <= MaxEnvNameSize && envNamePattern.MatchString(name)
}

// ValidEnvDeny checks an env_deny list: at most MaxEnvDeny names, each a
// valid environment name, none twice.
func ValidEnvDeny(names []string) error {
	if len(names) > MaxEnvDeny {
		return fmt.Errorf("%w: env_deny has more than %d names", ErrInvalid, MaxEnvDeny)
	}
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if !ValidEnvName(n) {
			return fmt.Errorf("%w: env_deny name %q is not a valid environment name", ErrInvalid, n)
		}
		if seen[n] {
			return fmt.Errorf("%w: env_deny repeats %q", ErrInvalid, n)
		}
		seen[n] = true
	}
	return nil
}

// encodeEnvDeny returns the sorted list as a JSON array; never "null".
func encodeEnvDeny(names []string) (string, error) {
	if err := ValidEnvDeny(names); err != nil {
		return "", err
	}
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	if sorted == nil {
		sorted = []string{}
	}
	b, err := json.Marshal(sorted)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// encodeEgress returns the sorted allowlist as a JSON array; never "null".
// The store cannot know wsm0, so the manager checks that part itself.
func encodeEgress(rules []netpolicy.EgressRule) (string, error) {
	if err := netpolicy.ValidateEgress(rules, netip.Addr{}); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	b, err := json.Marshal(sortedEgress(rules))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// sortedEgress returns a sorted copy of rules: by address, prefix length
// and port. It is never nil.
func sortedEgress(rules []netpolicy.EgressRule) []netpolicy.EgressRule {
	out := slices.Clone(rules)
	if out == nil {
		out = []netpolicy.EgressRule{}
	}
	slices.SortFunc(out, func(a, b netpolicy.EgressRule) int {
		return cmp.Or(a.CIDR.Addr().Compare(b.CIDR.Addr()), cmp.Compare(a.CIDR.Bits(), b.CIDR.Bits()), cmp.Compare(a.Port, b.Port))
	})
	return out
}

// CreateControlRoom inserts cr for an existing project with the lowest free
// UID from the control-room range. userName derives the Linux user name
// from that UID; cr.LinuxUID, cr.LinuxUser and cr.CreatedAt are filled in.
// A project has at most one control room.
func (s *Store) CreateControlRoom(ctx context.Context, cr *ControlRoom, userName func(uid int) string) error {
	envDeny, err := encodeEnvDeny(cr.EnvDeny)
	if err != nil {
		return fmt.Errorf("create control room of project %s: %w", cr.ProjectID, err)
	}
	egress, err := encodeEgress(cr.Egress)
	if err != nil {
		return fmt.Errorf("create control room of project %s: %w", cr.ProjectID, err)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("create control room: %w", err)
	}
	defer tx.Rollback()
	var uid sql.NullInt64
	err = tx.QueryRowContext(ctx, `
		SELECT MIN(u) FROM (
			SELECT ? AS u
			UNION ALL SELECT linux_uid + 1 FROM control_rooms
		) WHERE u <= ? AND u NOT IN (SELECT linux_uid FROM control_rooms)`,
		cruid.Min, cruid.Max).Scan(&uid)
	if err != nil {
		return fmt.Errorf("create control room: allocate uid: %w", err)
	}
	if !uid.Valid {
		return fmt.Errorf("create control room: no free uid in %d-%d", cruid.Min, cruid.Max)
	}
	cr.LinuxUID = int(uid.Int64)
	cr.LinuxUser = userName(cr.LinuxUID)
	cr.CreatedAt = s.Now().UTC()
	cr.Egress = sortedEgress(cr.Egress)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO control_rooms (project_id, linux_user, linux_uid, env_deny, egress, egress_dns, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		cr.ProjectID, cr.LinuxUser, cr.LinuxUID, envDeny, egress, cr.EgressDNS, formatTime(cr.CreatedAt))
	if err != nil {
		return fmt.Errorf("create control room of project %s: %w", cr.ProjectID, mapErr(err))
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("create control room: %w", err)
	}
	return nil
}

const controlRoomColumns = `project_id, linux_user, linux_uid, env_deny, egress, egress_dns, image_id, s3_image_id, pod_enabled, created_at`

func scanControlRoom(row interface{ Scan(...any) error }) (ControlRoom, error) {
	var cr ControlRoom
	var envDeny, egress, created string
	var image, s3Image sql.NullString
	if err := row.Scan(&cr.ProjectID, &cr.LinuxUser, &cr.LinuxUID, &envDeny, &egress, &cr.EgressDNS, &image, &s3Image, &cr.PodEnabled, &created); err != nil {
		return cr, mapErr(err)
	}
	cr.ImageID, cr.S3ImageID = image.String, s3Image.String
	if err := json.Unmarshal([]byte(envDeny), &cr.EnvDeny); err != nil {
		return cr, fmt.Errorf("env_deny of control room %s: %w", cr.ProjectID, err)
	}
	if err := ValidEnvDeny(cr.EnvDeny); err != nil {
		return cr, fmt.Errorf("env_deny of control room %s: %w", cr.ProjectID, err)
	}
	if err := json.Unmarshal([]byte(egress), &cr.Egress); err != nil {
		return cr, fmt.Errorf("egress of control room %s: %w", cr.ProjectID, err)
	}
	if err := netpolicy.ValidateEgress(cr.Egress, netip.Addr{}); err != nil {
		return cr, fmt.Errorf("egress of control room %s: %w", cr.ProjectID, err)
	}
	cr.Egress = sortedEgress(cr.Egress)
	t, err := parseTime(created)
	if err != nil {
		return cr, err
	}
	cr.CreatedAt = t
	return cr, nil
}

// ControlRoomByProject returns the control room of a project.
func (s *Store) ControlRoomByProject(ctx context.Context, projectID string) (ControlRoom, error) {
	row := s.DB.QueryRowContext(ctx, `SELECT `+controlRoomColumns+` FROM control_rooms WHERE project_id = ?`, projectID)
	cr, err := scanControlRoom(row)
	if err != nil {
		return cr, fmt.Errorf("control room of project %s: %w", projectID, err)
	}
	return cr, nil
}

// ControlRooms returns all control rooms ordered by UID.
func (s *Store) ControlRooms(ctx context.Context) ([]ControlRoom, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+controlRoomColumns+` FROM control_rooms ORDER BY linux_uid`)
	if err != nil {
		return nil, fmt.Errorf("list control rooms: %w", err)
	}
	defer rows.Close()
	var out []ControlRoom
	for rows.Next() {
		cr, err := scanControlRoom(rows)
		if err != nil {
			return nil, fmt.Errorf("list control rooms: %w", err)
		}
		out = append(out, cr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list control rooms: %w", err)
	}
	return out, nil
}

// SetControlRoomEnvDeny replaces the env_deny list of a project's control
// room.
func (s *Store) SetControlRoomEnvDeny(ctx context.Context, projectID string, names []string) error {
	envDeny, err := encodeEnvDeny(names)
	if err != nil {
		return fmt.Errorf("set env_deny of control room %s: %w", projectID, err)
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE control_rooms SET env_deny = ? WHERE project_id = ?`, envDeny, projectID)
	if err != nil {
		return fmt.Errorf("set env_deny of control room %s: %w", projectID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("set env_deny of control room %s: %w", projectID, ErrNotFound)
	}
	return nil
}

// SetControlRoomEgress replaces the egress allowlist and the DNS switch of
// a project's control room (ADR 0025).
func (s *Store) SetControlRoomEgress(ctx context.Context, projectID string, rules []netpolicy.EgressRule, dns bool) error {
	egress, err := encodeEgress(rules)
	if err != nil {
		return fmt.Errorf("set egress of control room %s: %w", projectID, err)
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE control_rooms SET egress = ?, egress_dns = ? WHERE project_id = ?`, egress, dns, projectID)
	if err != nil {
		return fmt.Errorf("set egress of control room %s: %w", projectID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("set egress of control room %s: %w", projectID, ErrNotFound)
	}
	return nil
}

// SetControlRoomImages records the images the owner approved for the pod
// of a project's control room (ADR 0023).
func (s *Store) SetControlRoomImages(ctx context.Context, projectID, image, s3Image string) error {
	if !ValidImageID(image) || !ValidImageID(s3Image) {
		return fmt.Errorf("set images of control room %s: %w: want full image IDs (64 hex characters)", projectID, ErrInvalid)
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE control_rooms SET image_id = ?, s3_image_id = ? WHERE project_id = ?`, image, s3Image, projectID)
	if err != nil {
		return fmt.Errorf("set images of control room %s: %w", projectID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("set images of control room %s: %w", projectID, ErrNotFound)
	}
	return nil
}

// SetControlRoomPodEnabled records whether the owner wants the pod of a
// project's control room to run.
func (s *Store) SetControlRoomPodEnabled(ctx context.Context, projectID string, enabled bool) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE control_rooms SET pod_enabled = ? WHERE project_id = ?`, enabled, projectID)
	if err != nil {
		return fmt.Errorf("set pod of control room %s: %w", projectID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("set pod of control room %s: %w", projectID, ErrNotFound)
	}
	return nil
}

// SetControlRoomSecrets stores the sealed secrets of a project's control
// room (ADR 0024). They are made once: when the control room has them
// already, it returns ErrConflict and keeps the old ones.
func (s *Store) SetControlRoomSecrets(ctx context.Context, projectID string, sealed []byte) error {
	if len(sealed) == 0 {
		return fmt.Errorf("set secrets of control room %s: %w: nothing to store", projectID, ErrInvalid)
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE control_rooms SET secrets_enc = ? WHERE project_id = ? AND secrets_enc IS NULL`, sealed, projectID)
	if err != nil {
		return fmt.Errorf("set secrets of control room %s: %w", projectID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.ControlRoomSecrets(ctx, projectID); err != nil {
			return err
		}
		return fmt.Errorf("set secrets of control room %s: %w: it has them already", projectID, ErrConflict)
	}
	return nil
}

// ReplaceControlRoomSecrets swaps a control room's sealed secrets for new
// ones, only while they are still the old ones (a start renews the runner
// ingress certificate, ADR 0035). It returns ErrConflict when they changed
// in between.
func (s *Store) ReplaceControlRoomSecrets(ctx context.Context, projectID string, old, sealed []byte) error {
	if len(old) == 0 || len(sealed) == 0 {
		return fmt.Errorf("replace secrets of control room %s: %w: nothing to replace", projectID, ErrInvalid)
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE control_rooms SET secrets_enc = ? WHERE project_id = ? AND secrets_enc = ?`, sealed, projectID, old)
	if err != nil {
		return fmt.Errorf("replace secrets of control room %s: %w", projectID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("replace secrets of control room %s: %w: they changed", projectID, ErrConflict)
	}
	return nil
}

// ControlRoomSecrets returns the sealed secrets of a project's control
// room, or nil when it has none yet.
func (s *Store) ControlRoomSecrets(ctx context.Context, projectID string) ([]byte, error) {
	var sealed []byte
	err := s.DB.QueryRowContext(ctx, `SELECT secrets_enc FROM control_rooms WHERE project_id = ?`, projectID).Scan(&sealed)
	if err != nil {
		return nil, fmt.Errorf("secrets of control room %s: %w", projectID, mapErr(err))
	}
	return sealed, nil
}

// DeleteControlRoom removes the control room of a project.
func (s *Store) DeleteControlRoom(ctx context.Context, projectID string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM control_rooms WHERE project_id = ?`, projectID)
	if err != nil {
		return fmt.Errorf("delete control room of project %s: %w", projectID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("delete control room of project %s: %w", projectID, ErrNotFound)
	}
	return nil
}
