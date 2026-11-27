// Package cruid defines the UID range of control-room users (ADR 0020).
// The manager allocates control-room UIDs from it, and wsm-helper accepts
// only UIDs in it for control-room requests. The CHECK constraint on
// control_rooms.linux_uid repeats the range; a test in internal/db keeps it
// equal.
//
// The range lies in 60578-61183, which systemd leaves unused (between the
// container-mapped users and DynamicUser=), and it does not overlap the
// project range of internal/projectuid. Subordinate IDs are derived from the
// UID as for project users (uid * 65536), so they cannot overlap either.
package cruid

// The range is inclusive.
const (
	Min = 60600
	Max = 61099
)

// Valid reports whether uid is a control-room UID.
func Valid(uid int) bool { return uid >= Min && uid <= Max }
