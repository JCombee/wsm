package cruid

import (
	"testing"

	"github.com/JCombee/wsm/internal/projectuid"
)

func TestValid(t *testing.T) {
	tests := []struct {
		uid  int
		want bool
	}{
		{Min - 1, false},
		{Min, true},
		{Max, true},
		{Max + 1, false},
		{projectuid.Max, false},
		{0, false},
	}
	for _, tt := range tests {
		if got := Valid(tt.uid); got != tt.want {
			t.Errorf("Valid(%d) = %v, want %v", tt.uid, got, tt.want)
		}
	}
}

// TestRangeIsSeparate keeps the control-room range apart from the project
// range and inside the block systemd leaves unused (60578-61183).
func TestRangeIsSeparate(t *testing.T) {
	if Min <= projectuid.Max {
		t.Errorf("control-room range %d-%d overlaps the project range %d-%d", Min, Max, projectuid.Min, projectuid.Max)
	}
	if Min < 60578 || Max > 61183 {
		t.Errorf("control-room range %d-%d leaves systemd's unused block 60578-61183", Min, Max)
	}
	// Subordinate IDs are uid*65536 .. uid*65536+65535; they must fit in 32
	// bits, below the overflow ID 4294967295.
	if last := int64(Max)*65536 + 65535; last >= 1<<32-1 {
		t.Errorf("subordinate IDs of uid %d end at %d, beyond 32 bits", Max, last)
	}
}
