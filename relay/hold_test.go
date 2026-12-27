// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"
	"time"
)

func TestHoldForLoss(t *testing.T) {
	def := 40 * time.Millisecond
	for _, tc := range []struct {
		loss float64
		want time.Duration
	}{
		{0, 40 * time.Millisecond},
		{0.005, 40 * time.Millisecond}, // at or below the clean-path band: the default
		{0.01, 44 * time.Millisecond},  // every point of loss adds 4ms
		{0.05, 60 * time.Millisecond},
		{0.10, 80 * time.Millisecond},
		{0.20, 120 * time.Millisecond},
		{0.50, 240 * time.Millisecond},
		{1.0, 250 * time.Millisecond}, // capped
	} {
		if got := holdForLoss(tc.loss, def); got != tc.want {
			t.Errorf("holdForLoss(%v) = %v, want %v", tc.loss, got, tc.want)
		}
	}
	// A pinned hold (nothing to adapt from) stands whatever the loss.
	if got := holdForLoss(0.3, 0); got != 0 {
		t.Errorf("holdForLoss with no default = %v, want 0", got)
	}
}
