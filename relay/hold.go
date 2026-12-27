// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/reorder"
	"github.com/AFK-in-RL/tsubasa/link"
)

// holdAdaptEvery is how often a session reads its measured inbound loss to widen
// the reorder buffer's hold. The loss estimate settles over seconds; reading it
// faster only moves the hold around on noise.
const holdAdaptEvery = 2 * time.Second

// holdAdaptCap is the most the hold grows to, however bad the path: a hold
// beyond a quarter of a second makes every packet behind a loss wait that long
// at both ends, which is worse for the inner TCP than the hole it saves.
const holdAdaptCap = 250 * time.Millisecond

// holdForLoss is how long the reorder buffer waits for a missing datagram at a
// measured inbound loss. The default hold (40ms) is sized for a clean path: it
// covers the FEC flush, so a rebuilt packet fills the gap before it is given up
// on. On a lossy path gaps stay open longer -- what is lost is rebuilt by a
// repair that takes a round trip or more to come, and a packet the path merely
// held back turns up late -- so the hold grows with the loss: every point of
// loss adds 4ms of wait, up to the cap. The inner TCP saves more by not reading
// a held-back packet for loss than the wait costs it.
func holdForLoss(loss float64, def time.Duration) time.Duration {
	if def <= 0 || loss <= 0.005 {
		return def
	}
	h := def + time.Duration(loss*400)*time.Millisecond
	return min(h, holdAdaptCap)
}

// adaptHold widens rb's hold to what l's measured inbound loss calls for, at
// most every holdAdaptEvery. It does nothing when the hold was pinned (pinned
// is Config.ReorderHold: above 0 the operator set it), when there is no buffer,
// or when nothing has been measured yet.
func adaptHold(l *link.Link, rb *reorder.Buffer, pinned time.Duration, at *time.Time, now time.Time) {
	if rb == nil || pinned > 0 || now.Sub(*at) < holdAdaptEvery {
		return
	}
	*at = now
	loss, symbols := l.InboundLossSample()
	if symbols <= 0 {
		return // nothing counted yet: the default stands
	}
	rb.SetHold(holdForLoss(loss, defaultReorderHold))
}
