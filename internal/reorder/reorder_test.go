// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package reorder

import (
	"slices"
	"testing"
	"time"
)

func TestBufferInOrder(t *testing.T) {
	b := New(0, 8, 40*time.Millisecond)
	var got []int
	t0 := time.Now()
	for i := range 5 {
		b.Push(uint32(i), []byte{byte(i)}, t0, func(p []byte) { got = append(got, int(p[0])) })
	}
	if !slices.Equal(got, []int{0, 1, 2, 3, 4}) {
		t.Fatalf("in-order stream: got %v", got)
	}
	if b.Pending() != 0 {
		t.Fatalf("nothing should be held, %d are", b.Pending())
	}
}

func TestBufferHoldAndRelease(t *testing.T) {
	b := New(0, 8, 40*time.Millisecond)
	t0 := time.Now()
	var got []int
	b.AcceptLate(time.Second) // given-up sequences may still be delivered late
	// seq 1 arrives ahead of the missing 0: held.
	b.Push(1, []byte{1}, t0, func(p []byte) { got = append(got, int(p[0])) })
	if b.Pending() != 1 {
		t.Fatalf("one should be held, %d are", b.Pending())
	}
	if d := b.Deadline(); !d.Equal(t0.Add(40 * time.Millisecond)) {
		t.Fatalf("deadline %v, want %v", d, t0.Add(40*time.Millisecond))
	}
	// Before the hold: nothing leaves.
	b.Release(t0.Add(39*time.Millisecond), func(p []byte) { got = append(got, int(p[0])) })
	if len(got) != 0 {
		t.Fatalf("released before the hold: %v", got)
	}
	// After it: the held packet goes, the missing one is given up on.
	b.Release(t0.Add(40*time.Millisecond), func(p []byte) { got = append(got, int(p[0])) })
	if !slices.Equal(got, []int{1}) {
		t.Fatalf("after the hold: got %v, want [1]", got)
	}
	// The given-up one still arrives late: delivered once, within the late window.
	b.Push(0, []byte{0}, t0.Add(50*time.Millisecond), func(p []byte) { got = append(got, int(p[0])) })
	if !slices.Equal(got, []int{1, 0}) {
		t.Fatalf("late arrival: got %v, want [1 0]", got)
	}
}

func TestSetHoldWidensTheWait(t *testing.T) {
	b := New(0, 8, 40*time.Millisecond)
	t0 := time.Now()
	b.Push(1, []byte{1}, t0, func([]byte) {})
	if b.Hold() != 40*time.Millisecond {
		t.Fatalf("hold %v, want 40ms", b.Hold())
	}
	// A session widens the hold as the path's loss grows; the deadline follows.
	b.SetHold(120 * time.Millisecond)
	if d := b.Deadline(); !d.Equal(t0.Add(120 * time.Millisecond)) {
		t.Fatalf("deadline %v, want %v", d, t0.Add(120*time.Millisecond))
	}
	b.Release(t0.Add(100*time.Millisecond), func([]byte) {})
	if b.Pending() != 1 {
		t.Fatal("released before the widened hold")
	}
	b.Release(t0.Add(120*time.Millisecond), func([]byte) {})
	if b.Pending() != 0 {
		t.Fatal("not released at the widened hold")
	}
	// The floor is applied, as in New.
	b.SetHold(0)
	if b.Hold() != time.Millisecond {
		t.Fatalf("hold %v, want the 1ms floor", b.Hold())
	}
}
