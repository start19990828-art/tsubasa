// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"errors"
	"os"
	"testing"
	"time"
)

// A write that cannot make progress ends itself: the window holds, the send
// buffer stays full, and past writeStallLimit the write fails instead of
// waiting on a broadcast that never comes.
func TestWriteStallEndsItself(t *testing.T) {
	old := writeStallLimit
	writeStallLimit = 300 * time.Millisecond
	defer func() { writeStallLimit = old }()
	small := func(c *Config) { c.StreamWindow, c.ConnWindow, c.SendBuffer = 64<<10, 256<<10, 64<<10 }
	cl, sv, _, _ := pair(t, pathSpec{delay: 5 * time.Millisecond}, small)
	s, err := cl.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	ss := accept(t, sv, 2*time.Second)
	_ = ss // accepted, never read: the window holds the writer
	done := make(chan error, 1)
	go func() {
		_, err := s.Write(randomBytes(1 << 20))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write after the stall: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("write stood past the stall limit without ending itself")
	}
	next, queued := s.SendStalled()
	if queued == 0 || next == 0 {
		t.Fatalf("SendStalled after the stall: next=%d queued=%d", next, queued)
	}
}

// SetWriteDeadline is honoured by a write that waits for room.
func TestWriteDeadlineHonoured(t *testing.T) {
	small := func(c *Config) { c.StreamWindow, c.ConnWindow, c.SendBuffer = 64<<10, 256<<10, 64<<10 }
	cl, sv, _, _ := pair(t, pathSpec{delay: 5 * time.Millisecond}, small)
	s, err := cl.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	ss := accept(t, sv, 2*time.Second)
	_ = ss
	if err := s.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.Write(randomBytes(1 << 20))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write past its deadline: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("write stood past its deadline without ending itself")
	}
}
