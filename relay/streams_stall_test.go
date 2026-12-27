// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
)

// streamPair is two stream connections over an in-memory wire: what one sends,
// the other receives.
func streamPair(t *testing.T, mut func(*rstream.Config)) (*rstream.Conn, *rstream.Conn) {
	t.Helper()
	yes := func() bool { return true }
	ccfg := rstream.Config{Client: true, MaxPacket: func() int { return 1300 }, Reads312: yes}
	scfg := rstream.Config{Client: false, MaxPacket: func() int { return 1300 }, Reads312: yes}
	if mut != nil {
		mut(&ccfg)
		mut(&scfg)
	}
	var clP, svP atomic.Pointer[rstream.Conn]
	ccfg.Send = func(path uint8, p []byte, filler bool) error {
		svP.Load().Receive(append([]byte(nil), p...))
		return nil
	}
	scfg.Send = func(path uint8, p []byte, filler bool) error {
		clP.Load().Receive(append([]byte(nil), p...))
		return nil
	}
	cl, sv := rstream.New(ccfg), rstream.New(scfg)
	clP.Store(cl)
	svP.Store(sv)
	return cl, sv
}

func acceptStream(t *testing.T, c *rstream.Conn, within time.Duration) *rstream.Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	s, err := c.Accept(ctx)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	return s
}

// watchStreamStall resets a stream whose send offset stands with bytes queued:
// the far end not reading holds the window, the send buffer stays full, and
// the watch ends the stream before its own write limit would.
func TestWatchStreamStallResets(t *testing.T) {
	oldWatch, oldTick := streamStallWatch, streamStallTick
	streamStallWatch, streamStallTick = 150*time.Millisecond, 50*time.Millisecond
	defer func() { streamStallWatch, streamStallTick = oldWatch, oldTick }()
	small := func(c *rstream.Config) { c.StreamWindow, c.ConnWindow, c.SendBuffer = 64<<10, 256<<10, 64<<10 }
	cl, sv := streamPair(t, small)
	t.Cleanup(func() { cl.Close(); sv.Close() })
	s, err := cl.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	ss := acceptStream(t, sv, 2*time.Second)
	_ = ss // never read: the window holds, the send buffer stands full
	go func() { _, _ = s.Write(make([]byte, 1<<20)) }()
	for {
		if _, queued := s.SendStalled(); queued > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop := watchStreamStall(s, func(string, ...any) {})
	defer stop()
	// The stream's own write limit is longer than this test: the watch must be
	// what ends it. Reading now would renew the window and let the write go
	// on, so the offset is left standing while the watch does its work; what
	// arrived before the reset is read away after, and then the reset itself.
	// The watch needs the offset to stand still for streamStallWatch over its
	// ticks, and the offset only stands still once the stream window is used
	// up: 700 ms leaves the watch room to fire before any read renews it.
	time.Sleep(700 * time.Millisecond)
	ss.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 4096)
	var rerr error
	for {
		_, rerr = ss.Read(buf)
		if rerr != nil {
			break
		}
	}
	if !errors.Is(rerr, rstream.ErrReset) {
		t.Fatalf("read on the reset stream: %v", rerr)
	}
}

// A stream quiet in both directions queues nothing and is never touched.
func TestWatchStreamStallLeavesQuietAlone(t *testing.T) {
	oldWatch, oldTick := streamStallWatch, streamStallTick
	streamStallWatch, streamStallTick = 100*time.Millisecond, 50*time.Millisecond
	defer func() { streamStallWatch, streamStallTick = oldWatch, oldTick }()
	cl, sv := streamPair(t, nil)
	t.Cleanup(func() { cl.Close(); sv.Close() })
	s, err := cl.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	ss := acceptStream(t, sv, 2*time.Second)
	stop := watchStreamStall(s, func(string, ...any) {})
	defer stop()
	time.Sleep(500 * time.Millisecond) // several ticks, nothing queued
	ss.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := ss.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("quiet stream read: %v", err)
	}
}
