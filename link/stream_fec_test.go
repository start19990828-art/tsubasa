// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"testing"
	"time"
)

// With FEC on, a stream frame rides as a source of a generation: it is
// delivered as it arrives, tagged with its generation and index.
func TestStreamFramesRideFECGenerations(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(16, 3)
	srv.EnableFEC(16, 3)
	pkt := bytes.Repeat([]byte("stream through fec"), 40) // 800 B, one datagram
	w, err := cli.AppendStream(nil, 0, 7, pkt, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(w) > 1452 {
		t.Fatalf("datagram %d B over the MTU", len(w))
	}
	evs, err := srv.Decode(w)
	if err != nil {
		t.Fatal(err)
	}
	var got bool
	for _, ev := range evs {
		if ev.Type == EventStream {
			got = true
			if ev.Token != 7 || !bytes.Equal(ev.Data, pkt) {
				t.Fatalf("stream event: token %d, %d B", ev.Token, len(ev.Data))
			}
		}
	}
	if !got {
		t.Fatal("the stream frame never came through as a stream event")
	}
	if n := srv.Rebuilt(); n != 0 {
		t.Fatalf("%d rebuilt with nothing lost", n)
	}
}

// A stream frame lost on the way is rebuilt from its generation's repairs, and
// counted as rebuilt -- what the calm's judging of a widening reads.
func TestStreamFrameRebuiltFromRepairs(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(16, 3)
	srv.EnableFEC(16, 3)
	pkt := []byte("a lone acknowledgement, the sort a burst would take whole")
	if _, err := cli.AppendStream(nil, 0, 9, pkt, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	repairs := cli.Flush() // the source is lost on the way; its generation's repairs are not
	if len(repairs) == 0 {
		t.Fatal("the generation was sealed without repairs")
	}
	var got bool
	for _, r := range repairs {
		evs, err := srv.Decode(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			if ev.Type == EventStream && ev.Token == 9 && bytes.Equal(ev.Data, pkt) {
				got = true
			}
		}
	}
	if !got {
		t.Fatal("the lost stream frame was not rebuilt from its repairs")
	}
	if n := srv.Rebuilt(); n == 0 {
		t.Fatal("the rebuild was not counted")
	}
}

// The stream layer sizes its packets to MaxStreamPayload: with FEC on they
// ride inside a FecData frame, and the budget has to leave room for that.
func TestMaxStreamPayloadShrinksForFEC(t *testing.T) {
	cli, _ := pair(t)
	off := cli.MaxStreamPayload(7)
	cli.EnableFEC(16, 3)
	on := cli.MaxStreamPayload(7)
	if on >= off {
		t.Fatalf("FEC on did not shrink the stream payload budget (%d -> %d)", off, on)
	}
	// A packet of the shrunk budget still rides in one datagram.
	pkt := make([]byte, on)
	w, err := cli.AppendStream(nil, 0, 7, pkt, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(w) > 1452 {
		t.Fatalf("datagram %d B over the MTU", len(w))
	}
}
