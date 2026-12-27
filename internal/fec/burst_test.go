// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

// At a run length of one the Markov model is independent loss and must give
// ResidualLoss exactly.
func TestResidualLossBurstIsIndependentAtRunLen1(t *testing.T) {
	for _, p := range []float64{0.01, 0.08, 0.21, 0.5} {
		for k := 1; k <= 32; k *= 2 {
			for r := 0; r <= k; r += 2 {
				a, b := ResidualLoss(p, k, r), ResidualLossBurst(p, 1, k, r)
				if math.Abs(a-b) > 1e-12 {
					t.Fatalf("p=%v k=%d r=%d: burst %v != independent %v", p, k, r, b, a)
				}
			}
		}
	}
}

// On a path whose losses come in runs, the redundancy sized for the same mean
// loss taken as independent under-protects: a burst takes a generation's whole
// span at once, which the independent tail's thin lower tail does not see. This
// is the whole reason burst sizing exists.
func TestIndependentSizingUnderProtectsOnRuns(t *testing.T) {
	for _, cs := range []struct {
		p, runLen float64
		k         int
	}{
		{0.08, 6, 16},
		{0.21, 8, 16},
		{0.02, 14, 32},
	} {
		r := RepairsFor(cs.p, cs.k, 1e-3, 1, 64) // what independent sizing asks
		indep, burst := ResidualLoss(cs.p, cs.k, r), ResidualLossBurst(cs.p, cs.runLen, cs.k, r)
		if burst <= indep {
			t.Fatalf("p=%v runLen=%v k=%d r=%d: burst residual %v not above independent's %v",
				cs.p, cs.runLen, cs.k, r, burst, indep)
		}
		// Independent sizing met its own target; under runs the same repairs
		// leave far more than it.
		if indep > 1e-3 {
			t.Fatalf("p=%v runLen=%v k=%d: independent sizing did not even meet its target: %v", cs.p, cs.runLen, cs.k, indep)
		}
		t.Logf("p=%v runLen=%v k=%d: independent sizing r=%d leaves %.3f%% under runs, burst sizing asks %d",
			cs.p, cs.runLen, cs.k, r, indep*100, RepairsForBurst(cs.p, cs.runLen, cs.k, 1e-3, 1, 64))
	}
}

// The Markov DP against a simulation of the very chain it describes.
func TestResidualLossBurstMatchesSimulation(t *testing.T) {
	sim := func(p, runLen float64, k, r int, trials int) float64 {
		n := k + r
		a := 1 - 1/runLen
		b := p * (1 - a) / (1 - p)
		rng := rand.New(rand.NewSource(42))
		erased, cur := true, false // the chain starts anywhere; a few steps wash it out
		for i := 0; i < 20; i++ {
			cur = erased && rng.Float64() < a || !erased && rng.Float64() < b
			erased = cur
		}
		s := 0.0
		for trial := 0; trial < trials; trial++ {
			j := 0
			for i := 0; i < n; i++ {
				cur = (cur && rng.Float64() < a) || (!cur && rng.Float64() < b)
				if cur {
					j++
				}
			}
			if j > r {
				s += float64(j)
			}
		}
		return s / float64(trials) / float64(n)
	}
	for _, cs := range []struct {
		p, runLen    float64
		k, r, trials int
	}{
		{0.08, 6, 16, 4, 200000},
		{0.21, 8, 16, 8, 200000},
		{0.02, 14, 32, 6, 200000},
	} {
		model := ResidualLossBurst(cs.p, cs.runLen, cs.k, cs.r)
		got := sim(cs.p, cs.runLen, cs.k, cs.r, cs.trials)
		if math.Abs(got-model) > 0.002+0.05*model {
			t.Fatalf("p=%v runLen=%v k=%d r=%d: model %v vs simulation %v", cs.p, cs.runLen, cs.k, cs.r, model, got)
		}
	}
}

// Sizing for runs must ask more than sizing for the same mean loss taken as
// independent, and what it asks must meet the target under the burst model.
func TestRepairsForBurstSizesForRuns(t *testing.T) {
	const p, runLen, k, target = 0.08, 6.0, 16, 1e-3
	rInd := RepairsFor(p, k, target, 1, 64)
	rBurst := RepairsForBurst(p, runLen, k, target, 1, 64)
	if rBurst <= rInd {
		t.Fatalf("burst sizing asked %d repairs, no more than independent's %d", rBurst, rInd)
	}
	if got := ResidualLossBurst(p, runLen, k, rBurst); got > target {
		t.Fatalf("burst sizing's residual %v exceeds target %v", got, target)
	}
	if got := ResidualLoss(p, k, rBurst); got > target {
		t.Fatalf("burst sizing's repairs do not even meet the independent target: %v", got)
	}
	t.Logf("p=%v runLen=%v k=%d: independent asks %d, burst sizing asks %d", p, runLen, k, rInd, rBurst)
}

// A simulation of the measured Gilbert-Elliott-ish path -- ~21 % mean loss in
// runs of ~8 -- under what independent-loss sizing asks versus burst sizing.
// This is the number the documentation quotes.
func TestBurstSizingOnBurstyPath(t *testing.T) {
	const p, runLen, k, target = 0.21, 8.0, 16, 1e-3
	rInd := RepairsFor(p, k, target, 1, 64)
	rBurst := RepairsForBurst(p, runLen, k, target, 1, 64)
	a := 1 - 1/runLen
	b := p * (1 - a) / (1 - p)
	rng := rand.New(rand.NewSource(7))
	const trials = 300000
	residual := func(r int) float64 {
		n := k + r
		s := 0.0
		cur := false
		for trial := 0; trial < trials; trial++ {
			j := 0
			for i := 0; i < n; i++ {
				cur = (cur && rng.Float64() < a) || (!cur && rng.Float64() < b)
				if cur {
					j++
				}
			}
			if j > r {
				s += float64(j - r) // what the repairs cannot cover, as lost sources
			}
		}
		return s / float64(trials) / float64(k)
	}
	ri, rb := residual(rInd), residual(rBurst)
	t.Logf("GE-ish path p=%v runLen=%v k=%d: independent sizing r=%d residual %.3f%%, burst sizing r=%d residual %.3f%%",
		p, runLen, k, rInd, ri*100, rBurst, rb*100)
	if rb >= target*3 {
		t.Fatalf("burst sizing's simulated residual %.3f%% is far from the %v target", rb*100, target)
	}
	if rb >= ri {
		t.Fatalf("burst sizing (residual %.3f%%) did not beat independent sizing (%.3f%%) on a bursty path", rb*100, ri*100)
	}
}

// The decoder's burst measurement: runs within a generation, and a run crossing
// a generation boundary (consecutive ids are consecutive on the wire) counted
// once, at its full length.
func TestDecoderBurstSample(t *testing.T) {
	var fake time.Time
	dec := NewDecoder(0)
	dec.now = func() time.Time { return fake }

	// A generation: k sources, lose the given indices, seal enough repairs to
	// solve it, deliver what survived plus the repairs. Returns nothing; the
	// generation is finalized by a later AddSource once lateGrace has run.
	gen := func(id uint32, k int, lost []int, repairs int) [][]byte {
		enc := NewEncoder()
		srcs := make([][]byte, k)
		for i := range srcs {
			srcs[i] = []byte{byte(id), byte(i), byte(k)}
			enc.AddSource(srcs[i])
		}
		metas, coded := enc.Seal(repairs)
		for i := range metas { // a fresh encoder's generation is always 0; this test names them
			metas[i].Gen = id
		}
		gone := make(map[int]bool, len(lost))
		for _, i := range lost {
			gone[i] = true
		}
		for i := 0; i < k; i++ {
			if !gone[i] {
				dec.AddSource(id, i, srcs[i])
			}
		}
		for r := range metas {
			dec.AddRepair(metas[r], coded[r])
		}
		fake = fake.Add(300 * time.Millisecond) // past lateGrace: the next sweep counts it
		return srcs
	}

	// gen 0: one run of 3 (indices 2,3,4).
	gen(0, 8, []int{2, 3, 4}, 5)
	// gen 1: nothing lost; its first source closes gen 0's run and itself has none.
	gen(1, 8, nil, 1)
	if mean, lost := dec.BurstSample(); mean != 3 || lost != 3 {
		t.Fatalf("after gen 0-1: mean run %v over %d lost, want 3 over 3", mean, lost)
	}
	// gen 2: lose the tail (6,7); gen 3: lose the head (0..3). Consecutive ids:
	// one run of 2+4 = 6, counted once.
	gen(2, 8, []int{6, 7}, 5)
	gen(3, 8, []int{0, 1, 2, 3}, 7)
	// gen 4's arrival sweeps gen 3 into the count.
	gen(4, 8, nil, 1)
	mean, lost := dec.BurstSample()
	if lost != 9 || math.Abs(mean-4.5) > 1e-9 {
		t.Fatalf("after gen 0-4: mean run %v over %d lost, want 4.5 over 9", mean, lost)
	}
}
