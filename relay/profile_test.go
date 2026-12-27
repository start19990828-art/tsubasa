// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"flag"
	"testing"
)

func testFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Bool("fec", false, "")
	fs.Bool("harq", true, "")
	fs.Int("paths", 1, "")
	fs.Bool("reorder", true, "")
	fs.Duration("reorder-hold", 0, "")
	fs.Float64("fec-target", 0.001, "")
	fs.Bool("obfs", false, "")
	fs.String("obfs-prefix", "none", "")
	fs.Duration("autotune", 0, "")
	fs.String("hop", "", "")
	return fs
}

func TestApplyProfileLossy(t *testing.T) {
	fs := testFlagSet()
	if err := ApplyProfile(fs, "lossy", nil); err != nil {
		t.Fatal(err)
	}
	if v := fs.Lookup("fec").Value.String(); v != "true" {
		t.Errorf("fec = %v, want true", v)
	}
	if v := fs.Lookup("paths").Value.String(); v != "4" {
		t.Errorf("paths = %v, want 4", v)
	}
	if v := fs.Lookup("harq").Value.String(); v != "true" {
		t.Errorf("harq = %v, want true", v)
	}
}

func TestApplyProfileSkipsExplicitAndConfigured(t *testing.T) {
	fs := testFlagSet()
	if err := fs.Parse([]string{"-paths", "8"}); err != nil { // given on the command line
		t.Fatal(err)
	}
	if err := ApplyProfile(fs, "lossy", map[string]bool{"reorder": true}); err != nil { // set by a config file
		t.Fatal(err)
	}
	if v := fs.Lookup("paths").Value.String(); v != "8" {
		t.Errorf("paths = %v, want the command line's 8", v)
	}
	if v := fs.Lookup("reorder").Value.String(); v != "true" {
		t.Errorf("reorder = %v, want the config file's true", v)
	}
	if v := fs.Lookup("fec").Value.String(); v != "true" {
		t.Errorf("fec = %v, want true", v)
	}
}

func TestApplyProfileFlagsTheProgramHasNot(t *testing.T) {
	fs := flag.NewFlagSet("server-like", flag.ContinueOnError)
	fs.Bool("fec", false, "")
	fs.Bool("harq", true, "")
	fs.Bool("obfs", false, "")
	// No paths, hop, autotune: the censored profile must skip what is not there.
	if err := ApplyProfile(fs, "censored", nil); err != nil {
		t.Fatal(err)
	}
	if v := fs.Lookup("obfs").Value.String(); v != "true" {
		t.Errorf("obfs = %v, want true", v)
	}
}

func TestApplyProfileUnknown(t *testing.T) {
	fs := testFlagSet()
	if err := ApplyProfile(fs, "turbo", nil); err == nil {
		t.Fatal("an unknown profile should be an error")
	}
	if err := ApplyProfile(fs, "", nil); err != nil {
		t.Fatalf("an empty profile should do nothing: %v", err)
	}
}

func TestProfileValuesParse(t *testing.T) {
	// Every profile's values must be accepted by the flags they name, on a set
	// that has them all.
	for _, name := range ProfileNames() {
		f := testFlagSet()
		if err := ApplyProfile(f, name, nil); err != nil {
			t.Errorf("profile %q: %v", name, err)
		}
	}
}

func TestFlagValuesAndChanged(t *testing.T) {
	fs := testFlagSet()
	before := FlagValues(fs)
	if before["fec"] != "false" || before["reorder-hold"] != "0s" {
		t.Fatalf("snapshot wrong: %v", before)
	}
	if err := fs.Set("fec", "true"); err != nil {
		t.Fatal(err)
	}
	changed := ChangedFlags(before, fs)
	if !changed["fec"] || changed["paths"] {
		t.Fatalf("changed = %v, want only fec", changed)
	}
}
