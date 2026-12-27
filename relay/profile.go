// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Profiles are named presets of the common flags, for -profile: one word where
// a path's trouble would otherwise take a dozen. What a profile sets is only
// what the command line and the config file left alone: flags given explicitly
// on the command line win, and a config file's key wins over the profile's (the
// program applies the profile after the config file, naming what the config set
// as skip). A flag the program does not have is skipped, so one profile fits
// every program of the family.

package relay

import (
	"flag"
	"fmt"
	"slices"
	"strings"
)

type profileSetting struct{ flag, value string }

// profiles are the presets. Each names the flags it sets and what it sets them
// to; the values are what the flags' own parsers accept.
var profiles = map[string][]profileSetting{
	// A path that loses: repair what is lost without waiting for retransmits,
	// spread the session over several routes, and keep what arrives in order.
	"lossy": {
		{"fec", "true"},
		{"harq", "true"},
		{"paths", "4"},
		{"reorder", "true"},
	},
	// A path that watches: hide the wire's fixed bytes and its entropy, adapt
	// the obfuscation's prefix to what loses less, and leave sessions every so
	// often so no flow of days to one port is a thing to see.
	"censored": {
		{"obfs", "true"},
		{"obfs-prefix", "tls"},
		{"autotune", "30m"},
		{"hop", "15m"},
	},
	// Traffic that cannot wait: repair loss in place but not with HARQ's late
	// rebuilds, always keep some repairs at hand, and give up on a missing
	// packet quickly rather than hold the stream behind it.
	"realtime": {
		{"fec", "true"},
		{"harq", "false"},
		{"fec-min", "1"},
		{"reorder-hold", "10ms"},
		{"paths", "2"},
	},
	// A link paid for by the byte: repair, but loosely, and over few routes.
	"cheap": {
		{"fec", "true"},
		{"fec-target", "0.01"},
		{"paths", "2"},
		{"reorder", "false"},
	},
}

// ProfileNames are the profiles, in order.
func ProfileNames() []string {
	out := make([]string, 0, len(profiles))
	for name := range profiles {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// ApplyProfile sets the profile's flags on fs, where the command line did not
// give them explicitly and skip does not name them (what a config file set).
// Flags fs does not have are skipped. An empty profile does nothing.
func ApplyProfile(fs *flag.FlagSet, profile string, skip map[string]bool) error {
	profile = strings.ToLower(strings.TrimSpace(profile))
	if profile == "" {
		return nil
	}
	sets, ok := profiles[profile]
	if !ok {
		return fmt.Errorf("unknown profile %q (want one of: %s)", profile, strings.Join(ProfileNames(), ", "))
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	names := make([]string, 0, len(sets))
	value := make(map[string]string, len(sets))
	for _, s := range sets {
		names, value[s.flag] = append(names, s.flag), s.value
	}
	slices.Sort(names) // a set order, so what a profile changes is the same every run
	for _, name := range names {
		f := fs.Lookup(name)
		if f == nil || explicit[name] || skip[name] {
			continue
		}
		if err := fs.Set(name, value[name]); err != nil {
			return fmt.Errorf("profile %q: -%s: %w", profile, name, err)
		}
	}
	return nil
}

// FlagValues snapshots every flag's current value, by name: what to compare
// against after a config file has been applied, to know what it set.
func FlagValues(fs *flag.FlagSet) map[string]string {
	out := make(map[string]string, fs.NFlag())
	fs.VisitAll(func(f *flag.Flag) { out[f.Name] = f.Value.String() })
	return out
}

// ChangedFlags names the flags whose value differs from before.
func ChangedFlags(before map[string]string, fs *flag.FlagSet) map[string]bool {
	out := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if was, ok := before[f.Name]; ok && was != f.Value.String() {
			out[f.Name] = true
		}
	})
	return out
}
