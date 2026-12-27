// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"embed"
	"encoding/hex"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// Every capture compiled into the package becomes a template that parses and
// builds a hello of its own. The library is what keeps successive sessions
// from sharing one skeleton, so it must hold more than one of each kind.
func TestChromeLibraryTemplates(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fsys    embed.FS
		pattern string
	}{
		{"QUIC", chromeQUICHellos, "chrome/quic_clienthello_*.hex"},
		{"TCP", chromeTLSHellos, "chrome/tls_clienthello_*.hex"},
	} {
		names, err := fs.Glob(tc.fsys, tc.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) < 3 {
			t.Errorf("%s: the library holds %d captures, fewer than the three a library needs", tc.name, len(names))
		}
		for _, name := range names {
			hexed, err := tc.fsys.ReadFile(name)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			raw, err := hex.DecodeString(string(bytes.TrimSpace(hexed)))
			if err != nil {
				t.Errorf("%s: hex: %v", name, err)
				continue
			}
			h, _, err := ParseClientHello(raw)
			if err != nil {
				t.Errorf("%s: parse: %v", name, err)
				continue
			}
			tmpl, err := NewTemplate(raw)
			if err != nil {
				t.Errorf("%s: NewTemplate: %v", name, err)
				continue
			}
			var hybridKey, x25519Key []byte
			for _, ks := range h.KeyShares() {
				switch ks.Group {
				case GroupX25519MLKEM768:
					hybridKey = ks.Key
				case GroupX25519:
					x25519Key = ks.Key
				}
			}
			var fill Fill
			copy(fill.Random[:], h.Random)
			fill.SessionID = h.SessionID
			fill.ServerName = h.ServerName()
			fill.HybridKey = hybridKey
			fill.X25519Key = x25519Key
			if d, ok := h.Extension(ExtEncryptedClientHello); ok {
				fill.ECHPayload = d
			}
			out, err := tmpl.Build(fill)
			if err != nil {
				t.Errorf("%s: Build: %v", name, err)
				continue
			}
			if _, _, err := ParseClientHello(out); err != nil {
				t.Errorf("%s: the built hello does not parse: %v", name, err)
			}
		}
	}
}

// The draws never fail and do come from the library: three hundred draws give
// more than one of its templates, which one capture's skeleton is not.
func TestChromeTemplateDrawing(t *testing.T) {
	for _, draw := range []struct {
		name string
		fn   func() (*Template, error)
	}{
		{"ChromeQUIC", ChromeQUIC},
		{"ChromeTLS", ChromeTLS},
	} {
		seen := make(map[*Template]int)
		for i := 0; i < 300; i++ {
			tmpl, err := draw.fn()
			if err != nil {
				t.Fatalf("%s: %v", draw.name, err)
			}
			if tmpl == nil {
				t.Fatalf("%s: drew a nil template", draw.name)
			}
			seen[tmpl]++
		}
		if len(seen) < 2 {
			t.Errorf("%s: 300 draws gave one template; the library is not being drawn from", draw.name)
		}
	}
}

// The Chrome 158 TCP template gives each of the sixteen captures in testdata
// back byte for byte when it is handed that hello's own values, as the README
// of testdata promises. This is what keeps a new capture from quietly changing
// what the 158 one builds.
func TestChrome158TLSTemplateReplaysCaptures(t *testing.T) {
	hexed, err := os.ReadFile("chrome/tls_clienthello_158.hex")
	if err != nil {
		t.Fatal(err)
	}
	tmplRaw, err := hex.DecodeString(string(bytes.TrimSpace(hexed)))
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := NewTemplate(tmplRaw)
	if err != nil {
		t.Fatal(err)
	}

	captures, err := os.ReadFile("testdata/chrome158_tls_clienthellos.hex")
	if err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, line := range strings.Split(strings.TrimSpace(string(captures)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lines++
		hello, err := hex.DecodeString(line)
		if err != nil {
			t.Fatalf("capture %d: hex: %v", lines, err)
		}
		h, _, err := ParseClientHello(hello)
		if err != nil {
			t.Fatalf("capture %d: parse: %v", lines, err)
		}
		var fill Fill
		copy(fill.Random[:], h.Random)
		fill.SessionID = h.SessionID
		fill.ServerName = h.ServerName()
		for _, ks := range h.KeyShares() {
			switch ks.Group {
			case GroupX25519MLKEM768:
				fill.HybridKey = ks.Key
			case GroupX25519:
				fill.X25519Key = ks.Key
			}
		}
		if d, ok := h.Extension(ExtEncryptedClientHello); ok {
			fill.ECHPayload = d
		}
		// The capture's own extension order, as indices into the template's
		// list: the browser redraws the order per connection, so position p of
		// the capture is the template's extension of the same type -- for the
		// two reserved ones, the one pinned to that place (their types differ
		// between captures and must not be matched by value).
		order := make([]int, len(h.Extensions))
		used := make([]bool, len(tmpl.exts))
		for p, e := range h.Extensions {
			found := -1
			if IsGREASE(e.Type) {
				wantPin := -1
				if p == len(h.Extensions)-1 {
					wantPin = 1
				}
				for q := range tmpl.exts {
					if !used[q] && IsGREASE(tmpl.exts[q].typ) && tmpl.exts[q].pin == wantPin {
						found = q
						break
					}
				}
			}
			if found < 0 {
				for q := range tmpl.exts {
					if !used[q] && tmpl.exts[q].typ == e.Type {
						found = q
						break
					}
				}
			}
			if found < 0 {
				t.Fatalf("capture %d: extension %#04x of the capture is not the template's", lines, e.Type)
			}
			used[found] = true
			order[p] = found
		}
		got := tmpl.build(fill, order, captureReserved(t, h))
		if !bytes.Equal(got, hello) {
			at := -1
			for i := 0; i < min(len(got), len(hello)); i++ {
				if got[i] != hello[i] {
					at = i
					break
				}
			}
			if at < 0 {
				at = min(len(got), len(hello))
			}
			lo := max(0, at-8)
			t.Errorf("capture %d does not come back byte for byte (len %d vs %d, first diff at %d):\n got  [%d:]: %x\nwant [%d:]: %s",
				lines, len(got), len(hello), at, lo, got[lo:min(lo+64, len(got))], lo, line[lo*2:min(lo*2+128, len(line))])
		}
	}
	if lines != 16 {
		t.Errorf("testdata holds %d captures, the README says sixteen", lines)
	}
}

// captureReserved is the hello's own reserved values, by use: what Build would
// otherwise draw afresh.
func captureReserved(t *testing.T, h *ClientHello) reservedValues {
	t.Helper()
	var rv reservedValues
	for _, cs := range h.CipherSuites {
		if IsGREASE(cs) {
			rv[reservedSuite] = cs
		}
	}
	greaseAt := func(body []byte, from int) uint16 {
		for _, at := range reservedIn(body, from) {
			return uint16(body[at])<<8 | uint16(body[at+1])
		}
		return 0
	}
	for _, e := range h.Extensions {
		switch e.Type {
		case ExtSupportedGroups:
			rv[reservedGroup] = greaseAt(e.Data, 2)
		case ExtSupportedVersions:
			rv[reservedVersion] = greaseAt(e.Data, 1)
		case ExtSignatureAlgorithms:
			rv[reservedSigAlg] = greaseAt(e.Data, 2)
		}
	}
	if len(h.Extensions) == 0 {
		t.Fatal("a hello with no extensions")
	}
	rv[reservedExtFirst] = h.Extensions[0].Type
	rv[reservedExtLast] = h.Extensions[len(h.Extensions)-1].Type
	return rv
}
