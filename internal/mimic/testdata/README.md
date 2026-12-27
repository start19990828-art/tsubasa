# Captured handshakes

Reference bytes the template is built from and checked against. Each was
recorded from a real browser on a local port by `cmd/hellocap`, which starts a
headless browser in a throwaway profile pointed at the recorder; no traffic
leaves the machine, and the host names are documentation names.

- `../chrome/` — the template library: the reassembled ClientHellos handshakes
  are built from, hex one line each, compiled into the package, so they live
  beside the code instead of here. `quic_clienthello_158.hex` (Chrome 158's
  QUIC Initial to `a.example`), `quic_clienthello_159_chrome_a/b/c.hex` and
  `quic_clienthello_159_edge_a/b.hex` (Chrome 159.0.8154.113 and Edge
  159.0.4402.78, captured 2026-12-27), and the same three browsers over TCP as
  `tls_clienthello_158.hex`, `tls_clienthello_159_chrome_a/b/c.hex` and
  `tls_clienthello_159_edge_a/b.hex`. `ChromeQUIC` and `ChromeTLS` draw one of
  the library at random for every call, so successive sessions do not share
  one fixed skeleton.
- `chrome158_quic_initial_flight.hex` — the two datagrams of that connection's
  first flight as they were on the wire, one a line.
- `chrome158_quic_transport_params.hex` — the quic_transport_parameters of
  twelve connections, one a line: what the generator of them is checked
  against.

- `chrome158_tls_clienthellos.hex` — forty more of those, one a line, to
  three names and with each of the four lengths the browser's placeholder for
  Encrypted Client Hello takes. The template must give each of them back byte
  for byte when it is handed that hello's own values;
  `TestChrome158TLSTemplateReplaysCaptures` checks it. They are enough to say
  which bits are always the same: of those that are drawn none is, by chance.

Re-capture when the browser changes what it sends (its fingerprint shifts about
once a year):

    go build -o hellocap ./cmd/hellocap
    ./hellocap -out cap.jsonl -chrome <chrome> -profile <dir> -quic -names a.example
    ./hellocap -out tcp.jsonl -chrome <chrome> -profile <dir> -names a.example     (over TCP)
    ./hellocap -read cap.jsonl
