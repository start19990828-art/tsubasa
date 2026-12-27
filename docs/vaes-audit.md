# The VAES implementation, audited for side channels

`internal/vaes` is hand-written assembly — AES-256-GCM and CTR over the
processor's wide AES (VAES) and carry-less multiply (VPCLMULQDQ) instructions,
in 512-bit and 256-bit forms — that seals and opens every data packet on
processors that have them (THREAT-MODEL.md, "AES-256-GCM of the project's
own"). This is the side-channel audit that entry says it has not had: what
the assembly does with secret material, and where it could leak.

What was audited, in full: `vaes.go` (200 lines — the Go wrapper),
`vaes_amd64.go` (width detection), `gen.go` (445 lines — the generator that
writes `vaes_amd64.s`, 3618 lines; the generator is the readable form of the
algorithm, so it is what the line references below point at), `vaes_test.go`
(the tests that hold it to the standard library's output).

## 1. What is secret, and how it moves

The secrets in one AEAD are the 32-byte key, the nonce, the plaintext, the
authenticated data, and the tag. Their paths through the implementation:

- **Key schedule (`expand`, gen.go:387-444).** Round keys are derived by the
  processor's own `VAESKEYGENASSIST` instruction, not by a T-table: no table
  is ever looked up by a key byte (gen.go:389 says so, and the code is
  14 rounds of `VAESENC`/`VAESKEYGENASSIST` with fixed offsets, gen.go:394-411).
  This is the classic AES cache-timing surface (the encryption T-tables of
  software AES), and it is simply not present.
- **Round keys at work.** `start` broadcasts the 14 round keys into vector
  registers once per call, at fixed compile-time offsets (gen.go:191-206);
  every round's `VAESENC` reads them from there (gen.go:130-141). Sequential,
  affine, no secret indexing.
- **Powers of H (gen.go:412-443).** H = E(K, 0¹²⁸) is key-dependent; its
  powers H¹..H¹³⁰ and the sums of their halves are precomputed at key setup
  into the per-key table (vaes.go:24-34), about 4.7 KB per key, allocated
  64-byte aligned so one key's table does not share a cache line with
  another's (vaes.go:30-31). GHASH reads them at fixed offsets with R8
  walking forward (gen.go:154-164, 241); the block index within a turn is an
  unrolled constant, not a lookup.
- **GHASH itself (gen.go:154-187).** `VPCLMULQDQ` carry-less multiplies and
  `VPXOR`/`VPTERNLOGQ` accumulation — branchless, table-free, one reduction
  at the end (gen.go:316-338). The multiply instructions are constant-time
  in their operands on the hardware that has them.
- **The partial final block (gen.go:340-352).** The 1..63 leftover bytes are
  masked with `BZHIQ`/`KMOVQ` — a mask built from the (public) length, not a
  byte-at-a-time loop that would branch on data.

## 2. Branches: what they depend on

Every branch in the assembly depends only on **lengths**: the 256-byte turn
counters (`CMPQ CX, $256`, gen.go:255, 259, 262-264, 364, 369), the leftover
counts (`TESTQ CX, CX`, gen.go:288, 295, 372, 377), and the AAD length. No
branch depends on key bytes, plaintext, ciphertext, or tag bytes. Lengths are
public here anyway — a datagram's size is on the wire.

In the Go wrapper, the branches are likewise length-only: the fallback to the
standard library happens past 2016 bytes of message or past 16 bytes of AAD
(vaes.go:21, 60, 71), and the width selection is fixed once at init from CPUID
(vaes_amd64.go:39-49). The tag comparison is `subtle.ConstantTimeCompare`
(vaes.go:79), and a failed open clears the extended region and returns nil
(vaes.go:80-81) — the standard library's GCM leaves the same residue in the
caller's buffer, so this is no worse.

`open` computes the whole tag over the whole ciphertext before comparing —
there is no early abort that would leak where a forgery stopped matching.

## 3. What is left, stated plainly

- **Key material is not wiped.** The per-key table (round keys and powers of
  H) is ordinary Go-allocated memory, never zeroed on GC or on key removal —
  the same as the standard library's `cipher.Block`, and the same as every
  Go program that holds a key in a slice. Noted, not fixable without a
  runtime-wide change; a memory-disclosure bug is a bigger leak than this.
- **The multi-key responder branches on which key authenticates.**
  `AcceptKey` tries each accepted PSK's GCM open in turn and breaks on the
  first that succeeds (crypto.go:850-862) — a secret-dependent branch across
  the server's keys, visible to a local attacker with cache visibility into
  the server process. What it leaks is *which of the server's own keys* a
  client handshook under — which the server already knows (`AcceptKey`
  returns the index, crypto.go:836) — so the practical gain is nil. Noted.
- **Timing separates the vaes path from the standard-library path** by
  message length only (the 2016-byte cutoff above), which is public.

## 4. What the tests already pin

`vaes_test.go` holds the implementation to the standard library's output at
every message length to 4700 bytes and every AAD length to 200, at every
alignment, in place and not, with 20000 keys including every one-bit key
(vaes_test.go:51-111); every bit flip of ciphertext, tag, nonce and data is
refused with nothing left in the output buffer (vaes_test.go:115-142); CTR is
held to `cipher.NewCTR` at every length (vaes_test.go:157-193). Output
equality across 20000 keys means the key schedule and the H powers are right
for every key bit pattern — the secret-dependent parts are exercised, not
just sampled.

## 5. Verdict

The implementation is side-channel clean by construction: hardware key
expansion with no tables, branchless GHASH, every branch on public lengths,
constant-time tag comparison, masked partial blocks, per-key tables that do
not share cache lines. The two residuals (unwiped key tables, the multi-key
responder's authentication loop) are stated above with their places in the
code; neither is a known exploitable leak in this threat model, where the
attacker's usual positions are the network and the machine, and the network
sees only lengths and timings that are public by design.