# The handshake, reviewed

This is the review material THREAT-MODEL.md asks for under "Custom
handshake": the tsubasa handshake written out formally, mapped against Noise,
with its security properties, its ML-KEM hybrid, and every weakness found in
the audit stated plainly with its place in the code.

What was audited, in full: `crypto/crypto.go` (1089 lines — PSK derivation,
handshake messages, session keys, data plane, replay window),
`crypto/hybrid.go` (397 lines — the one-round-trip hybrid handshake),
`link/pq.go` (the post-quantum exchange inside a session), and the handshake's
drivers: `relay/relay.go` (`handshakeOver`, `dialHandshake`), `relay/pq.go`
(`upgradeLink`), `relay/peers.go` (`keyring.accept`, the server's side). The
wire format this documents is PROTOCOL.md section 3 (handshake) and section 6
(post-quantum exchange); where the two disagree, the code wins and the
disagreement is noted.

## 1. What is on the wire

### 1.1 The plain handshake (two datagrams, one round trip)

```
PSK = Argon2id(password, salt="tsubasa-psk-v1\x00\x00", t=3, m=64 MiB, p=4) -> 32 bytes
                                                        (crypto.go:230-253)

C -> S  Handshake-Init:
        0x00000000            sid=0 marks an init        (crypto.go:19, 715)
        ephC[32]              X25519 public key, in the clear
        nonce[12]             random, per handshake      (crypto.go:705-708)
        GCM-Seal(key=K1, nonce, AAD=ephC,
                  pt = ts u64 | fields | padding)
        total length drawn per handshake from 128 to 280 (crypto.go:980-982)

S -> C  Handshake-Resp:
        ephS[32]              X25519 public key, in the clear
        nonce[12]             random, per handshake      (crypto.go:960-963)
        GCM-Seal(key=K2, nonce, AAD=ephS,
                  pt = ts u64 | sid u32 | fields | padding)

K1 = HKDF-Expand(SHA-256, PRK=PSK, info="tsubasa-handshake-v1|"+ephC)
K2 = HKDF-Expand(SHA-256, PRK=PSK, info="tsubasa-handshake-v1|"+ephC||ephS)
                                                        (crypto.go:284-295)
```

The handshake key binds the in-clear ephemeral key(s) into the HKDF info, so
no two handshakes ever seal under the same key and there is no static-key
nonce-reuse horizon (crypto.go:284-288). The PSK is the HKDF PRK directly —
no Extract step (see weakness W3).

`fields` is a TLV list — `type[1] | length[1] | value`, ended by a zero type,
which is the padding that follows (crypto.go:26-33, 189-218). Types: 1 =
versions (Init: lowest+highest; Resp: the chosen one, or both beside sid=0 on
a refusal), 2 = capability bits (8 bytes LE), 3 = path (hybrid handshakes for
a further path of a session), 4 = here (the answer to a come-back path).

### 1.2 Session keys

```
dh       = X25519(own ephemeral private, peer ephemeral public)
prk      = HKDF-Extract(SHA-256, salt=PSK, ikm=dh)      (crypto.go:645-650)
transcript = ephC || ephS || version                    (crypto.go:651-653)
key_c2s = HKDF-Expand(prk, "tsubasa key c2s v0|"+transcript)
key_s2c = HKDF-Expand(prk, "tsubasa key s2c v0|"+transcript)
                                                        (crypto.go:615-639)
```

The PSK is the Extract salt: an attacker who learns `dh` still cannot derive
the traffic keys without it (crypto.go:645-646). The version settled on is
the highest both ends speak (crypto.go:917-931); a session records
`caps = mine & peer` (crypto.go:644).

### 1.3 Data plane

Counter = `phase(bit 63) | path(bits 62-56) | number(bits 55-0)`
(crypto.go:320-338). The nonce is four zero bytes followed by the counter
(crypto.go:312-316), and each (phase, path) pair has its own replay window,
so a key never seals two packets under one nonce and slow paths are not
refused for being behind fast ones. With Cap312 on both ends the header
carries only the path byte and the number's last three bytes; the receiver
reconstructs the number as the one nearest the next expected that ends in
those bytes (`nearest`, crypto.go:356-368) — ambiguity would need millions of
consecutive losses, and the wrong candidate would not authenticate.

### 1.4 The hybrid handshake (one round trip, ML-KEM inside)

For a carrier whose first flight has room for an ML-KEM-768 key (the QUIC
look uses it, relay/look.go:32). Same two datagrams, but:

```
C -> S  ephC[32] | ML-KEM-768 encapsulation key ek[1184] | nonce[12] |
        GCM-Seal(K1h, nonce, AAD=ephC||ek, ts | fields | pad)
S -> C  ephS[32] | ML-KEM-768 ciphertext ct[1088] | nonce[12] |
        GCM-Seal(K2h, nonce, AAD=ephS||ct, ts | sid | fields | pad)

K1h = Expand(PSK, "tsubasa-hybrid-v1|init|"+ephC)
K2h = Expand(PSK, "tsubasa-hybrid-v1|reply|"+ephC||ephS)
                                                        (hybrid.go:64-70)
```

The session is the plain one over the X25519 secret, upgraded at once with
the ML-KEM secret, transcript = `"tsubasa-hybrid-v1|"||ek||ct`
(hybrid.go:76-93). The first keys are dropped outright — nothing is ever sent
under them, and a packet under them, forgeable by anyone who broke X25519 and
holds the password, does not open (hybrid.go:85-91).

### 1.5 The post-quantum exchange inside a session (CapPQ, two-step)

For a plain-handshake session whose ends both announced CapPQ. After the
handshake, and before any application data crosses (link/pq.go:18-34):

```
C -> S  the encapsulation key ek (1184 B), cut into 14 source symbols of
        89 B plus 8 repairs, each symbol in a datagram of handshake size,
        FEC-coded (link/pq.go:35-44, 56-98)
S -> C  the ciphertext ct (1088 B), the same way, 13 sources

prk2 = HKDF-Extract(SHA-256, salt=chain, ikm=shared)
h    = SHA-256(ek || ct)
key_* = HKDF-Expand(prk2, "tsubasa key * pq v1|"+h)
chain = Expand(prk, "tsubasa chain v1|"+transcript||caps)   (crypto.go:660-667)
Upgrade: crypto.go:594-613; transcript ek||ct: link/pq.go:298, 332
```

The chain key binds the handshake transcript **and the capability bits**, so
two ends that disagree about capabilities derive different chains
(crypto.go:660-667). The initiator drives: it resends symbols on a timer
(`pqWait` ≈ the measured round trip, `pqTimeout` 8 s, relay/pq.go:14-22) and
the responder answers with what is still missing. Phase bit 63 switches the
keys; counters restart at zero per (phase, path). Until the exchange
finishes, only KEM frames cross.

## 2. Mapping to Noise

The shape is WireGuard-like by declaration (crypto.go:10-17). Against
Noise_NK (`Noise_NK` = `-> e`, `... e, ee` collapsed since the responder has
no static, payload encrypted under `es`+`psk`):

| Noise_NK element        | tsubasa counterpart                                              |
|-------------------------|------------------------------------------------------------------|
| `-> e` (initiator eph)  | `ephC` in the clear, Init's first field (crypto.go:716)          |
| `... e` (responder eph) | `ephS` in the clear, Resp's first field (crypto.go:975)          |
| `psk` (static PSK mix)  | PSK is the HKDF PRK of the handshake AEAD keys **and** the Extract salt of the session key (crypto.go:290, 647) — mixed twice, not once |
| `es` DH                 | `X25519(ephC_priv, ephS_pub)` (crypto.go:767, 942)               |
| `ee`                    | none — both sides are ephemeral, so es IS the whole DH           |
| handshake payload enc   | Init/Resp payloads are sealed under per-handshake AEAD keys derived from PSK+ephemerals (crypto.go:699-719, 959-978); in Noise_NK the payload rides under `es`+psk instead |
| `se`/static auth        | none: there are no static keys; authentication is the PSK alone  |
| key schedule            | bespoke: Expand(psk, ephC) / Expand(psk, ephC‖ephS) for the handshake AEADs; Extract(psk, dh) + Expand for the session (crypto.go:289-295, 643-670) |
| key confirmation        | none explicit (see W2)                                           |
| transport messages      | none — the data plane is its own construction (sid + counter + AEAD, crypto.go:318-338) |

What Noise_NK would give that this does not: a `psk` mixed through the Noise
key schedule with its own hashing chain, and payload encryption under the
same schedule as the transport. What this gives that Noise_NK does not:
per-handshake AEAD keys bound to the ephemerals (no nonce-reuse horizon at
all, crypto.go:284-288), randomised datagram lengths (crypto.go:980-982),
and the ML-KEM upgrade as a separate bound phase (section 1.5) rather than
inside the Noise transcript.

## 3. Security properties

- **Mutual authentication: the PSK, both directions.** The Init authenticates
  the initiator (only the PSK holder can seal it, crypto.go:850-865); the Resp
  authenticates the responder the same way (crypto.go:731-738). There is no
  PKI and no static key: a MITM holding any accepted PSK — including a
  per-client key in a multi-key ring (crypto.go:792-799) — is a full MITM.
- **Forward secrecy: yes.** Ephemeral X25519 on both sides; the session keys
  rest on `dh` (crypto.go:647) plus the PSK. A CapPQ session's phase-1 keys
  additionally rest on the ML-KEM secret (crypto.go:594-613), so breaking
  X25519 and holding the password is not enough for them.
- **Replay, handshake:** responder refuses `|ts - now| > 120 s` and any ephC
  seen in the last 240 s (crypto.go:83, 875-908); the initiator applies the
  same skew check to the Resp (crypto.go:739-747; hybrid.go:224-231). An
  unauthenticated Init gets zero bytes back (crypto.go:863-865; PROTOCOL.md
  99-100). The server additionally rate-gates authentication failures
  (relay/peers.go:283-289).
- **Replay, data:** per-(phase, path) RFC 6479-style ring window, 8128
  counters, admitted only after the AEAD has verified, so forged counters
  cannot advance it (crypto.go:508-510, 562-574, 1010-1089). The window is
  wide because a real international path reordered echoes 190 packets deep
  (crypto.go:1012-1019).
- **Key confirmation: none explicit** (W2).
- **Capability binding: phase-0 keys do not bind caps** (W1); the PQ chain
  does (crypto.go:660-667), and the hybrid session forces CapPQ into both
  sides' sets (hybrid.go:77).
- **Nonce hygiene:** handshake nonces are random under a key that is fresh
  per handshake; data nonces are counter-derived under per-(phase, path)
  keys, so no key ever sees a repeated nonce (crypto.go:327-330).
- **Version negotiation:** highest version both speak, bound into the
  session-key transcript (crypto.go:917-931, 653); no common version yields
  a sid=0 refusal only the key holder can read (crypto.go:918-931).

## 4. Weaknesses and attack surface

**W1 — Phase-0 session keys do not bind the capabilities.** The transcript is
`ephC || ephS || version` only (crypto.go:651-654); caps enter just the PQ
chain (crypto.go:660-667). Caps ride in AEAD-authenticated fields, so a
MITM without the PSK cannot rewrite them, and behaviour is gated by
`Session.Has` on `mine & peer` (crypto.go:417-418) — but the key separation
itself is indifferent to caps: two ends that announce different caps still
derive identical phase-0 keys. A caps-downgrade by one end's own PSK holder,
or a build that announces and enforces different caps, is invisible to the
keys. Impact: low (the AEAD and `Has` cover the realistic cases); the fix —
caps into the phase-0 transcript — is a wire change needing a version bump.

**W2 — No explicit key confirmation, and the Resp is not bound to its Init
by time.** The initiator accepts any Resp that opens under a key binding
`ephC || ephS` with a fresh timestamp (crypto.go:722-772); nothing checks the
Resp against the Init that sent it beyond the ephemerals, and `handshakeOver`
deliberately accepts a late answer to any of its outstanding inits
(relay/relay.go:2669-2673) — a recorded (ephC, Resp) pair can complete a
connection within the 120 s window. Forging a Resp requires the PSK, and a
PSK holder can simply run the handshake, so the practical gain is nil; but
"the responder confirmed the initiator" rests entirely on the first data
packet authenticating under the session keys, which is implicit, not a
confirmation message. Noise's `e e ee` + payload would give an explicit one.

**W3 — The PSK is the HKDF Expand PRK directly for the handshake AEADs.**
`handshakeKey` runs Expand with the Argon2id output as PRK, no Extract
(crypto.go:289-295). The PSK is 32 bytes of Argon2id output — high-entropy by
construction — so Expand-only is sound (this is what a KDF's output is for),
but it is unusual: every other tsubasa KDF step Extracts first (crypto.go:602,
647). Documented here so a reviewer does not have to wonder.

**W4 — No authentication of `ephS` beyond the PSK.** The responder's
ephemeral is not signed by anything (there is no static key to sign with);
authentication is wholly the PSK (crypto.go:933-955). Noise_NK has the same
property; Noise_IK/XX would not. Consequence: server-key compromise in a
multi-key ring is full MITM for that client (relay/peers.go:281-308 at least
attributes the session to the key, which is the mitigation that exists).

**W5 — The responder's ephC-seen map is keyed by attacker-chosen input.**
Every authenticated Init inserts its ephC into `seen` (crypto.go:901-905);
pruning is opportunistic, on the next vet, of entries older than 240 s
(crypto.go:896-900). A PSK holder can drive unbounded insertion rate within
that window; memory is bounded by (auth rate × 240 s), and the server's gate
(relay/peers.go:283-289) charges the time each failed auth cost. Each Init
also costs one AES-GCM open per accepted PSK before the map is consulted
(crypto.go:850-862) — the gate is what keeps that from being a CPU drain.

**W6 — The session id is random, non-zero, 32-bit, and not otherwise
authenticated.** `randSessionID` (crypto.go:984-994); a data packet with the
wrong sid is rejected before any key material is touched (crypto.go:530-532).
Collision between two live sessions is a birthday problem over 2^32; nothing
in the audited code checks a new sid against live ones at install time. The
blast radius of a collision is a misrouted packet that then fails AEAD —
annoying, not breaking — but a reviewer should know it is unchecked.

**W7 — Clock skew over 120 s breaks handshakes outright.** Both sides check
the peer's timestamp against their own clock (crypto.go:745, 885). This is
by design (PROTOCOL.md 82-84) and the failure is loud (ErrStale), not silent.

**Audited, no change needed:** `parseFields` bounds every TLV against the
buffer end and rejects a run-past-end as malformed (crypto.go:200-218); the
hybrid `field`/`pathOf` readers do the same (hybrid.go:129-151); `vet`
requires exactly two version bytes on an Init (crypto.go:889); the initiator
rejects a chosen version outside the range it offered (crypto.go:759-761);
hybrid lengths are checked before any seal opens (hybrid.go:212-214,
290-292); nonces come from `crypto/rand` (crypto.go:706, 961; hybrid.go:183,
377); the only `math/rand` use is the handshake length draw, which is not
secret by declaration (crypto.go:980-982). The replay window admits only
after AEAD verification (crypto.go:508-510, 558-568). The direction labels
are present in every expansion (crypto.go:618-622). None of the SECURITY
NOTE's forbidden moves (crypto.go:15-17) is present in the code.

## 5. ML-KEM hybrid: boundaries and failure modes

- The KEM is Go's `crypto/mlkem`, ML-KEM-768 (FIPS 203), both in the hybrid
  one-round-trip form (hybrid.go:8, 34-35) and in the in-session two-step
  form (link/pq.go:18-44).
- **No CapPQ on either end → no upgrade at all**: the session stays on
  phase-0 keys and `upgradeLink` does nothing (relay/pq.go:42-44). The
  phase-0 keys then rest on X25519 + PSK alone — the quantum exposure
  PROTOCOL.md section 6 describes.
- **Hybrid decapsulation failure → ErrAuth**, the handshake dies, no session
  (hybrid.go:255-258). There is no fallback from hybrid to plain within one
  handshake: the carrier choice (hybrid or plain) is made before the first
  flight.
- **Two-step exchange failure → the session is given up and redialed** after
  `pqTimeout` (8 s, relay/pq.go:16, 60-67); application data is held with
  ErrNotReady until it finishes (link/pq.go:46-49). Loss during the exchange
  is absorbed by the FEC symbols and the initiator's resends (link/pq.go:25-30).
- The hybrid session drops phase-0 keys entirely (hybrid.go:85-91), so its
  exposure is exactly ML-KEM-768 + X25519 + PSK; the two-step session keeps
  phase-0 usable for the exchange itself (SealInitial, crypto.go:464-470) and
  only the caller decides what still opens under it (crypto.go:582-588).

## 6. Summary for the reviewer

The construction is small, the primitives are all standard-library, and the
choreography is defensive where it matters: per-handshake keys bound to the
ephemerals, PSK bound into both the handshake AEADs and the session Extract,
caps bound into the PQ chain, replay windows admitted only after
authentication, direction labels everywhere. The honest gaps are: bespoke
rather than a reviewed schedule (W1-W4), implicit key confirmation (W2), and
a 32-bit session id nothing checks for liveness collisions (W6). None of them
is a known break; all of them are the kind of thing a second pair of eyes on
the choreography is for — which is why this document exists.