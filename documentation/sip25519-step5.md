# sip25519 Step 5 — X25519-HMAC-SHA256 live integration (M3 ST2)

This step turns the accepted M2 infrastructure (auth_flow, nonce MAC,
replay, result cache, UAC adapter, UAS config) into a **live, opt-in**
X25519-HMAC-SHA256 (draft section 8) deployment path for both INVITE and
production REGISTER.  No new crypto design: the section-8 core is the
accepted M3 ST1 `x25519_hmac_algs` module, and this step only selects and
wires it.

## Supported scope (precise)

| Path | HMAC support |
|---|---|
| INVITE (B2BUA UAS local/mixed realm) | **Yes**, per configured algorithm |
| Production REGISTER (IoTUAS UAC) | **Yes**, per configured algorithms |
| UAS challenge | One `WWW-Authenticate` per configured algorithm |
| qop | `auth` and `auth-int` (body-bound for auth-int) |
| username | present and absent (draft 6 zero-length) |
| Replay / retransmission | plan-7 5-tuple high-water nc (monotonic default, single-use option), result-cache retransmission, per-nonce failure cap, revocation pop — all shared with the HKDF path (state is never shared *across* algorithms: one authenticator, nonce table, MAC key, replay and cache per algorithm) |

**Not supported (explicitly out of scope):** Ristretto point
compression, pre-challenge Authorization (draft 9.1), key rotation
beyond the existing dual-key trust entries (plan 11), and the draft's
decimal binary-transport algorithm family R25519 (SCHNORR).  The pinned
draft (efccf8c) defines exactly three algorithm tokens:
X25519-HKDF-SHA256 (accepted, M2), X25519-HMAC-SHA256 (this step) and
R25519-SCHNORR-SHA256 (not implemented here).  The unimplemented tokens
remain `unimplemented` in every registry; nothing in this step claims
all draft algorithms are complete.

**Q1 status:** the transcript field names follow the draft formula
identifiers (the plan's default (a)); this is a *proposed* convention,
not an externally interop-signed protocol.  It does not block this
implementation; a pinning change is a two-table edit (see ST1 report).

## Runnable HMAC configuration

All snippets below are runnable verbatim (full-line `;` comments only —
`MyConfigParser`/`RawConfigParser` has no inline-comment support, an
inline `;` becomes part of the value).  They are tested by
`tests/test_sip25519_hmac_integration.py::TestStep5DocSnippets`, which
extracts them from this file, replaces only the `/etc/sip25519/` paths
with temporary 0600 keys, and loads them through the actual file path
(`MyConfigParser.read` -> helpers/`CallMap`).

### UAS (B2BUA) — master form (shared `[sip25519]` section)

```ini
; One or more realms sharing mode/algos/keys (comma or space separated
; realm list).  The master [sip25519] section is validated by
; MyConfigParser.read() against the shared option table (serverkey,
; keyfile, algos, mode, realm and the UAC options are all accepted).
[sip25519]
mode = local
realm = sip.example.com
; algos: space/comma-separated list.  Absent => the accepted HKDF default.
algos = X25519-HKDF-SHA256 X25519-HMAC-SHA256
keyfile = /etc/sip25519/trust.key
; serverkey: 0600 regular file, exactly 32 raw octets (never logged).
serverkey = /etc/sip25519/server.key
```

### UAS (B2BUA) — per-realm form (`[sip25519.<realm>]` sections)

```ini
; Per-realm sections carry the same options and do not require a master
; [sip25519] section.  They are not validated by MyConfigParser.read()
; (only the master section is in the option table); configuration errors
; still fail closed at startup via Sip25519ConfigError.
[sip25519.sip.example.com]
mode = local
; algos: space/comma-separated list.  Absent => the accepted HKDF default.
algos = X25519-HKDF-SHA256 X25519-HMAC-SHA256
keyfile = /etc/sip25519/trust.key
; serverkey: 0600 regular file, exactly 32 raw octets (never logged).
serverkey = /etc/sip25519/server.key
```

- `algos` absent/empty => exactly the accepted HKDF default (classic /
  HKDF behavior unchanged).  `algos = X25519-HMAC-SHA256` alone => a
  realm that challenges and verifies ONLY with section-8 HMAC.
- Any other token => startup failure (`Sip25519ConfigError`, secret-free).
- One `Sip25519Authenticator` is built per configured algorithm, each
  with its own fresh registry (only that algorithm implemented), its own
  fresh random nonce-MAC key (never the X25519 server secret, never
  shared with the other algorithms), its own nonce table / replay state /
  result cache.  The first authenticator remains the `authenticator`
  entry for the existing single-challenge code paths; the
  `authenticators` tuple drives the one-challenge-per-algorithm 401 and
  the per-algorithm verify dispatch.
- The UAS verify entry (`Sip25519Authenticator.verify`) now runs the
  **validated, algorithm-selected strategy** (`strategy.verify`) instead
  of the hardcoded HKDF computation.  The order of operations is
  unchanged: structural validation -> trust before crypto ->
  realm/uri/qop/nonce binding -> replay preliminary check -> crypto
  verify (constant-time) -> atomic commit.  An unknown or unimplemented
  strategy never yields an ACCEPT; token substitution cannot use a
  different formula (both strategies defensively reject a claimed
  algorithm mismatch).

### UAC (client, e.g. pel_collect / IoTUAS) — opt-in HMAC

```ini
[sip25519]
; clientkey: 0600 regular file, exactly 32 raw octets (never logged).
clientkey = /etc/sip25519/client.key
; peerkeyfile: peer pins (peer= keyid= algo= pubkey=), one per line.
peerkeyfile = /etc/sip25519/peers.keys
; optional username to sign with (absent => username-less responses).
username = alice
; algos: absent => the default HKDF registry.
algos = X25519-HMAC-SHA256
```

- `algos` absent => the accepted HKDF default registry (ST3 behavior
  unchanged).  `algos` selects the client's strategy registry
  deterministically: HMAC alone, HKDF alone, or both (a fresh frozen
  registry; the process-wide default registry is never mutated — HMAC is
  never enabled by import alone).
- Algorithm selection on a multi-challenge 401/407 is the existing
  deterministic rule: the UAC answers the first challenge its registry
  can answer (challenge order = configured `algos` order on the server
  side).  A route that requires sip25519 never downgrades to classic
  Digest when no challenge can be answered.

### Public trust / peer-pin algorithm association

The two keyfile formats have DIFFERENT algorithm handling — do not mix
them up:

- **UAS trust keyfile** (server-side, `keyfile=`): entries are
  `keyid= algo= pubkey= identity=`.  The `algo` token must be a
  registered token: `TrustEntry.__init__` validates it via
  `is_registered`, so an unregistered token fails the startup config
  parse (fail closed).
- **UAC peer-pin keyfile** (client-side, `peerkeyfile=`): the parser
  requires only `peer`, `keyid` and `pubkey`; any other field on the
  line (including an optional `algo=`) is **parsed but NOT validated
  and ignored** — there is no per-pin algorithm restriction.  The pin
  binds (peer, keyid) -> server pubkey only.  The *algorithm*
  association comes from the challenge/Authorization the UAC answers,
  and the client's configured `algos` (not the pins) controls which
  strategies its registry can answer.  One pinned key can therefore
  serve both algorithms of a realm (the nonce MAC and the 5-tuple
  replay state are per-algorithm on the UAS, so proof verification is
  never shared across algorithm formulas).

### Challenge / selection order

- The server's 401 carries one `WWW-Authenticate` per configured
  algorithm, in the **configured `algos` order** (the order of the
  `authenticators` tuple — not any registry iteration order).
- The UAC answers the **first challenge its registry can answer** (the
  UA first-answerable loop).  The client-side registry registration
  order is fixed and consistent (HKDF registered before HMAC); it
  creates no local algorithm preference, because selection is driven
  by the server's challenge order and the client's registry contents.

## Security invariants preserved / added

- **Trust before crypto** unchanged (UAS: realm/key; UAC: peer-pin,
  before any secret operation; untrusted challenge key ABORTS).
- **Nonce algorithm binding**: a nonce issued under one algorithm cannot
  authenticate under another (`live.algorithm != self.algorithm` ->
  challenge); the MAC key is separate from the X25519 server secret and
  separate per algorithm.
- **Replay / retransmission / cache** invariants (plan 7, P0/P2/P3 fixes)
  are shared and re-verified with the HMAC strategy, including
  cross-algorithm substitution negatives.
- **No silent classic fallback**: a sip25519-required route with an
  unanswerable challenge set fails closed.
- **Defaults preserved**: no `[sip25519]` config => classic unchanged;
  HKDF-only configs/outputs byte-identical to the accepted M2 behavior;
  the M1 frozen default registry and the accepted HKDF default registry
  are unmodified (HMAC is `unimplemented` in both until a caller
  explicitly builds a registry with it).

## Verification (this step)

- Focused: `tests/test_sip25519_hmac_integration.py` (17 tests): real
  UDP full-stack INVITE (username present/absent, auth/auth-int,
  non-ASCII exact wire body), mixed both-token challenge (one per
  algorithm, deterministic order, per-registry UAC selection),
  cross-algorithm substitution (full-stack both directions + library
  level), production REGISTER 401/407 through the IoTUAS init path,
  wrong-pin no-downgrade, retransmission-accepted-once / replay /
  decreased-nc / expired / tampered-nonce / cross-algorithm nonce
  substitution, `make_hmac_registry` freeze edges (incl. the
  already-tokenized extensible branch), defensive exact-algorithm
  strategy checks, UAC `algos` config (file + parser + fail-closed),
  CallMap per-algorithm authenticators with separate MAC keys.
- SIP25519 subset: `python -B -m unittest discover -s tests -p
  "test_sip25519*.py"` (Ran 296, OK).  Full suite: Ran 312, only the 4
  known rtpsynth loader errors (pre-existing, baseline-identical).
