# SIP25519 Step 1 — Foundations (b2bua)

Status: **foundations + provisional protocol core** (milestone M1 of the
reviewed implementation plan; M2/ST1 provisional X25519-HKDF-SHA256 core
added). No protocol execution is wired into the SIP flows, no live
auth-flow integration, no new runtime dependencies at foundation import
time. This step must not be read as wire-interoperable or as a security
review.

**M2/ST1 status (provisional, not signed off):**

- `x25519_algs.py`, `nonce_ext.py` and `auth_flow.py` are **library-level
  only**: nothing in `UA.py`, `b2bua.py` or `SipRegistrationAgent` calls
  them yet. They are not reachable from any SIP flow.
- **Q1 is PROVISIONAL**: the transcript label/field-name table
  (`x25519_algs.PROTOCOL_TEXTS`) is a working convention pinned by tests,
  not a frozen wire convention. Until Q1–Q3/Q8 are resolved and an
  independent implementation agrees, this code is **not interoperable and
  interop is NOT signed off**.
- The nonce codec, replay policy, result-cache binding and attempt
  accounting are ST1 designs, not frozen protocol behavior.
- **py-eddsa is the old uncorrected source**: the implementation plan's
  milestone table describes a fixed `rfc7748-x25519-fix` branch, but the
  checked-out `src/py-eddsa` tree is still `master` @ ca2615b (no
  ristretto/scalar C, no RFC 7748 clamping fix). ST1's X25519 uses the
  installed `eddsa` wheel (verified against pinned RFC 7748 vectors) plus a
  test-only from-scratch reference; it does **not** depend on
  `src/py-eddsa` and must not be read as evidence that the py-eddsa lane
  is complete.

## What is implemented (step 1)

New package `sippy/Security/Sip25519/`:

- **`transcript.py`** — byte-exact `Transcript(label, fields)` framing per the
  draft section 5: `label\n` then, per field, `name:LEN:value\n` (decimal
  length, no leading zeroes, final LF included). `encode_string_field` and
  `body_hash` (qop=auth -> zero-length; qop=auth-int -> raw SHA-256 of the
  exact entity-body octets).
- **`hkdf.py`** — HKDF-SHA256 (RFC 5869) over stdlib `hmac`/`hashlib`;
  RFC 5869 Appendix A.1–A.3 (SHA-256) and A.4 (SHA-1) vectors pinned from
  the authoritative text in the tests.
- **`digest_ext.py`** — strict extension-parameter handling: canonical
  unpadded base64url (alphabet, no padding, no unused pad bits), length
  validation (pubkey 32 octets, server-response 64 octets, client-challenge
  16–64 octets), quoted-string escaping/unescaping (RFC 3261 `\"` / `\\`),
  duplicate-parameter rejection, pre-challenge shape detection (draft 9.1 /
  erratum E4), and structural (pre-crypto) validation of challenge and
  response formats. Works across all four Digest header classes
  (`SipWWWAuthenticate`, `SipAuthorization`, and the two proxy subclasses).
- **`registry.py`** — independent auth-strategy registry, separate from the
  classic `_HASH_FUNC` registry (erratum E11). Strategy objects follow the
  reviewed-plan shape `{challenge_fields, response_gen, verify,
  nonce_version}` (`nonce_version` is `None` in step 1 — no nonce convention
  is fabricated). The three draft tokens are registered as `unimplemented`;
  registering a token does not make it usable, and no placeholder claims
  verification capability. Mutation contract: the master registry is frozen
  at the structural level (no public register/remove); `strategy_registry()`
  returns independent frozen snapshots holding per-entry copies of the
  strategy objects (same class — subclass strategies are preserved — with an
  independent attribute namespace), so no change made through one snapshot
  is visible in the master, other snapshots, or fresh calls; strategy
  attributes are read-only by convention (`status` is the authoritative
  usability flag). Fresh `AuthStrategyRegistry()` instances are intentionally
  extensible until `.freeze()`. Strategy names must be RFC 3261 section 25.1
  tokens (alphanum plus `` - . ! % * _ + ` ' ~``); exact match, no aliases.
- **`trust.py`** — scoped public-key trust (UAS): username-present exact
  `(realm, username)` key match; username-absent `(realm, client-pubkey)`
  identification; realm isolation; peer pins (UAC, draft 4.1); public trust
  keyfile parsing; private-credential *references* (no key material held);
  secret-safe repr and error messages (no key bytes leak).
- **`config.py`** — opt-in configuration plumbing. Default `mode = radius`
  keeps classic Digest/RADIUS behavior unchanged.

M2/ST1 provisional protocol core (library-level, not wired):

- **`x25519_algs.py`** — X25519-HKDF-SHA256 response core per draft
  sections 4/5/7: `compute_z` (eddsa-wheel X25519 with RFC 7748 clamping;
  all-zero Z is a MUST-reject error, draft 7.3), `compute_key` (HKDF with
  draft-5 transcript salt/info), `compute_response` / `verify_response`
  (constant-time response comparison), `X25519HkdfSha256Strategy` +
  registry helpers. **Provisional Q1 label/field table** (see status above);
  test-verified against pinned RFC 7748 §6.1 vectors and an independent
  from-scratch reference.
- **`nonce_ext.py`** — authenticated HMAC-SHA256 nonce codec (no
  encryption): version, issued-time, 128-bit nonce ID, algorithm token,
  full realm hash and full server-public-key hash in a domain-separated MAC;
  constant-time MAC check, bounded parsing, injectable clock/TTL. Bounded
  `LiveNonceTable` with expiry and whole-entry capacity eviction whose hook
  purges the nonce's replay state (deletion can never make a used nonce
  fresh: evicted nonces are unknown and rejected first).
- **`auth_flow.py`** — UAS entry `sip25519_auth` (`Sip25519Authenticator.
  verify`) with the reviewed order of operations: mandatory transaction
  identity (SIP transaction id + complete request octets — reject when
  missing/empty, no defaults) → structural → **trust before any crypto** →
  realm/algorithm/qop/uri binding → authenticated nonce (MAC + live +
  expiry + binding) → preliminary nc check → crypto → **atomic** commit of
  replay high-water + result (lockless: the flow runs synchronously and
  non-reentrantly on the single SIP event loop, so the check → verify →
  commit sequence is atomic by event-loop ordering alone). `ReplayState`
  (5-tuple key, monotonic and single-use policies; failed proofs never
  advance nc), `TransactionResultCache` (retransmission results bound to
  tx id + full request bytes + the exact Authorization fingerprint:
  client-pubkey, response, nonce, nc — a hit is only possible for a
  byte-for-byte retransmission of an accepted request), per-nonce attempt
  cap (a nonce that fails `max_attempts` times is invalidated and a fresh
  challenge is forced; failures are never attributed to the public client
  key, no global counter, no global reset), the challenge builder
  (M1 `SipWWWAuthenticate` + `server-pubkey` extension, nonce bound to the
  published server public key) and the UAC builder (per-nonce nc counter,
  qop selection, server-pubkey trust checked before the first secret
  operation; untrusted challenge key ABORTS — no fallback to classic
  Digest).

  **Limitations (ST1):** library-level over parsed M1 header objects +
  request facts; exact wire-body octets and SIP transaction identity
  extraction, secret/keyfile wiring for the UAS server secret and MAC key,
  and all SIP-flow integration are the next step. The provisional Q1
  table, nonce format and qop policy are not frozen.

`MyConfigParser` gained a non-default `[sip25519]` section
(`mode`/`realm`/`keyfile`/`peerkeyfile`) with per-section validation; classic
options and behavior are untouched.

## Keyfile formats

Public trust keyfile (one entry per line, `#` comments allowed):

    keyid=<64 hex> algo=<token> pubkey=<b64url 32 octets> identity=<token>

`keyid` must equal `SHA-256(pubkey)` in lowercase hex; `algo` must be a
registered sip25519 token; duplicates are rejected.

Server peer-pin keyfile (UAC side):

    peer=<realm-or-host> keyid=<64 hex> pubkey=<b64url 32 octets>

## What is deliberately NOT implemented (later milestones)

- No protocol execution wired to SIP: `UA.processChallenge`,
  `SipRegistrationAgent`, the B2BUA UAS dispatch (b2bua.py) are unchanged.
  The M2/ST1 protocol core exists only as testable library code.
- No raw-body transport integration (wire-byte retention for auth-int is
  required before sign-off — see reviewed plan section 8).
- No Ristretto primitives (py-eddsa lane, milestone M0; `src/py-eddsa` is
  still the old uncorrected master @ ca2615b — see status above).
- No new runtime dependencies: the foundation package imports only stdlib
  and existing sippy modules; `eddsa` is imported lazily by the M2/ST1
  protocol core (X25519) and is not imported at foundation import time.

## Interoperability status

NOT interoperable. The following conventions are unresolved and must be
frozen before any crypto milestone (reviewed plan section 14/17):

- **Q1** — transcript field names for derived identifiers (K, HA1, HA2, Z,
  T_uac, T_srv_chal, R_s, R_c, method, digest-uri, body-hash).
- **Q2** — SHA-256-output interpretation before `mod L` (proposed:
  little-endian).
- **Q3** — `qop-list` encoding in the server-challenge transcript (proposed:
  raw challenge qop list string).
- **Q8** — required-server-proof signaling (proposed: local policy only).

`transcript.py` therefore takes **bytes** as the canonical field value.
`encode_string_field` uses UTF-8 for non-ASCII string values as a documented
working assumption only; it is not a frozen wire convention. The draft's
section 13 examples are syntactic fixtures only (their value lengths
contradict the normative definitions) and are used in tests strictly as
parse/serialize fixtures, never as crypto vectors.

## Tests

    python3 -m unittest tests.test_sip25519_transcript \
      tests.test_sip25519_hkdf tests.test_sip25519_digest_ext \
      tests.test_sip25519_trust tests.test_sip25519_registry \
      tests.test_sip25519_config tests.test_sip25519_x25519 \
      tests.test_sip25519_nonce_auth

Classic regressions (existing behavior must be preserved):

    python3 -m unittest tests.test_HashOracle tests.test_B2BRoute \
      tests.test_B2BTransforms
    python3 -m sippy.MyConfigParser   # module self-test
