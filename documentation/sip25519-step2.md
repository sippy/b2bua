# SIP25519 Step 2a — UAS wiring (b2bua, milestone M2, turn ST2a)

Status: **UAS side only** (milestone M2, ST2a). The UAC side
(`UA.py` / `SipRegistrationAgent` strategy dispatch) is ST2b. This step
wires the ST1 protocol core (X25519-HKDF-SHA256) into the B2BUA UAS
path per reviewed plan sections 5, 6, 7, 8, 9 and 16. It is NOT a
wire-interoperability sign-off (plan section 17 questions Q1/Q2/Q3/Q8
remain open).

## What is implemented (ST2a)

### 1. Exact wire octets (plan 8)
- New module `sippy/Security/Sip25519/wire.py`:
  `extract_wire_framing(wire_bytes)` frames the entity body out of the
  exact request octets with **byte-count Content-Length** and reports
  `(framing_ok, body_octets, trailing)`. Invalid framing (non-numeric or
  negative Content-Length, Content-Length larger than the octets
  present) is reported, never raised.
- `SipTransactionManager.handleIncoming` retains the **immutable
  received bytes** before the decode/parse boundary and exposes them on
  the request object: `req.wire_bytes`, `req.wire_body_octets`,
  `req.wire_framing_ok`, `req.wire_trailing`. `MsgBody.content` (decoded
  string, subject to `SipMsg.init_body` repair/truncation) is NOT used
  for the body hash.
- The body hash for `qop=auth-int` is computed over `req.wire_body_octets`
  (the octets as received on that leg), so later in-place body
  modifications (e.g. the `a=nated:yes` SDP edit in `b2bua.py
  recvEvent`) do not break auth-int.

### 2. Configuration (plan 6)
- New `[sip25519]` section via `MyConfigParser`, read by
  `sippy.Security.Sip25519.config.sip25519_uas_realms()`:
  per realm `mode = radius|local|mixed` (**default `radius` — classic
  behaviour unchanged**), `algos`, `keyfile` (M1 public trust keyfile),
  `serverkey` (realm X25519 server private key: exactly 32 raw octets,
  regular file, **permissions 0600 or stricter enforced at load, no key
  material in any error message or log**).
- Master form: `[sip25519] realm=<r1>[,<r2>,...]` with shared
  options; per-realm override form: `[sip25519.<realm>]`.
- `CallMap` builds, per configured realm, the registry, trust store,
  nonce codec/table, replay state, result cache and
  `Sip25519Authenticator` and publishes them on
  `global_config['_sip25519_realms']` (empty dict = off). Configuration
  errors are startup errors (`Sip25519ConfigError`).

### 3. UAS local verification (plan 5/9)
- Challenge: at the classic challenge-construction point
  (`CallMap.recvRequest`), a realm in `local` mode answers an
  Authorization-less INVITE immediately with 401 carrying **one
  WWW-Authenticate per configured sip25519 algorithm** (M1 header with
  `realm`, `nonce=nonce_ext`, `qop="auth,auth-int"`, `algorithm`,
  `server-pubkey`). A `mixed` realm adds the sip25519 challenge(s) to
  the classic 401 path.
- Verification: in `CallController.recvEvent`, an Authorization whose
  realm is a configured sip25519 realm and whose algorithm matches a
  configured algorithm is dispatched to ST1's
  `Sip25519Authenticator.verify` **before** the RADIUS dispatch, with:
  method from the request line, request-URI, the retained body/request
  octets, and the SIP transaction identity `branch|call-id|cseq`.
  - `accept` → the call continues with the trust identity
    (`CallController.username`), no RADIUS contact.
  - `challenge` → 401 with a fresh nonce (ST1 semantics: every
    verification failure challenges; the per-nonce attempt cap then
    forces a fresh nonce).
  - `reject` → 403 (structural rejections: missing transaction
    identity, qop-without-cnonce, concurrent replay race).
  - missing wire octets or invalid byte framing on an authenticated
    request → 400.
- Classic behaviour is preserved: `mode=radius` (default) and unconfigured
  realms never touch sip25519; classic Authorization headers in `mixed`
  realms still go to RADIUS with the classic argument shape; a `local`
  realm never contacts RADIUS.

### 4. Retransmissions (plan 7, ST1 P3-1)
- Identical request retransmissions are served by the
  `SipTransactionManager`'s **existing** response/retransmission cache
  (single path; no second dispatch) — verified by test.
- ST1 P3-1 fixed: a cached ACCEPT **must not survive trust revocation**.
  `Sip25519Authenticator.verify` now re-checks trust on every result-cache
  hit and drops the entry when trust no longer holds (the request then
  falls through to full verification and fails cleanly).
  `PublicTrustStore.remove_key(realm, pubkey)` supports revocation.

### 5. Event plumbing (additive only)
- `UasStateIdle.recvRequest` attaches the parsed request to the
  `CCEventTry` (`event.request`) so the call controller can reach the
  request line, request URI and retained octets. No classic-path
  behaviour change.

## What is deliberately NOT done in ST2a
- UAC side: `UA.py` `processChallenge`/`recvResponse` state machine,
  `SipRegistrationAgent` REGISTER dispatch, pre-challenge (R25519)
  support, the blanket `countHFs(auth_hfname) != 0` veto replacement
  (ST2b, plan 5 UAC).
- R25519-SCHNORR-SHA256 (milestone M3).
- 407 server mode (E12, not in this plan).
- Key lifetime/rotation machinery beyond dual-key trust entries (plan 11).
- `SipMsg`/`SipRequest` body-serialization changes (the retention point is
  the `handleIncoming` decode boundary, which is upstream of all body
  parsing/repair).

## Known pre-existing constraints (unchanged by ST2a)
- `SipTransactionManager.handleIncoming` decodes request bytes with
  strict UTF-8; octets that are **invalid UTF-8** crash the pre-existing
  decode path (and so cannot reach the parser at all). ST2a retains the
  original octets *before* that decode, so any decodable non-ASCII body
  (e.g. UTF-8 multi-byte) is hashed over its exact octets. Widening the
  transport to fully binary-safe handling is out of scope for ST2a and is
  noted for ST2b/M5.

## Known limitations (documented per FIX2 P3-d)
- **LF-only messages.** The wire framing (and the SIP parser) assumes the
  CRLF wire format: `extract_wire_framing` looks for a `\r\n\r\n` header
  terminator, so an LF-only (\n\n) message yields no framed body and is
  not a parseable SIP request to the stack in the first place. Such
  input never reaches sip25519 verification. This matches SIP (RFC 3261
  mandates CRLF); it is recorded so a reviewer does not mistake it for an
  auth-path defect.
- **Bounded TM-retransmit replay residual.** The pre-existing
  `SipTransactionManager` retransmission cache (`l1rcache`, keyed by
  request checksum) replays the stored response for a byte-identical
  retransmission for up to ~32 s (the `teD` transaction timer) without
  re-running sip25519 verification. The exposure is bounded: only
  byte-for-byte retransmissions of a request that was ALREADY processed
  on that transaction (an accepted request is only cached as ACCEPT via
  the result cache; challenges/rejects are stored responses, not
  verifications), and the window is the 32 s transaction lifetime. No
  change was made to the classic TM cache (out of scope); the residual is
  recorded here.
- The classic 401 challenge path in `b2bua.py` sets `event.extra_header`
  (singular), which the live event mechanism does not pick up
  (`getExtraHeaders` uses `extra_headers`/`challenges`); ST2a adds
  `event.challenges` for the mixed-realm 401 and does not modify the
  classic path.

## Tests
`tests/test_sip25519_wire.py` (9 unit tests: framing edge cases,
non-ASCII octets, malformed Content-Length) and
`tests/test_sip25519_uas.py` (14 integration tests that build real SIP
INVITE wire octets and drive the full stack over real UDP:
challenge→accept with and without username, 403 reject, 401 fresh-nonce
failure, mixed-mode routing (classic→RADIUS, sip25519→local),
mode=radius regression, auth-int over non-ASCII octets, invalid
framing→400, NAT `a=nated:yes` edit vs auth-int, TM retransmission cache
single-dispatch, P3-1 revocation, wire-octet retention at the boundary,
config/permissions). Full suite: 242 tests, 4 errors — all 4 are the
pre-existing `rtpsynth` import errors (identical in the untouched
original checkout); 226 `test_sip25519*.py` tests pass.
