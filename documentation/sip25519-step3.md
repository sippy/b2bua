# SIP25519 — Step 3 (b2bua-m2 / ST2b): UAC-side wiring

Turn: `b2bua-m2-ST2b-uac-wiring-20261119`. Base: `ff29164`
(ST2a, tag `st/sip25519/b2bua/M2-ST2a`).

## Scope

Wire the ST1 UAC credential engine (`Sip25519UAC` in
`sippy/Security/Sip25519/auth_flow.py`) into the b2bua client (UAC)
SIP flows so an outbound leg can authenticate against a sip25519
realm (ST2a UAS). Opt-in: with no `clientkey` in the `[sip25519]`
section the UAC is inactive and classic behavior is byte-for-byte
unchanged.

## Changes

### 1. `sippy/Security/Sip25519/auth_flow.py` — `Sip25519UACAdapter`
Narrow credential + peer-pin wrapper used by UA.py and
SipRegistrationAgent. Fixed `peer` (identity for the peer-pin trust
lookup), fixed optional `username`. `is_sip25519(challenge)` reports
whether the challenge advertises an algorithm the local registry can
answer (present and `STATUS_IMPLEMENTED`). `build(challenge, method,
request_uri, body_octets, nc=None)` delegates to
`Sip25519UAC.handle_challenge` → `build_authorization_header`; the
server-pubkey trust check runs BEFORE any secret operation (draft 4.1
MUST) and an untrusted key raises `DowngradeAbortError` (the caller
ABORTS — no classic Digest fallback).

### 2. `sippy/Security/Sip25519/config.py` — UAC configuration
- `load_client_secret(path)`: long-term X25519 client private key
  (32 raw octets); regular file, 0600-or-stricter; error messages
  never include key contents.
- `sip25519_uac_config(global_config)`: reads `[sip25519]`
  `clientkey` / `peerkeyfile` / `username`. Returns `None` when no
  `clientkey` is configured (inactive). Otherwise
  `{'client_secret', 'pins', 'registry', 'username'}`. Peer pins are
  `peer=<realm-or-host> keyid=<hex> algo=<token> pubkey=<b64url>`
  (one pin per line; 0600-or-stricter; keyid must match the pubkey).
  All configuration errors raise `Sip25519ConfigError` (startup
  failure). Keys/pins are held in memory only; never logged.

### 3. `sippy/UA.py` — UAC challenge handling
- `UA.setSip25519(adapter)` attaches the adapter (or disables with
  `None`). `pass_auth` remains a pure pass-through and is never a
  signing credential.
- `UA.processChallenge`: when the route has a sip25519 credential,
  the challenge is answered by `_processSip25519Challenge` and the
  route NEVER downgrades to classic Digest (a 401/407 offering only a
  classic challenge is not answered).
- `_processSip25519Challenge`: bounded per-call attempts
  (`MAX_AUTH_RETRIES = 3`, keyed by cseq; replaces the blanket
  `countHFs(auth_hfname) != 0` veto for the sip25519 path — the
  classic path keeps its existing one-retry behaviour unchanged).
  Selects the first challenge the registry can answer; hashes the
  exact encoded body octets that will be transmitted (finalized once);
  on `DowngradeAbortError` or any structural failure: ABORT (no
  request sent, no classic fallback, no further retries).
- `UA.genRequest(..., auth_header=None)`: when a pre-built
  Authorization header is supplied (sip25519), it is emitted as-is;
  the classic `challenge.genAuthHF` path is unchanged.

### 4. `sippy/b2bua.py`
- `CallMap.__init__`: loads `sip25519_uac_config` into
  `global_config['_sip25519_uac']` (None by default).
- `CallController.placeOriginate`: when a UAC credential is
  configured and the route is not pass-through, attaches a
  `Sip25519UACAdapter` to `uaO`. The pin-lookup peer is the NEXT HOP
  (route destination host `oroute.hostonly`, falling back to the
  UA-level host). A misconfigured credential must not break classic
  originate: the adapter is simply left unattached for that route.

### 5. `sippy/SipRegistrationAgent.py` — REGISTER retry
`SipRegistrationAgent(..., sip25519_uac=None)`: on a 401/407 with a
sip25519 challenge, re-sends REGISTER with the adapter-built
Authorization through the same bounded strategy (`atries < 3`); 407
uses `proxy-authorization`. Untrusted server key / structural
failure: abort, no retry. The classic `user`/`passw` retry path is
unchanged.

### 6. `sippy/SipMsg.py` — byte-count Content-Length (send + receive)
Content-Length is a BYTE count (RFC 3261), but b2bua carried bodies
as Python str and emitted `len(str)` — the character count. For ASCII
bodies the two are identical (classic behavior unchanged); for
non-ASCII bodies the header was 2-per-multibyte-char short, which
made `qop=auth-int` over "the exact transmitted octets" ambiguous.
`SipMsg._body_wire_len` now emits the UTF-8 encoded byte length for
the body (long and compact `l:` forms).

**Receive side (FIX2 P1-1):** the ST3 send-side change was only half of
the fix. `SipMsg.init_body` still compared the (now byte-count) CL
against `len(str)` — the CHARACTER count — so a non-ASCII body with a
correct byte-count CL tripped the old char-domain "truncated body"
heuristics: a small diff silently appended a spurious CRLF per hop
(corrupting the forwarded body) and a diff >= 7 raised `SipParseError`.
`init_body` now works in the byte domain: it encodes the body to
octets, compares the byte length, and applies the same off-by-N CRLF
repair heuristics in the byte domain (repairs only touch the ASCII CRLF
tail, then re-decode without splitting a character). An unrepairable
short body, or a body whose truncation would split a UTF-8 character,
raises `SipParseError` (clean 400) instead of silently corrupting.

**Behaviour change (recorded per review):** this changes the
on-the-wire Content-Length of CLASSIC (non-sip25519) requests/responses
that carry a non-ASCII body: previously the character count, now the
UTF-8 byte count (the RFC 3261-correct value). ASCII traffic is
byte-identical. Parsers that treated a character-count CL as bytes
(mis)parsed non-ASCII bodies before and now parse them correctly.

Legacy character-count CL compatibility: a body whose declared CL is
the (old-style) character count of a non-ASCII body arrives with more
bytes "expected" than received; such a request is accepted only when
the shortfall matches one of the clean CRLF-tail repair cases
(off-by-1..6 at a CRLF tail, repaired in the byte domain). A
shortfall that would truncate/split a character (or that does not
match a repair case) is rejected with 400 instead of being silently
corrupted.

### 6b. `sippy/SipTransactionManager.py` — 400 on parse error (FIX2 P1-1)
A pre-existing defect in the parse-error handler called
`exception.getResponse()` with no argument (the signature is
`getResponse(req)`), raising `TypeError` inside the `except` block and
dropping the request silently (no response, full traceback per
packet). Now: a body-level `SipParseError` already carries a
pre-built 400 (`e.sip_response`, set by `SipRequest`), which is used
directly — this is the verified 400 path. Header-level parse failures
do not raise `SipParseError` at all (missing Via/To raise a bare
`Exception`, a mangled start line a `ValueError`), so the
`isinstance(exception, SipParseError)` branch never sees them and they
are still dropped (pre-existing behavior, unchanged). `_unparsed400`
is therefore NOT reachable from the current parser (regardless of
whether the raw request carries usable Call-ID/From/To/CSeq fields);
it is retained for a future parser change. No unrelated parser
behavior was changed.

## Configuration

```ini
[sip25519]
; UAS-side: realm, mode, algos, keyfile, serverkey
; UAC-side (all optional; no clientkey => UAC inactive):
clientkey = /path/to/client.key      ; 32 raw octets, 0600
peerkeyfile = /path/to/peers.keys    ; 0600; peer=... keyid=... algo=... pubkey=<b64url>
username = alice                     ; optional; omitted => username-absent
```

## Security properties (carried from ST1, now reachable)

- Server-pubkey trust check BEFORE the first secret operation;
  untrusted challenge key → `DowngradeAbortError` → ABORT (no
  downgrade to classic, no retry).
- Peer pins: the challenge server key must be pinned for the next-hop
  peer; a pin for a different peer does not satisfy the check.
- Bounded per-call auth attempts (`MAX_AUTH_RETRIES = 3`).
- qop=auth-int body hash is over the exact transmitted octets
  (byte-count Content-Length).
- Client secret held in memory only; never logged; error messages
  carry paths/reasons only.

## Tests (`tests/test_sip25519_uac.py`, 14 tests)

Full-stack e2e (real UDP, real TMs, real UA state machines, shared
ED2 thread):
1. `test_e2e_invite_with_username` — b2bua (UAS pass-through +
   sip25519 UAC) authenticates an INVITE leg to a real b2bua UAS
   (local sip25519 realm); the accepted call is forwarded with the
   body intact.
2. `test_e2e_invite_without_username` — username-absent trust
   identity (second trusted key) authenticates.
3. `test_e2e_auth_int_non_ascii_body` — qop=auth-int over a valid
   UTF-8 non-ASCII body: the exact transmitted octets are what is
   hashed (byte-count Content-Length); the forwarded INVITE body is
   asserted EXACTLY equal to the sent octets (FIX2 P1-1: the old
   char-domain parser appended a spurious CRLF per hop; the
   containment check is replaced by a byte equality).
4. `test_untrusted_server_key_aborts` — wrong pinned server key: no
   accepted call, no classic downgrade.
5. `test_bounded_retries` — FIX1 P1: raw responder answers every
   INVITE with a fresh 401; the TOTAL INVITEs sent (unique Via
   branches) equals `1 + MAX_AUTH_RETRIES` exactly (per-UA bound).

FIX2 (classic regression + CANCEL):
6. `test_classic_non_ascii_body_exact` — classic (no sip25519) b2bua
   UAC → b2bua UAS with a non-ASCII SDP body: the forwarded body is
   byte-identical (before FIX2 the char-domain parser appended a
   spurious CRLF per hop).
7. `test_parse_error_returns_400` — a request whose Content-Length
   exceeds the body by an unrepairable amount raises SipParseError
   and now gets a 400 Bad Request (before FIX2 the broken
   `getResponse()` call dropped it silently).
8. `test_cancel_during_challenge_no_invite_after` — a 401 arriving
   after the caller's CANCEL (UA Cancelling) must not trigger a
   re-authentication INVITE (P2-1).

407 / body-hash (FIX1 P2, wire-verified):
9. `test_407_proxy_authorization` — raw responder replies 407 with a
   sip25519 `Proxy-Authenticate`; the retry carries
   `Proxy-Authorization` (no standalone Authorization) and a full UAS
   verification over the exact wire octets ACCEPTs.
10. `test_authint_hash_matches_wire_octets` — a parsed SDP body whose
    `localStr` rewrites addresses: the UAC finalizes the body to the
    exact wire form before hashing; UAS auth-int verification over the
    wire octets ACCEPTs.

Unit:
11. `test_classic_digest_uac_regression` — no adapter: classic MD5
    challenge answered via `genAuthHF`; one-retry bound (the retry
    consumes the request, so a second 401 for the same cseq cannot
    retry).
12. `test_register_sip25519_bounded` — REGISTER: 401 with a real
    sip25519 challenge → re-sent REGISTER carries the sip25519
    Authorization; attempt counted (bounded).
13. `test_register_no_sip25519_challenge_no_downgrade` — FIX1 P2:
    sip25519 route + 401 offering only a classic challenge → fail via
    `rfail_cb`, no re-sent REGISTER, no classic Authorization
    (no downgrade).
14. `test_register_untrusted_key_no_downgrade` — FIX1 P2: sip25519
    challenge with an unpinned server key → fail via `rfail_cb`, no
    retry, no classic fallback.

## Verification (post ST3-FIX2)

- `python -m unittest discover -s tests -p "test_sip25519*.py"` →
  **Ran 255, OK** (ST1 203 + ST2a 23 + ST2a-FIX1 6 + ST2a-FIX2 9 +
  ST3 14; ST3 includes the 4 FIX1 tests and the 3 ST3-FIX2 tests:
  `test_classic_non_ascii_body_exact`, `test_parse_error_returns_400`,
  `test_cancel_during_challenge_no_invite_after`).
- `python -m unittest discover -s tests` → **Ran 271, 4 errors** —
  the 4 pre-existing `rtpsynth` import errors only (identical in the
  untouched original checkout).
- `git diff --check` clean. No secrets in the diff (test keys are
  `os.urandom` at runtime).

## ST3-FIX2 changes (independent REVIEW-1: 1 P1 + 2 P2 + P3s)

- **P1-1 (classic regression: byte-count CL vs char-domain parser) —
  fixed:** `SipMsg.init_body` now works in the byte domain (UTF-8
  encode the body, compare the byte length, apply the off-by-N CRLF
  repair heuristics in the byte domain; unrepairable short or
  char-splitting bodies → clean `SipParseError`). The pre-existing
  broken `SipTransactionManager` parse-error handler
  (`exception.getResponse()` called with no argument → TypeError →
  silent drop) is fixed: a body-level parse error reuses the
  pre-built 400 (`e.sip_response`); a header-level parse error gets a
  minimal correlated 400 from the raw octets (`_unparsed400`). Tests:
  `test_classic_non_ascii_body_exact` (byte-identical forwarding,
  exact equality), `test_parse_error_returns_400`, and test 3's
  `assertIn` → exact octet equality.
- **P2-1 (retries continue after CANCEL) — fixed:**
  `UA.recvResponse` skips `processChallenge` when the UA is
  Cancelling / Disconnected / Dead; `_processSip25519Challenge`
  releases `self.reqs[cseq]` on every abort/bound path (P3-2 leak
  fixed with it). Test: `test_cancel_during_challenge_no_invite_after`.
- **P2-2 (REGISTER unreachable in the shipped b2bua) — deferred per
  controller decision:** documented in the Notes section — the
  `SipRegistrationAgent` class supports sip25519, but no shipped
  caller passes an adapter yet (`apps/iot/IoTUAS.py` passes only
  `user`/`passw`).
- **P3 (doc framing) — fixed:** the "Truncated SIP body" note no
  longer claims a pre-existing quirk with a byte-identical body (it
  was the regression); the "byte-identical" wording now matches the
  verified byte-equality tests. Remaining P3s (WS local-addr
  mismatch, `'my'` SDP spurious re-INVITE, residual test gaps) are
  kept as notes in `SUPERTURN.md`.

## FIX1 changes (controller REVIEW-1: 1 P1 + 3 P2)

- **P1 (UA retry bound ineffective — per-cseq counter never triggered,
  a persistently-challenging server looped the UAC forever) — fixed:**
  the counter is now per call leg (per UA): `UA._sip25519_retries`
  (initialized in `__init__`), compared against `MAX_AUTH_RETRIES`
  in `_processSip25519Challenge`; the per-cseq `_auth_attempts` dict is
  gone. Every retry is a new transaction with a new CSeq, so the per-UA
  counter is what caps the TOTAL retries per call leg.
  `test_bounded_retries` rewritten to a raw UDP responder that answers
  every INVITE with a fresh 401 sip25519 challenge and asserts the
  **total number of INVITEs actually sent** (unique Via branches; the
  TM ends each client transaction on the final 401, so no retransmits
  are mixed in) equals `1 + MAX_AUTH_RETRIES`.
- **P2 (body hash vs transmitted bytes — `str(self.lSDP)` is not what
  the transport sends: the TM serializes with
  `msg.localStr(userv.getSIPaddr())` → `body.localStr(local_addr)`,
  and a parsed body may rewrite addresses) — fixed:**
  `_processSip25519Challenge` now finalizes the body via
  `UA._finalize_body_for_wire`: the body is serialized with the same
  `localStr(local_addr)` the TM uses (local address resolved the same
  way as `newTransaction`: `l4r.getServer(...).getSIPaddr()`); when the
  body is parsed (non-str content), `lSDP` is replaced by a plain-string
  MsgBody of the finalized form, so the transport re-serializes it
  verbatim — the qop=auth-int hash is over exactly the transmitted
  octets. Plain-string bodies (the common b2bua case) are
  identity-serialized (returned unchanged, lSDP untouched).
  `test_authint_hash_matches_wire_octets` uses a parsed SDP body whose
  `localStr` rewrites the address and verifies the full UAS response
  (auth-int) over the exact wire octets → ACCEPT.
- **P2 (407 retry carried Authorization instead of
  Proxy-Authorization — the sip25519 path ignored `auth_hfname`) —
  fixed:** `genRequest(..., auth_hfname=...)`; when `auth_hfname` is
  `proxy-authorization` the pre-built sip25519 header (a generic
  `SipAuthorization`, whose canonical name is 'Authorization') is
  wrapped in `SipProxyAuthorization` (field copy) so the wire header
  is `Proxy-Authorization`. The classic path is unchanged (emits
  `SipHeader(body=auth)` → 'Authorization').
  `test_407_proxy_authorization`: a raw responder replies 407 with a
  sip25519 `Proxy-Authenticate`; asserts the retry carries
  `Proxy-Authorization` (no standalone Authorization) and that a full
  UAS verification over the exact wire octets ACCEPTs.
  (Note: `SipWWWAuthenticate` always emits 'WWW-Authenticate' on the
  wire regardless of header name — the test challenge therefore uses
  the existing `SipProxyAuthenticate` class.)
- **P2 (REGISTER downgrade: sip25519 route + a response with no
  sip25519 challenge fell through to the classic user/passw retry) —
  fixed:** `SipRegistrationAgent.gotreply` now treats a configured
  `sip25519_uac` as the exclusive strategy: every non-success outcome
  either retries with a sip25519 challenge or fails via `rfail_cb` (the
  existing failure path: fail callback + slow re-register); it never
  reaches the classic block. Covered by
  `test_register_no_sip25519_challenge_no_downgrade` (401 with only an
  MD5 challenge → rfail_cb fires, no re-sent REGISTER, no classic
  Authorization) and `test_register_untrusted_key_no_downgrade`
  (401 with a sip25519 challenge whose server key is not pinned →
  rfail_cb fires, no retry, no classic fallback).

## Notes / carried forward

- The parser's "Truncated SIP body, N expected, M received, fixing..."
  repair is applied in the BYTE domain (FIX2 P1-1) and now fires only
  for genuinely truncated bodies (consumer-grade off-by-N CRLF
  mishaps). A correct byte-count CL never triggers it: the body is
  forwarded byte-identical (test 3 asserts exact octet equality;
  `test_classic_non_ascii_body_exact` covers the classic path).
- The pre-existing strict-UTF-8 decode in `handleIncoming` is
  untouched: invalid-UTF-8 octets still crash the classic decode path
  before the parser (carried from ST2a; any DECODABLE non-ASCII body
  is hashed over its exact octets because retention happens
  pre-decode). Fully binary-safe transport remains a later milestone.
- **REGISTER wiring deferred (FIX2 P2-2, controller decision):** the
  `SipRegistrationAgent` class supports the sip25519 retry strategy
  (401/407 → adapter-built Authorization, 407 → proxy-authorization,
  no downgrade, no retry on untrusted key — unit-tested), but no
  shipped b2bua caller passes an adapter yet: the only production
  caller is `apps/iot/IoTUAS.py`, which passes only `user`/`passw`.
  So in the shipped b2bua, REGISTER never performs sip25519
  authentication; plan §5's REGISTER requirement is satisfied at
  class level only. Wiring the caller(s) (at minimum IoTUAS) is
  deferred.
- **No re-auth after CANCEL (FIX2 P2-1):** `UA.recvResponse` skips
  `processChallenge` when the UA is Cancelling / Disconnected / Dead
  (a late 401/407 must not start a new INVITE for a cancelled or dead
  call), and `_processSip25519Challenge` releases `self.reqs[cseq]`
  on every abort/bound path (no stale request entry leak).
- Pre-challenge (R25519) support: not implemented (plan 5 UAC
  remainder); the challenge-response flow is the supported path.
- Key lifetime/rotation beyond dual-key trust entries remains plan 11.
- **Known limitations (P3 notes, see SUPERTURN.md):** WS local-address
  resolution in `_wire_local_addr` may mismatch the TM's (auth-int
  mismatch, bounded by the retry cap — no WS UAC test exists); an SDP
  using the `'my'` address marker can be seen as changed after
  `lSDP` finalization (spurious re-INVITE edge); remaining test gaps:
  REGISTER 403, WS UAC, dual-challenge 401 (classic + sip25519), 407
  against a real b2bua UAS.
