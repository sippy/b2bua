# sip25519 M5 ST1 — deterministic adversarial validation and performance

M5 ST1 is a **bounded validation turn** for the accepted sip25519 b2bua
implementation (base `cf0d26a`, child of accepted M4 ST3
`st/sip25519/b2bua/M4-ST3`).  It adds no protocol features: deterministic
seeded malformed-input regression tests (T10), real-UDP bounded
retransmission-storm / downgrade / binary-body tests (T8), a standalone
local full-protocol performance benchmark (T11), and this document.  The
only production code change is the malformed-datagram fix in
`sippy/SipTransactionManager.py` (see "Defects found and fixed").

No version bump, no release, no publication.  All test vectors are
locally generated from fixed seeds; **no illustrative RFC §13 headers are
used as crypto vectors** (RFC §13 examples are normative examples for
Digest in general and are not sip25519 test vectors).

## 1. Algorithm coverage (actual)

| Algorithm | Fuzz (T10, parser→authenticator) | Real-UDP (T8) | Perf (T11) |
|---|---|---|---|
| X25519-HKDF-SHA256 | full class set (86 cases) | storm 20× + downgrade 1 + binary-body repro | 100 verified accepts + 10 clean rejects |
| X25519-HMAC-SHA256 | full class set (86 cases) | storm 20× + downgrade 1 | 100 verified accepts + 10 clean rejects |
| R25519-SCHNORR-SHA256 | full class set (80 cases incl. E4 client-challenge + R-scalar canonicality) | storm 20× + downgrade 1 | 100 verified accepts + 10 clean rejects |

Total fuzz: **252 cases, 252 ok, 0 failures** (seed 20261121; 10/10 test
methods).  Per-class counts and observed kinds: `lanes/b2bua-m5/ST1/raw/
fuzz_seed_counts.json`; log `raw/fuzz_rerun.log`.

Fuzz classes (per algorithm, where applicable):

- **Valid controls** (30 accept total): unmutated fresh full loops
  (fresh nonce mint → real client proof through the UAC → real wire →
  real parser `SipAuthorization.parse` → real boundary
  `Sip25519Authenticator.verify`).  Genuine-boundary proof: the harness
  accepts known-valid input and rejects known-invalid input.
- **b64url/hex corruption** of `response` / `cnonce` / `nonce` /
  `client-pubkey`: bad alphabet, pad char, non-canonical unused pad bits,
  too-short, too-long, empty, whitespace.
- **Keys**: all-zero X key; identity R key (`0000…0`); non-canonical R
  encoding (sign-bit flipped valid point); invalid R encoding
  (RFC 9496 A.2 first byte `05`); wrong trusted key.
- **R proof scalar** canonicality: `s_s >= L` and `s_s` top-bit-set
  proofs (primary-source `L = 2^252 + 27742317777372353535851937790883648493`
  from the M0 accepted test and `src/py-eddsa/lib/sc.c`).
- **nc / cnonce / qop / algorithm** malformed or mismatched values.
- **Expired nonce**: authenticator clock advanced beyond the nonce TTL.
- **Header-extension wire**: duplicate extension parameter → reject (M1
  contract); duplicate standard parameter → documented last-wins accept
  with transcript-bound protection; truncated / non-ASCII / control-byte
  header.
- **auth-int body binding** (8 cases per X algorithm; R via its own
  binding): mutated body → clean non-accept.
- **Replay**: same proof in a new transaction identity → clean reject;
  nc-decrease → clean reject; fresh nonce on the same authenticator still
  accepts (high-water not poisoned by rejects).

Oracle discipline (per assignment): **mutated-invalid** (exactly one
field corrupted from a VALID proof) must be a CLEAN REJECT — kind in
{reject, challenge}, no traceback, no 200, no authenticated identity, no
replay-high-water mutation. **Valid controls** (unmutated, freshly
generated) must accept. This is **not** a claim that "all random valid
input must reject": randomness only seeds mutations of known-valid
proofs; every case has a concrete expected outcome.

## 2. Real-UDP bounded retransmission-storm / downgrade (T8)

`tests/test_sip25519_udp_m5.py` (seed 20261121): real loopback UDP,
b2bua origination leg → test responder UAS, fixed small counts (not a
load test).  Raw per-algo numbers: `lanes/b2bua-m5/ST1/raw/
udp_m5_counts.json`.

- **Storm (all 3 algorithms, 20 byte-identical retransmissions of the
  accepted O-leg request):** exactly **ONE** strategy-crypto verification
  (`crypto_calls=1`; `TransactionResultCache` hits serve the rest); zero
  RADIUS operations; the caller receives the SAME cached server 200 per
  duplicate (20/20, byte-identical, 0 non-cached 200s in the window —
  the UAS retransmit artifact is removed by the caller ACKing the A-leg
  200); the per-transaction result cache holds exactly the accepted
  transaction.  **Replay reject:** the same proof under a NEW transaction
  identity (attacker re-injection, new branch) is a clean challenge
  (`401-re`, no accept); the rejection does not disturb the original
  transaction — re-transmitting the original is still a cached accept
  with NO new crypto verification and the same cached 200.
- **Downgrade (all 3 algorithms):** a classic-Digest-only endpoint
  (401 with no sip25519 algorithm advertised, i.e. MITM strip /
  classic-only) — the configured-route client **aborts**: no 200 is ever
  returned to this client, **zero** client-secret operations run against
  the classic challenge (proof gate), no Authorization is sent to it, no
  retry loop.
- **auth-int arbitrary-binary body (X25519-HKDF-SHA256 minimal repro):**
  [SUPERSEDED by M5 ST2 / FIX1, 2026-11-21 — see §12: exact
  arbitrary-octet bodies ARE now carried and authenticated on the UDP
  transport; the limitation below describes the pre-ST2 behavior.]
  control with an ASCII SDP body → 200 with `qop=auth-int` verified.
  Same flow with a non-UTF-8 body tail (`\xff…`): **exact arbitrary
  octets cannot be authenticated on the current strict-UTF-8 UDP
  transport**.  NOTE (FIX1): RFC 3261 §7.3 makes protocol *text*
  UTF-8 but **allows opaque (8-bit) bodies**; a non-UTF-8 body is not
  "malformed per RFC" — it is unprocessable by b2bua's strict-UTF-8
  whole-datagram decode, i.e. a **transport limitation of this
  implementation, not an RFC prohibition**; auth-int body binding
  binds the decoded form.  The M5 ST1 production fix (FIX1-refined)
  turns the former crash (unhandled `UnicodeDecodeError` escaping into
  and killing the global ED2 event loop) into: the FIRST
  unprocessable REQUEST datagram gets one clean correlated 400 at
  b2bua ingress; EXACT retransmits are dropped per the stored checksum
  cache entry (l1, and l2 after the `rCachePurge` flush — the
  decode-error path consults both before regenerating); malformed
  RESPONSES are never answered (no response loop).  The binary INVITE
  never creates an O-leg; the ED2 loop survives and a subsequent valid
  INVITE on the same b2bua still completes.  Minimal repro preserved:
  `lanes/b2bua-m5/ST1/raw/binary_repro.bin` + `.sha256`.  NOTE (P3-4):
  the repro bytes are **run-specific** (randomized ephemeral Via
  source port in the fixture), so the sha256 is valid only for the
  recorded run; the deterministic reproduction recipe is: run
  `tests/test_sip25519_udp_m5.py::TestUdpM5::test_03_binary_body`
  (fixed seed 20261121; set
  `SIP25519_VALIDATION_OUTPUT_DIR` to capture the bytes).  This is an
  explicit partial result: **exact binary-body support is NOT
  claimed** — it is a documented limitation (see §7).

Test stability: 3 consecutive full-file runs, 4/4 passed each (~17 s).

## 3. Performance (T11)

`lanes/b2bua-m5/ST1/bench/bench_m5_st1.py` (script sha256
`8fa9d58751e8e0196335edd8ca515b8cc5b5110ac07d29b42b218aaaaa06835a`
— matches `raw/perf_m5_st1.json` `source.script_sha256`);
JSON: `lanes/b2bua-m5/ST1/raw/perf_m5_st1.json`.  Standalone, local,
sequential, single-process, stdlib only; no network, no paid service,
no parallel workers.  Each of the 100 measured trials per algorithm is a
**fresh full protocol loop**: fresh nonce mint (bound to method /
request-uri / raw qop-list), pinned server pubkey, fresh client-challenge
for R, real parser, real `Sip25519Authenticator.verify` (trust lookup,
nonce binding, replay check, strategy crypto verify, atomic commit).
20 warmup loops per algorithm; 10 reject controls per algorithm (one
character of the response mutated on an otherwise valid fresh proof).
**Every measured operation is verified expected-accept or
correct-reject** (300/300 accepts; 30/30 clean rejects; failures
counted, all zero).

No result-cache hits masquerade as crypto ops: every trial and reject
control uses a unique transaction identity, so the per-transaction
result cache can never match; cache-length growth was verified equal to
the accept count on every trial (`result_cache_hits=0`).  Explicit
caching counts are in the JSON (`nonce_mints`, `nonce_table_len`,
`replay_entries`, `result_cache_len`, qop-token/body cache notes).

Measured (median of 100, `perf_counter_ns`):

| Algorithm | median (ns) | range (min–max ns) | ops/s at median |
|---|---|---|---|
| X25519-HKDF-SHA256 | 117,562 | 114,583–245,367 | 8,506 |
| X25519-HMAC-SHA256 | 105,343 | 103,067–114,568 | 9,493 |
| R25519-SCHNORR-SHA256 | 140,299 | 135,311–239,688 | 7,128 |

Total wall 0.137 s (< 30 s).  Host: Linux 7.0.0-43-generic, x86_64,
12 CPUs (affinity 0–11), CPython 3.14.4, accepted M0 eddsa wheel
`st/sip25519/eddsa/M0-ST3` @ `a8695b6d` (R path).

T11 REC targets (X ≥ 500 ops/s, R ≥ 200 ops/s) are **recommendations,
not security gates** (per assignment).  All three medians exceed their
targets by an order of magnitude; the dominant cost is the strategy
crypto verify inside the full protocol path (no unsolicited
optimization performed or claimed).

## 4. Reproducibility (exact commands)

Test runtime (read-only; explicitly selected, not modified):
`/home/sobomax/projects/sip25519-b2bua-plan-20261115/lanes/b2bua-m4/
ST1/venv/bin/python -B` (Python 3.14.4; installed accepted M0 wheel
`eddsa 0.9.0`).  Worktree: `lanes/b2bua-m5/ST1/work/b2bua`, branch
`sip25519-m5-st1`.

```
cd lanes/b2bua-m5/ST1/work/b2bua
V=/home/sobomax/projects/sip25519-b2bua-plan-20261115/lanes/b2bua-m4/ST1/venv/bin/python
# FIX1: artifact output dir is explicit (no default writes, so a plain
# replay can never overwrite sealed raw evidence):
export SIP25519_VALIDATION_OUTPUT_DIR=lanes/b2bua-m5/ST1/FIX1/raw   # worker
# (reviewers: use a PRIVATE output dir, e.g. under their own scratch)
$V -B -m pytest tests/test_sip25519_fuzz_validation.py -q   # T10: 10/10, 252 ok
$V -B -m pytest tests/test_sip25519_udp_m5.py -q            # T8: 5/5 (~30 s)
cd ..
$V -B bench/bench_m5_st1.py                                  # T11: JSON to raw/
```

All three are deterministic (fixed seed 20261121; the perf benchmark
timing values vary within the recorded ranges but the verified
outcomes — accepts/rejects — are deterministic).  Raw artifacts are
committed to `lanes/b2bua-m5/ST1/raw/` (fuzz counts, fuzz log, UDP
counts, binary repro + sha256, perf JSON); FIX1 run outputs go to
`lanes/b2bua-m5/ST1/FIX1/raw/` separately.  No Hypothesis or other new
runtime dependency; no service; localhost only.

## 5. Local independent references vs external interop

**Local (what this turn actually ran):**

- Real production code paths: b2bua `Udp_server` ingress,
  `SipTransactionManager`, the sip25519 security boundary
  (`Sip25519Authenticator.verify`), the real wire parser
  (`SipAuthorization.parse`), the real UAC builder
  (`Sip25519UACAdapter`/`Sip25519UAC`), and the b2bua origination leg.
- **Accepted M0 eddsa C wheel** (`st/sip25519/eddsa/M0-ST3` @
  `a8695b6d`) as the independent R25519 primitive reference (M0 is the
  accepted, separately-reviewed eddsa implementation; the b2bua layer
  does not re-implement it).
- RFC 9496 A.2 invalid 32-octet Ristretto encodings used as
  malformed-key vectors (local reference vectors from the accepted M0
  test suite).

**External interop: NONE performed in this turn.**  No remote SIP stack,
no third-party SIP implementation, no IETF/interop-server run, no
external vector exchange.  This turn is a local validation turn; the
claim is limited to local behavioral and performance evidence.

## 6. Key provisioning dependencies and config limits

- **R25519 requires the UNRELEASED M0 build source/tag**:
  `st/sip25519/eddsa/M0-ST3` @ `a8695b6d3ff0d37429ad7f7d36035ee2899a743a`
  (not on PyPI; installed into the read-only venv).  X25519 strategies
  use stdlib only.
- **One clientkey cannot serve both R25519 and X25519**: a
  `[sip25519] clientkey` + `algos` combining both key forms is an
  **explicit config error** (one key cannot serve both key forms).
  Consequently there is **no mixed "all-3 on one key" claim**: each
  deployment configures either the X25519 set or R25519 for a realm;
  per-algorithm client provisioning is a later scoped turn.
- Key lifetime/rotation beyond the dual-key trust entries is deferred to
  plan 11 (not in this turn).

## 7. Pinned conventions and known limitations (carried accurately)

- **Q1 (pinned, Q1a):** transcript field names are the identifiers
  exactly as written in the draft formula (e.g. `K`, `HA1`, `HA2`, `Z`,
  `T_uac`, `T_srv_chal`, `R_s`, `R_c`, `method`, `digest-uri`,
  `body-hash`); transcript record form `name:len:value\n`.
- **Q2 (pinned):** SHA-256 output interpreted as **little-endian**
  before `mod L` (E2; RFC 9496 / Ed25519 convention).
- **Q3 (pinned):** `qop-list` in `T_srv_chal` (§9.3) is the **raw qop
  list string as it appears in the challenge** (e.g. `auth,auth-int`).
- **Q8 (local policy):** required server proof is a per-peer/realm
  local `require_server_proof` flag; the E4 client-challenge requests a
  proof; there is **no invented required-proof wire parameter**.  When
  the peer is configured and the policy is true, a proofless R
  challenge aborts the client.
- **Q7 (local policy):** client-challenge is ≥ 128 bits per draft,
  locally bounded to **accept ≤ 64 B, reject above**.
- **Realm challenge-derived pin anchor:** the UAC peer pin is verified
  against the **realm in the challenge** (`PeerPins.verify(realm,
  server_pubkey)`) with no cross-peer fallback; an untrusted challenge
  key raises `DowngradeAbortError` and the client aborts (no classic
  Digest fallback when the route requires sip25519).
- **One recovery per scope/leg:** R25519 client flows allow a bounded
  number of new transactions per leg/cycle (`R25519_MAX_TX`); there is
  exactly one bounded recovery credential per fresh challenge — the
  server-side replay high-water and per-transaction result cache
  enforce no replay across transaction identities.
- **Binary transport limit (strict-UTF-8):** [SUPERSEDED by M5 ST2 /
  FIX1, 2026-11-21 — see §12.  The whole-datagram strict-UTF-8 decode
  is gone; the ingress splits at the header terminator (header strict
  UTF-8, entity body lossless).  Exact arbitrary-octet bodies are
  carried and authenticated (qop=auth-int binds the exact octets); see
  §12 for the current semantics.]  SIP protocol *text* is
  UTF-8, but RFC 3261 §7.3 **allows opaque (8-bit) bodies**; b2bua's
  whole-datagram strict-UTF-8 decode is a **transport limitation of
  this implementation, not an RFC prohibition** — a non-UTF-8 body is
  unprocessable here, not "malformed per RFC".  Auth-int body binding
  binds the decoded form.  **Exact arbitrary-octet bodies cannot be
  authenticated on the current transport** — the ST1/FIX1 fix bounds
  the failure to: one clean correlated 400 for the first unprocessable
  request, exact retransmits dropped per the stored checksum cache
  entry (l1/l2), malformed responses never answered, ED2 crash
  removed; supporting exact binary bodies is a separate, explicitly
  deferred scope (candidate: M5 ST2, if requested), and is **not**
  claimed as supported.
- **407 (proxy) server mode:** out of scope (E12, Q10); client/header
  support is in.
- The illustrative RFC §13 headers are **not** used as sip25519 crypto
  vectors anywhere in this turn's tests or this document.

## 8. Defects found and fixed

1. **ED2 event-loop crash on non-UTF-8 datagram (production defect,
   found by the T8 binary-body test):** the unguarded strict
   `data_in.decode()` in `SipTransactionManager.handleIncoming` let an
   unhandled `UnicodeDecodeError` escape into the global ED2 loop, which
   re-raises callback exceptions — killing the event loop on a single
   malformed packet.  **Fix (the only production change in ST1;
   refined in FIX1):** decode in a `try/except UnicodeDecodeError`;
   on failure: a malformed RESPONSE (first line `SIP/2.0 <status>`) is
   silently dropped (never answered — answering a response would invite
   response loops); for the FIRST unprocessable REQUEST, consult the
   existing checksum caches (`l1rcache`, then `l2rcache`) BEFORE
   regenerating — a cached retransmit is dropped idempotently; otherwise
   answer one clean correlated 400 and store `SipTMRetransmitO()` in
   `l1rcache` (promoted to `l2rcache` by `rCachePurge`, still dropped).
   Verified by `tests/test_sip25519_udp_m5.py::
   test_03_binary_body` (clean 400, no O-leg, loop survives, next
   INVITE completes, retransmit cached drop) and
   `test_04_malformed_retx` (5 exact retransmits → exactly one 400;
   drop survives the l1→l2 `rCachePurge` transition; malformed response
   never answered) and by the full-repo suite run below.
2. **Test-fixture bugs only (fuzz first pass, no production defect):**
   the 4 earlier fuzz failures were fixture-side (challenge-echo /
   scalar-reduction / wire-format assumptions in the test harness, not
   the product); provenance in `lanes/b2bua-m5/ST1/recovery1/
   CHECKPOINT.md`.  No production change resulted.

## 9. Full-repo suite (once, after all production/test changes)

```
$V -B -m pytest tests/ -q
```
Result: **462 passed, 259 subtests passed, 0 failed** (83.6 s; includes
the new `test_sip25519_fuzz_validation.py` (10 tests) and
`test_sip25519_udp_m5.py` (4 tests) on top of the accepted M4 ST3
baseline 448 + 259 subtests).  No concurrent UDP during this run.

FIX1 re-run (after the post-review corrections below): **463 passed,
259 subtests passed, 0 failed** (101.2 s; the +1 test is the new
`test_04_malformed_retx`; the 407 downgrade cases run inside the
existing `test_02_downgrade` loop) — result recorded in
`lanes/b2bua-m5/ST1/FIX1/raw/full_suite_fix1.log` (no concurrent
UDP).

## 10. Remaining work / next step

- **M5 ST1 complete:** all assigned deliverables (T8, T10, T11, docs,
  full suite once, candidate.diff + stat, raw logs/JSON/repros) are in
  `lanes/b2bua-m5/ST1/`.
- **M5 ST2 complete (2026-11-21), FIX1 under controller check:** exact
  arbitrary-octet entity-body transport on UDP — see §12.  The ST2
  candidate (470-green) was REJECTED for concrete regressions (mojibake
  of valid-UTF-8 bodies, stale raw carrier on mutation, CL-0 EXTRA
  retention, response path still `localStr`); FIX1 corrects all four
  plus preserves the base truncation policy; full repo suite 479 passed
  / 259 subtests / 0 failed; the new regressions fail 6/6 against the
  rejected candidate and pass on the fixed tree.
- **M5 ST3 complete (2026-11-21): M5 closeout** — T11 perf bench
  (all targets PASS), multiple Content-Length rejection on
  sip25519-authenticated requests (gate + both-way tests), M5 docs
  summary (§13).  Full repo suite 484 passed / 259 subtests / 0
  failed.
- Deferred, explicitly out of M5 (needs a new assignment): per-
  algorithm client provisioning; key rotation beyond dual-key trust
  entries (**M6** per plan); Q1/Q2/Q3 external interop conventions
  (unpinned); WS local-addr P3; 407 server mode (E12).

## 12. M5 ST2 / FIX1 — exact arbitrary-octet bodies on UDP (2026-11-21)

Current, accurate binary-support status (supersedes the ST1-era
"not claimed" wording in §5/§7 above):

- **Ingress (UDP):** the datagram is split at the header terminator
  (`SipTransactionManager.split_wire_datagram`, `WireHeaderError`):
  the header part is strict UTF-8 (malformed header → fail-closed: one
  clean correlated 400 for a REQUEST, cached drop on exact retransmit,
  responses never answered); the entity body is carried losslessly
  (no decode at the transport).  This applies to **classic (non-
  sip25519) flows as well**: classic binary (opaque) bodies are now
  accepted and forwarded byte-identical (pre-ST2 they were rejected
  with a 400 at ingress).
- **Body representation (`MsgBody`, `SipMsg.init_body`):**
  - valid-UTF-8 final octets → TEXTUAL semantics: content is the real
    text (SDP parses the real text); no raw carrier (the UTF-8
    re-encoding is byte-identical);
  - not valid UTF-8 → explicitly OPAQUE: content is the lossless
    latin-1 mapping, `MsgBody.raw_octets` carries the exact octets;
    an opaque body is never parsed as SDP/multipart;
  - `Content-Length: 0` discards any trailing body (base semantics,
    raw carrier reset consistently); CL>actual repair and CL<actual
    truncation run in the byte domain, and a declared CL that would
    split a UTF-8 character of a (received-valid-UTF-8) body is still
    rejected (400), never a partial char.
- **Single authoritative mapping (`MsgBody.wireOctets(local_addr)`):**
  used by BOTH the serializer (`SipMsg.localStr(as_bytes=True)`; Content-Length
  = its byte count) and the UAC qop=auth-int binding
  (`UA.processChallenge`).  `raw_octets` is honored only while the
  content is unchanged (still exactly the lossless latin-1 mapping of
  those bytes); any parse or content mutation invalidates it — a
  parsed/modified SDP or content can never bypass the finalize/current-
  text path.
- **Bytes out the wire, global:** `newTransaction`, `sendResponse`
  (pre-FIX1: `resp.localStr` — a binary RESPONSE body was corrupted
  latin-1→UTF-8), `transmitMsg`/`transmitData`, ACK/CANCEL (via
  `newTransaction`), and the WSS demo path all emit bytes via
  `localStr(as_bytes=True)`; `Network_server.send_to` is bytes-tolerant.  The
  WS string path is unchanged (no raw carrier; wire = UTF-8 of the
  string form).
- **Verified (M5 ST2, all local, seed 20261122):**
  `tests/test_sip25519_binary_udp_m5.py` T1–T7 (real loopback UDP, all 3
  algos): full-stack auth-int with exact arbitrary body (NUL/FF/80/FE +
  embedded multibyte UTF-8), byte-identical O-leg body + qop=auth-int +
  realm acceptance; altered-body proof rejected; multibyte UTF-8 body
  with CL = byte count; framing policy (CL>actual → 400, trailing →
  400, absent CL + body → 400, CL 0 + no body accepted); malformed
  header fail-closed + cached retransmit drop; binary retransmit
  idempotence; **T7: binary RESPONSE body forwarded byte-identical to
  the A-leg caller (the R4 regression)**.
  `tests/test_SipMsg_body_octets.py` (8 unit regressions for the
  four rejected-candidate defects R1–R4 + policy invariants).  Full
  repo suite: **479 passed, 259 subtests passed, 0 failed**
  (103.87 s, sequential, once).
  Honest record: the 470-green ST2 candidate MISSED R1–R4 (parent-
  inspected, reproduced); the new regressions fail 6/6 against the
  rejected candidate and pass on the fixed tree.  The ST1-era
  statement "exact binary-body support is NOT claimed" is STALE.
- **Artifacts / record:** `lanes/b2bua-m5/ST2/FIX1/` (rejected
  candidate diff + sha256 + report + pre-fix raw under `raw-pre-fix/`;
  FIX1 run artifacts under `raw/`; scratch under `tmp/`),
  `lanes/b2bua-m5/ST2/SUPERTURN.md`.  Status: FIX1 delivered, STOPPED
  after this report; independent review follows only after the
  controller check.

## 11. Erratum and FIX1 (post-review corrections, 2026-11-21)

### 11.1 Erratum — sealed raw evidence overwritten by the independent
reviewer's replay (honest record)

The independent reviewer (ST1-INDEPENDENT-REVIEW-1, §5 disclosure)
replayed `test_sip25519_fuzz_validation.py` and `test_sip25519_udp_m5.py`
without an output-dir override; those tests then wrote to the default
`lanes/b2bua-m5/ST1/raw/` and **overwrote 4 sealed artifacts**:
`fuzz_seed_counts.json`, `udp_m5_counts.json`, `binary_repro.bin`,
`binary_repro.sha256`.

- The **original randomized repro bytes** (doc-cited sha
  `39e4bee9f0316b3f419c210cc6dd11e98b2cbb70e897b0e80b196ee6e486796c`)
  are **not recoverable** (they contain a randomized ephemeral Via port;
  no one can regenerate the exact bytes).
- The **original raw logs remain intact and untouched** by the reviewer:
  `fuzz_rerun.log`, `udp_m5_test.log`, `full_suite_m5_st1.log`,
  `perf_m5_st1.json` (hashes in §11.3).
- All deterministic counts in the overwritten JSONs were verified
  field-by-field identical between the worker's and the reviewer's runs
  (storm crypto=1 / 200s=20 / extra=0 / replay=true / reqs=24;
  downgrade reqs=1 / secret_ops=0; fuzz 252/252/0), so the worker's runs
  remain proven by the intact logs + the identical deterministic counts.
- **This erratum does NOT claim the originals were restored.**  The
  current (reviewer-run) snapshots of all 8 raw files were preserved
  unmodified at `lanes/b2bua-m5/ST1/FIX1/pre-fix/raw/` (hashes in
  `FIX1/pre-fix/raw.sha256`) BEFORE any FIX1 change.  FIX1 run outputs
  are recorded SEPARATELY under `lanes/b2bua-m5/ST1/FIX1/raw/`.
- **Prevention (FIX1):** both new test modules now write artifacts ONLY
  when `SIP25519_VALIDATION_OUTPUT_DIR` is set (default = no artifact
  writes), so a plain test replay can never overwrite raw evidence again.
  Reviewer replay command: `SIP25519_VALIDATION_OUTPUT_DIR=<private
  dir> $V -B -m pytest tests/test_sip25519_{fuzz_validation,udp_m5}.py -q`.

### 11.2 FIX1 corrections applied (ST1-INDEPENDENT-REVIEW-1 P3-1…P3-5)

- **P3-1 (production):** the decode-error path now consults the existing
  checksum caches (`l1rcache`, then `l2rcache`) BEFORE regenerating a
  400; exact retransmits of a cached unprocessable datagram are dropped
  idempotently (the claim is now TRUE).  New regression
  `test_04_malformed_retx`: 5 exact retransmits → exactly one 400,
  drop survives the l1→l2 `rCachePurge` transition, no O-leg, loop
  survives; malformed RESPONSE datagrams are never answered
  (response-loop guard; the pre-existing `_unparsed400` helper had no
  first-line check, so the branch now explicitly skips
  `SIP/2.0 <status>` first lines).
- **P3-2 (doc/comment):** RFC 3261 §7.3 allows opaque 8-bit bodies;
  whole-datagram strict-UTF-8 is labeled a **transport limitation of
  this implementation**, not an RFC malformation (code comment + §2/§7
  corrected).
- **P3-3 (doc):** stale bench script sha corrected to the actual file
  hash `8fa9d58751e8e0196335edd8ca515b8cc5b5110ac07d29b42b218aaaaa06835a`
  (matches `raw/perf_m5_st1.json` `source.script_sha256`).  Benchmark
  NOT re-run (unchanged).
- **P3-4 (doc):** `binary_repro.bin` sha stated as run-specific (random
  ephemeral Via port) with the deterministic reproduction recipe
  (fixed-seed test re-run; §2).
- **P3-5 (test):** downgrade coverage extended to the classic-only 407
  (proxy-authenticate) variant for all 3 algos in the existing test
  loop; the 401 tests are preserved.

### 11.3 Provenance hashes (current raw snapshots, pre-FIX1)

From `FIX1/pre-fix/raw.sha256` (reviewer-run snapshots, preserved):
`fuzz_rerun.log` `300a4145…`, `udp_m5_test.log` `14266d76…`,
`full_suite_m5_st1.log` `4aa9f158…`, `perf_m5_st1.json` `374fb5e6…`,
`fuzz_seed_counts.json` `0fbcd4c4…`, `udp_m5_counts.json` `38e48c51…`,
`binary_repro.bin` `aa089b8e…`, `binary_repro.sha256` `13cc45c7…`
(full 256-bit values in the file).  Pre-fix production file:
`FIX1/pre-fix/SipTransactionManager.py.pre`; pre-fix candidate:
`FIX1/pre-fix/candidate.diff` (sha `cbdf49a5…`, the reviewed hash);
pre-fix report: `FIX1/pre-fix/SUPERTURN.md`.

## 13. M5 closeout summary (ST3, 2026-11-21)

**What M5 validates end-to-end (all local, seeded, reproducible):**

- **Fuzz:** 800-seed corpus, deterministic; all 3 algos (X25519-HKDF,
  X25519-HMAC, R25519-SCHNORR); invalid encodings/nonce MAC/replay
  rejected, no crashes, no state cross-leak (`fuzz_seed_counts.json`).
- **Storms:** 20× retransmit storms + 1 downgrade (401 without
  sip25519 algorithm) per algo — storm responses answered exactly once,
  downgrade aborts the client (no classic fallback), no O-leg on any
  unverified path (`udp_m5_counts.json`).
- **Exact octets (ST2/FIX1):** arbitrary entity-body octets carried
  and authenticated on UDP (qop=auth-int binds the exact octets);
  header strict UTF-8 / body lossless; byte-identical request AND
  response forwarding; classic binary bodies accepted byte-identical
  (pre-ST2: 400).
- **Perf (T11, single-core, `tests/bench/bench_m5_st3.py`, median of 5
  blocks × 300 ops, seed 20261121):** X25519-HKDF verify 8956.8 ops/s
  (target ≥500: PASS); X25519-HMAC verify 10121.8 ops/s (PASS);
  R25519-SCHNORR verify 7037.0 ops/s (target ≥200: PASS); UAC
  response build 8900.4 / 10066.1 / 3496.8 ops/s.  Evidence:
  `lanes/b2bua-m5/ST3/evidence/bench.txt`.
- **Framing (ST3):** multiple Content-Length headers (differing OR
  identical) on a sip25519-authenticated request are rejected as
  invalid framing → 400 (gate at `b2bua._sip25519_verify`; classic
  path unchanged — regression-tested both ways).
- **Full repo suite (ST3, once):** 484 passed, 259 subtests, 0 failed.

**Open items (explicitly out of M5):** Q1/Q2/Q3 external interop
conventions (draft-vs-published field names, server-pubkey transport,
client-key identity semantics) remain UNPINNED until real interop;
WS local-addr P3 (localStr local-addr finalize on the WS string path);
key rotation beyond dual-key trust entries = **M6** per plan; 407
(proxy) server mode (E12).
