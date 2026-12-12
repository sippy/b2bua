# SIP25519 operations — key management, rotation, revocation (M6 ST1)

Scope: day-2 operations for sip25519 (plan 11): key generation, file
formats, rotation/revocation procedure, live-reload semantics, log
hygiene.  All statements below describe the shipped behavior (base
`st/sip25519/b2bua/M5-ST3` + M6 ST1 changes; M6 ST1 FIX1: reload via
the management CLI, SIGHUP restored to disconnect-all); the M6 gate
"rotation drill: dual-key window verified" is covered by
`tests/test_sip25519_m6_rotation.py`.

## 1. Key generation

Use the shipped `sip25519-key` CLI
([specification](sip25519-key-cli.md)) — an offline provisioning tool, no
daemon needed:

```sh
sip25519-key generate --type x25519 --out client-key      # X25519-*
sip25519-key generate --type ristretto255 --out server-key  # R25519-SCHNORR-SHA256
sip25519-key public --private server-key                  # canonical b64url line
```

A Ristretto255 key can also be generated with a chosen 8-hex-digit
lookup ID (`--target-id` + required `--max-candidates` bound,
multi-process, independent CSPRNG streams; the ID is a lookup hint,
not an authentication factor):

```sh
sip25519-key generate --type ristretto255 --out server-key \
  --target-id 8f531590 --max-candidates 5000000000
```

See the [key CLI spec](sip25519-key-cli.md#ristretto255-target-key-id-generate---target-id).

Manual fallback (equivalent raw material, legacy raw file form):

- **X25519 secrets (clientkey / serverkey for X25519-* algorithms):**
  exactly 32 random octets, e.g.
  `head -c 32 /dev/urandom > key` (or `os.urandom(32)`).
- **R25519-SCHNORR-SHA256 serverkey/clientkey:** a canonical nonzero
  little-endian Ristretto scalar (value < L, 32 octets). Reduce 64 random
  octets with py-eddsa's `scalar_reduce_wide` and retry on zero. Use a
  separate key from X25519. The config loader validates it using py-eddsa's
  Schnorr API, which the pinned py-eddsa v1.0.0 provides.
- **Public keys** are derived from the secret
  (`x25519_algs.derive_public_key` / `R.derive_public_key`); only the
  PUBLIC key goes into trust files / pins.  Private keys never leave
  the key file.
- **One key, one form:** one clientkey file cannot serve both X25519
  and R25519 (explicit config error); one realm cannot mix R with X
  algorithms (separate realms per key form).

## 2. File formats

- **Trust keyfile** (`keyfile=`, UAS public trust; one entry per line,
  `#` and blank lines ignored):
  `keyid=<64 hex> algo=<token> pubkey=<b64url 32 octets> identity=<token>`
  `keyid` MUST equal SHA-256(pubkey) lowercase hex; `algo` a registered
  sip25519 token; `identity` an identity token.  A keyid bound to two
  DIFFERENT identities in one file is rejected on load (M6).  The file
  is public — world-readable is acceptable (public keys only).
- **serverkey / clientkey** (private; loaded through the shared
  `sippy.Security.Sip25519.keyfile` path by BOTH the runtime and the
  `sip25519-key` CLI): the file MUST be a regular file with permissions
  0600 or stricter (loader rejects world/group-readable files; the check
  is on the opened file, not just the path; input is bounded); errors
  are secret-free (path + reason only).  Two forms are accepted:
  - **legacy raw:** exactly 32 raw octets (no type metadata — the
    runtime takes the expected key form from the configured algorithms;
    the CLI requires an explicit `--type` for raw input).  No migration
    required.
  - **typed v1 Sippy envelope** (what `sip25519-key generate` writes;
    exact grammar in [sip25519-key-cli.md](sip25519-key-cli.md)): labeled
    v1 envelope with one canonical standard-base64 body line.  Not
    PKCS#8, not OpenSSL, not encrypted.  The runtime rejects an armored
    file whose key type does not match the configured algorithms (for
    clientkey AND serverkey); a file beginning with `-----BEGIN ` is
    never retried as raw if envelope parsing fails.
- **Peer-pin file** (`peerkeyfile=`, UAC): one pin per line
  `peer=<realm-or-host> keyid=<sha256 hex> algo=<token> pubkey=<b64url>`
  — the pinned SERVER public key(s) per peer.  Dual-key windows hold
  both old and new pins for the same peer.

## 3. Rotation and revocation procedure (no in-band protocol)

Plan 11: rotation/revocation is CONFIG-DRIVEN (file change + reload),
never signaled on the wire.  Keys are never logged; all errors are
secret-free (path/realm/reason only).

**Client key rotation (UAS trust):**
1. Add the NEW client pubkey entry (same `identity`) to the trust
   keyfile — the file now holds old+new (the dual-key window).
2. Reload (management CLI `sip25519_reload`, or the API).  Both keys
   authenticate during the window.
3. After clients have migrated, remove the OLD entry; reload.  The old
   key is now untrusted: its proofs fail trust verification and are
   rejected (fresh 401 challenge; never an accept, never an O-leg).

**Server key rotation (UAS + UAC):**
1. UAC side: add the NEW server pubkey to the peer pins for the peer
   (dual-pin window); reload.  Challenges signed by either key are
   accepted during the window.
2. UAS side: write the NEW serverkey file; point the config at it;
   reload (CLI `sip25519_reload` / API).  The realm is rebuilt with a
   FRESH nonce MAC key and fresh nonce state: outstanding nonces minted
   under the old key are UNKNOWN (rejected cleanly — the client
   re-challenges), never accepted.
3. After all UACs pin the new key, remove the OLD pin; reload.  A
   challenge from the old (unpinned) key ABORTS the client
   (`DowngradeAbortError`): no downgrade to classic, no client-secret
   operation.

**Revocation:** remove the trust entry (and/or pin) + reload (CLI /
API) — fail-closed.  A cached ACCEPT never survives revocation: on a
cache hit the authenticator re-checks trust against the CURRENT store
and drops the entry when trust no longer holds (re-verified under the
reload swap in `test_cached_accept_...`).

**Load failure:** an invalid new config (bad permissions, unknown
algorithm, duplicate keyid with conflicting identities, empty trust in
local mode, malformed keyfile) is REJECTED; the previous configuration
stays active and the failure is logged secret-free.

## 4. Reload semantics

- **Triggers:** the management CLI command `sip25519_reload` (connect to
  the b2bua CLI socket; the response is the secret-free summary
  `sip25519 reload ok: N realm(s)` or
  `sip25519 reload failed, keeping previous configuration: <reason>`).
  The same work is available to operator scripts via the API
  `b2bua.sip25519_reload(cfg_file)` which returns `(ok, msg)`.  SIGHUP
  keeps its historical, unconditional disconnect-all semantics — it is
  NOT a reload trigger (M6 ST1 FIX1).  The config file to reload is the
  one passed at startup via `-C/--config` (recorded internally; an
  explicit `sip25519_reload` from the CLI is refused with a clear error
  when no config file was recorded or sip25519 is unconfigured).
- **Failure:** the previous config stays active (fail-closed); the
  failure is reported to the CLI client and the log, secret-free (path /
  reason only), and never raises, so the event loop keeps running.  A
  failing CLI command keeps the connection open (the standard
  `ERROR:`/summary reply convention).
- **Atomicity:** the new config is parsed with a FRESH parser (no merge
  — a section removed from the new file is genuinely gone) and fully
  validated BEFORE any swap; then the running `_sip25519_realms` /
  `_sip25519_uac` dicts are swapped atomically (the UAS gate reads the
  dict on every request).  There is no partial state.
- **Same long-term server key + same algos:** the authenticator is
  REUSED (its nonce MAC key / nonce table / replay / result cache stay
  valid) and only the trust store is swapped in — in-flight challenges
  survive; cached accepts are re-checked against the new trust.
- **Changed server key (or algos):** the realm is rebuilt (fresh nonce
  MAC key, fresh nonce table/replay/cache) — in-flight challenges are
  invalidated (clients re-challenge).
- **Log line:** `sip25519 reload ok: N realm(s)` or
  `sip25519 reload failed, keeping previous configuration: <reason>` —
  never contains key material.

## 5. Log hygiene

- No key material (private or public) appears in any log line, error
  message, or `repr`/`str` of sip25519 objects (trust entries log
  keyids only).
- All config errors are secret-free (path/realm/reason only); a
  failing reload logs the reason without echoing file contents.
- Reload summary lines are the only sip25519 operational log lines;
  they identify realms and counts, never keys.

## 6. Release notes (draft — M6 ST1, CHANGES-style)

- **sip25519: live key rotation/revocation (plan 11).** The management
  CLI gains a `sip25519_reload` command (and the
  `sip25519_reload(cfg_file)` API) that atomically re-loads the
  [sip25519] trust/pin configuration: dual-key windows (old+new client
  keys for one identity; old+new server pins per peer), server-key
  swaps with clean invalidation of old-key nonces, and revocation that
  invalidates cached accepts.  Invalid new configs are rejected
  fail-closed (old config kept; the secret-free error is reported to
  the CLI and the log, never raised).  SIGHUP keeps its historical
  disconnect-all semantics (unchanged).
- **sip25519: config hardening (load-time, secret-free).** Rejected on
  load: duplicate keyid bound to conflicting identities; unregistered
  algorithm tokens in trust files; world/group-readable private key
  files (0600 required); empty trust store in local mode.
- **sip25519: operations documentation**
  (`documentation/sip25519-operations.md`): key generation, file
  formats, rotation/revocation procedure, reload semantics, log
  hygiene.
- **Tests:** `tests/test_sip25519_m6_rotation.py` — real-UDP rotation
  drills for all three algorithms (client rotation window + revocation;
  server-key swap; cached-accept revocation), UAC pin window +
  revocation (no downgrade / no secret op), the config-hardening
  regressions, and the management-CLI reload (success with observed
  swap, secret-free failure with old config kept, no-config-file error,
  SIGHUP still bound to discAll).
