# sip25519 Step 6 — R25519 UAC (client) configuration (M4 ST3)

This step documents the **client (UAC) side** of the R25519-SCHNORR-SHA256
E4 flow added in M4 ST3: the outbound INVITE leg (b2bua UAC,
`sippy/UA.py`) and the production REGISTER leg (IoTUAS →
`sippy/SipRegistrationAgent.py`).  The server (UAS) side is documented in
the earlier `sip25519-step*.md` files; this file is the mirror for the
client credential + peer-pin + local policy.

## Supported scope (precise)

| Path | R25519 UAC support |
|---|---|
| INVITE (b2bua UAC, origination) | **Yes**, opt-in (`clientkey` present) |
| Production REGISTER (IoTUAS UAC) | **Yes**, opt-in (`clientkey` present) |
| E4 prechallenge | Proactive, first request of the leg/cycle |
| require_server_proof (Q8) | Local policy: abort a proofless R challenge |
| Replay / retransmission | Bounded `R25519_MAX_TX` new transactions per leg/cycle |

**Not supported (explicitly out of scope):** one `clientkey` serving both
R25519 and X25519 (an explicit config error — one client key cannot serve
both key forms), key rotation beyond the dual-key trust entries (plan 11),
and per-algorithm client provisioning (a later scoped turn).

## The `[sip25519]` UAC section (runnable)

This is the exact form `sippy.MyConfigParser.read()` accepts (every option
of the section is validated against the shared option table, fail-closed).
The production REGISTER path reads it via
`apps/iot/pel_collect.load_sip25519_config`; the b2bua UAC path reads it
via `sippy.Security.Sip25519.config.sip25519_uac_config`.

```ini
[sip25519]
# Long-term client private key: 0600 file, exactly 32 octets.  For
# R25519 it must be a canonical nonzero little-endian Ristretto scalar
# (validated at startup with the accepted M0 primitives; a zero scalar or
# an X25519-form random byte string is a startup config error).  Never
# logged.
clientkey = /etc/sip25519/client.key
# Server peer-pin keyfile (outbound).  0600 file, one entry per line:
#   peer=<host|realm> keyid=<keyid> pubkey=<unpadded base64url pubkey>
# The pinned server pubkey is the trust anchor: a challenge whose
# server-pubkey is not pinned for the peer ABORTS before any client
# secret operation (no classic Digest fallback).
peerkeyfile = /etc/sip25519/peers.keys
# Optional username for the R25519 Authorization signature.  Absent ==
# zero-length (draft 6); the wire form carries no spurious token.
username = alice
# Space/comma-separated list of sip25519 algorithms this UAC answers.
# For the R25519 E4 flow: exactly R25519-SCHNORR-SHA256.  A mixed
# R25519 + X25519 list is a config error (one client key cannot serve
# both key forms).
algos = R25519-SCHNORR-SHA256
# Local policy (Q8): require a server-response in every R25519 challenge.
# Pure local config — NO wire signaling, no invented parameter.  When
# true, a proofless R challenge ABORTS (no secret operation, no fallback).
# Ignored by the X25519 strategies.  Accepts true/1/false/0 (fail-closed
# on any other value).
require_server_proof = true
```

### Client key file (`clientkey`)

A `0600` file containing exactly **32 raw octets** — the canonical
nonzero little-endian Ristretto scalar (the client's long-term R private
key).  It is never an X25519 key (an X secret is not a valid R scalar) and
is never clamped through X25519.  Example (32 random octets written raw):

```
$ install -m 0600 /dev/null /etc/sip25519/client.key
# fill with 32 octets of a canonical nonzero little-endian scalar
```

### Peer-pin keyfile (`peerkeyfile`)

A `0600` file, one trust entry per line, pinning the **next-hop server's
public key** to the peer identity (host/realm) the UAC will contact:

```
peer=127.0.0.1 keyid=<32-hex keyid> pubkey=<unpadded base64url pubkey>
```

- `peer` — the next-hop host (or realm) the UAC contacts.  A pin that
  does not match the actual next hop / realm is a config error.
- `keyid` — the `keyid_of(pubkey)` (a 32-hex digest of the pinned pubkey).
- `pubkey` — the pinned server Ristretto public key, unpadded base64url.

The pin is checked **before any client secret operation**: a challenge
whose `server-pubkey` is not pinned for the peer raises
`sippy.Security.Sip25519.auth_flow.DowngradeAbortError` and the UAC
ABORTS (no classic Digest fallback when the route requires sip25519).

## Behavior

- **Proactive E4 prechallenge:** the first request of the leg/cycle carries
  an `Authorization` (or `Proxy-Authorization` when a proxy context is
  known) with **only** `algorithm=R25519-SCHNORR-SHA256` +
  `client-challenge=<32 random octets, unpadded base64url>` — no
  realm/uri/username/nonce/response/qop.  The exact client-challenge bytes
  are remembered locally (never read back from the wire) and bound to the
  leg/cycle.
- **Proof gate:** on a 401/407, the peer-pin trust check runs first (pure
  pubkey comparison, no secret), then the provided `server-response` is
  **always** verified against the remembered client-challenge (even when
  the local policy makes the proof optional).  Only after the proof gate
  passes is the client secret touched (derive / base / proof).  Any failure
  (untrusted pin, missing-required, malformed, invalid, unbound) ABORTS —
  no classic fallback, no further retry.
- **Bounded:** at most `R25519_MAX_TX` new R25519 transactions per
  leg/cycle; CANCEL / disconnect / 2xx suppresses further retries and
  drops the remembered state (no stale cross-leg/peer challenge).
  Retransmissions are idempotent by exact transaction identity.
- **Prechallenge-only 2xx does not count as success:** the leg is failed
  (no connection / no registration) — an accepted prechallenge-only request
  is not an authenticated request.

## Config errors (secret-free)

- No `clientkey` → UAC inactive (classic / X behavior fully preserved).
- `clientkey` not 0600-or-stricter, or not exactly 32 octets →
  `Sip25519ConfigError` (startup failure).
- `clientkey` not a canonical nonzero Ristretto scalar (e.g. a random
  X25519-form byte string) → `Sip25519ConfigError` ("not a valid R25519
  canonical nonzero scalar").
- `algos` mixing `R25519-SCHNORR-SHA256` with any X25519 algorithm →
  `Sip25519ConfigError` (one client key cannot serve both key forms).
- `peerkeyfile` pin mismatch (bad pubkey / bad length / no pin for the
  peer) → `Sip25519ConfigError`.
- `require_server_proof` not a boolean token → fail-closed
  `Sip25519ConfigError`.

All error strings are path + reason only (no secret material).

## Limitations

- **Expected realm is challenge-derived; the pin is the trust anchor.**
  The UAC does not pre-configure an expected challenge realm: the realm
  arrives in the challenge, and trust is established purely by the
  pinned server public key for the peer. A pinned server can therefore
  dictate the challenge realm it issues; the pin (not the realm) is the
  trust anchor. This is the documented vacuous realm self-binding
  property (M1): the realm is bound into the proof, but it is not an
  independent trust input.
- **At most one fresh-E4 recovery per scope per leg.** A proofless
  rechallenge of an already-authenticated scope (e.g. a mid-call nonce
  expiry) triggers at most ONE bounded fresh-E4 recovery round-trip per
  scope per leg; a SECOND such rechallenge of the same scope aborts the
  leg. This is deliberate (bounded, no unlimited challenge cycling), not
  a bug.
- **Q1/Q2/Q3 are provisional.** The Q1 identifier names, Q2
  little-endian scalar form, and Q3 raw qop list are provisional
  external-interop values; there is NO external-interop signoff for
  this implementation. Interoperability with other implementations of
  the same draft is not claimed or tested.
