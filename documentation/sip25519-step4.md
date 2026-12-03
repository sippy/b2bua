# SIP25519 — Step 4 (b2bua-m2 / ST4): production REGISTER wiring

Turn: `b2bua-m2-ST4-register-wiring-20261120`. Base: `fde0923`
(mainline, includes accepted ST2b, tag `st/sip25519/b2bua/M2-ST2b`).

## Scope

Close the previously deferred M2 production REGISTER caller: give
`apps/iot/IoTUAS.py` (the `pel_collect.py` IoTUAS deployment) a usable
opt-in SIP25519 registration path that reuses `SipRegistrationAgent`
and `Sip25519UACAdapter` (no protocol-code duplication). No Ristretto
pre-challenge (plan 5 remainder). No HMAC/Ristretto work.

## Changes

### 1. `apps/iot/IoTUAS.py` — opt-in sip25519 REGISTER

`IoTUAS.__init__(global_config, authname, authpass, sip25519_config=None)`:

- `sip25519_config=None` (the default, and the only value when the
  `--sip25519-config` flag is absent) → **exactly** the old classic
  behavior: the `SipRegistrationAgent` is constructed with
  `sip25519_uac=None`, no implicit configuration on any route.
- With a config object, the adapter is built via the shared
  helper `sippy.Security.Sip25519.config.sip25519_uac_config`
  (clientkey 0600/32-octet check, peer-pin parsing, no key logging)
  and bound to the **actual REGISTER next hop** (`nh_addr` host) for
  the peer-pin lookup. It is passed to the agent, which owns the
  adapter for the process lifetime (the `self.ragent` reference is
  kept for lifecycle cleanup).
- Configured but invalid credentials/pins **fail closed**:
  `Sip25519ConfigError` (secret-free: path/reason only, never key
  material) propagates to the caller; the process must exit, not
  silently downgrade to classic. A configured file without a
  `clientkey` also fails closed (no implicit classic fallback).

### 2. `apps/iot/pel_collect.py` — `--sip25519-config` entry point

New optional long option `--sip25519-config FILE` (alias `-S`). It
loads the file with the shared b2bua parser (`MyConfigParser`,
`[sip25519]` section) via `load_sip25519_config(path)` and passes the
result to `IoTUAS`. Missing/section-less file → secret-free error,
exit 1; a syntactically valid INI with an unknown/invalid `[sip25519]`
option also fails closed with an accurate message ("unknown or
invalid [sip25519] option") that does not echo the untrusted option
name, while a malformed INI is reported as such. No flag → no config
object → old behavior. The dict `global_config` used by the IoTUAS/TM
is unchanged (the sip25519 config is a separate parser object, exactly
like the b2bua `CallMap` consumes `[sip25519]`).

### 3. `sippy/MyConfigParser.py` — sip25519 UAC options

The `[sip25519]` section option table gains the two UAC options the
shared helper `sip25519_uac_config` already reads (`clientkey`,
`username`), so a production config file can carry them through the
shared parser's validation. No other parser behavior changed.

### 4. `sippy/SipRegistrationAgent.py` — 407 emits Proxy-Authorization

The sip25519 407 retry branch appended the adapter-built
`SipAuthorization` under the name `proxy-authorization`, but the body
serializes with its canonical name `Authorization` on the wire (the
INVITE 407 path in `UA.genRequest` already wraps it). The agent now
wraps the header in `SipProxyAuthorization` for 407, so the retry
REGISTER carries `Proxy-Authorization` on the wire (wire-verified by
the ST4 tests). The classic 407 branch is untouched.

## Runnable configuration

`pel_collect.py` (the production IoTUAS):

```
pel_collect.py -l <sip-bind> [-p <sip-port>] -n <next-hop[:port>] \
  [-u authname [-P authpass]] --sip25519-config /etc/sip25519-client.ini
```

`/etc/sip25519-client.ini`:

```ini
[sip25519]
; long-term X25519 client private key: 32 raw octets, mode 0600
clientkey = /etc/sip25519/client.key
; peer pins for the REGISTER next hop (mode 0600), one per line:
;   peer=<realm-or-host> keyid=<sha256-hex> algo=X25519-HKDF-SHA256 \
;   pubkey=<b64url>
peerkeyfile = /etc/sip25519/peers.keys
; optional username to sign with (absent => username-absent trust)
username = alice
```

With no `--sip25519-config`, `pel_collect.py` runs exactly as before
(classic Digest registration when `-u/-P` are given).

## Tests (`tests/test_sip25519_register_iotuas.py`, 8 tests)

Real UDP REGISTER through the **production IoTUAS initialization path**
(`IoTUAS.__init__` → `SipRegistrationAgent` → `SipTransactionManager`
→ real UDP), with a real UDP REGISTER server that answers challenges
with real `Sip25519Authenticator` challenges and only 200-OKs a
REGISTER after a full `verify()` ACCEPT over the exact wire octets.
The ONLY stub is the absent `rtpsynth` hardware library (the cause of
the 4 known rtpsynth loader errors; unrelated to the REGISTER path).
It is installed ONLY when the real library is genuinely absent
(`importlib.util.find_spec('rtpsynth') is None`) and ONLY for the
duration of the IoTUAS/RTPGen/pel_collect imports, then removed from
`sys.modules` (scoped, not process-wide) so it can never shadow a real
installed rtpsynth or leak into later test modules. IoTUAS, the
registration agent, the TM and the crypto run for real.

1. `test_register_401_success_via_iotuas_init` — REGISTER 401 →
   authenticated retry → 200 through the production init path; the
   accepted REGISTER carries the real X25519-HKDF-SHA256 Authorization
   (server ACCEPTs only after full crypto verify); no client key
   material in the logs.
2. `test_register_407_proxy_authorization` — 407 retry carries
   `Proxy-Authorization` on the wire (no standalone Authorization);
   full crypto verify ACCEPTs.
3. `test_register_pinned_key_rejection` — challenge key not pinned for
   the next hop → adapter refuses (no secret op) → `rfail_cb` fires,
   exactly 1 REGISTER (no retry), no downgrade.
4. `test_register_classic_only_no_downgrade` — 401 offering only a
   classic MD5 challenge on a sip25519-configured route → `rfail_cb`
   fires, exactly 1 REGISTER, no classic retry (no downgrade).
5. `test_register_retry_bound` — a server that never accepts: exactly
   1 + 3 REGISTERs (the bound), then `rfail_cb`.
6. `test_no_flag_classic_behavior` — no flag: the agent has no
   sip25519 adapter; a classic Digest 401 is answered with classic MD5
   `Authorization` and registration completes (old behavior preserved).
7. `test_config_entry_point` — the config entry point with temp 0600
   credentials loads through the shared parser/helper; a 0644
   clientkey, a missing file, a section-less file, and a
   clientkey-less config all fail closed with secret-free errors (no
   key material in any error message). An unknown/typo'd `[sip25519]`
   option fails closed with an accurate message that does not echo the
   untrusted option name.
8. `test_rtpsynth_stub_scoping` — the rtpsynth stub leaves no
   module-global `sys.modules` entry behind (no leak into later test
   modules) and does not shadow a real installed rtpsynth (verified
   via `importlib.util.find_spec`).

## Verification (post-ST4-FIX1)

- `python -B -m unittest tests.test_sip25519_register_iotuas` →
  **Ran 8, OK** (current worktree cwd; `python -B` in `R/venv-m2`).
- `python -B -m unittest discover -s tests -p "test_sip25519*.py"` →
  **Ran 263, OK** (ST1 203 + ST2a 23 + ST2a-FIX1 6 + ST2a-FIX2 9 + ST3
  14 + ST4 8 = 263); see `evidence/test-commands-and-output.txt`.
- `python -B -m unittest discover -s tests` → full suite; the 4
  pre-existing `rtpsynth` loader errors remain, distinguished from
  real failures (the ST4 tests stub `rtpsynth` only when it is absent
  and only for the production-caller imports, and do not mask the
  other 4, which live in unrelated test modules).
- `git diff --check` clean. No secrets in the diff (test keys are
  `os.urandom` at runtime).

## Remaining limitations (precise)

- Q1 provisional status is preserved: this is internal b2bua↔b2bua
  registration interoperability with real crypto on both sides; it is
  NOT independent external interop and NOT M2 sign-off.
- The peer pin must be configured for the REGISTER next hop
  (`nh_addr` host); a pin for a different peer does not satisfy the
  check (fail closed).
- `pel_collect.py` is the only production caller wired in this turn;
  other potential REGISTER callers (if any are introduced) must
  receive the adapter the same way (`SipRegistrationAgent(...,
  sip25519_uac=...)` or via the shared config helper).
- The 60 s slow re-register on the failure path (existing agent
  behavior) is unchanged: after a fail-closed outcome the agent
  re-registers in 60 s and fails again (bounded per attempt).
- Ristretto pre-challenge (R25519) is not implemented (plan 5
  remainder); the challenge-response flow is the supported path.
- Key lifetime/rotation beyond dual-key trust entries remains plan 11.
- `_unparsed400` (ST3) is NOT reachable from the current parser:
  header-level parse failures do not raise `SipParseError` at all and
  are still dropped (pre-existing, unchanged); it is retained for a
  future parser change. Only the body-level `SipParseError` 400 path
  is the verified one (see step3.md 6b).
- Legacy character-count CL compatibility is limited to the clean
  CRLF-tail repair cases; character-splitting shortfalls are 400
  (see step3.md §6).
