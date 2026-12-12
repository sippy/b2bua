# SIP25519 key CLI — v1

**Status: shipped.** The `sip25519-key` commands below are implemented by
the standalone `sip25519-km` PyPI package (pinned in `requirements.txt`
as `sip25519-km==0.1.0`; console script `sip25519-key =
sip25519_km.cli:main`). Sippy re-exports it under the historical
`sippy.Security.Sip25519` names (the `sippy.Security.Sip25519.cli`
module path still resolves); Sippy registers **no** competing
`sip25519-key` console script. The private-key file load/decode is a
single shared path (`sip25519_km.keyfile`, re-exported as
`sippy.Security.Sip25519.keyfile`) used by both the CLI and the runtime
(`clientkey` / `serverkey` loading); see [SIP25519 operations](sip25519-operations.md)
for the file formats and rotation procedure.

## Ownership decision: ship as the sip25519-km package

`sip25519-key` ships as the standalone `sip25519-km` package (the
offline key-management side of SIP25519: keyfile and pin formats,
identity rules, the algorithm registry, and the CLI). It is an offline
provisioning tool: it does not start B2BUA, need a running daemon, or
connect to the management socket, and it has no Sippy dependency. The
B2BUA consumes it for key management and keeps the SIP transaction /
auth-flow logic (challenge/retry, nonce/replay, UA integration).
`py-eddsa` (pinned `eddsa==1.0.0` by the package) remains the
cryptographic dependency, with no Sippy dependency or knowledge of SIP.
A generic key-generation API in `py-eddsa` could be useful to other
consumers later, but neither that API nor a second CLI is required for
this tool.

## Command interface

| Command | Behavior |
| --- | --- |
| `sip25519-key generate --type {x25519,ristretto255} --out PRIVATE` | Generate a new secret and write it in the typed v1 private-key format below. No stdout. |
| `sip25519-key generate --type ristretto255 --out PRIVATE --target-id ID8HEX --max-candidates N [--workers W]` | Bounded multi-process search for a Ristretto255 key whose 8-hex-digit key ID equals `ID8HEX` (see below). No stdout on success; exit `1` (no file) when the bound is exhausted. |
| `sip25519-key public --private PRIVATE [--type {x25519,ristretto255}]` | Print the public key as one canonical unpadded base64url line. Infer the type from the envelope; if `--type` is supplied it must match. Require `--type` for a legacy raw file. |
| `sip25519-key trust-entry --algo ALGORITHM --pubkey PUBLIC --identity IDENTITY` | Print a client trust entry: `keyid=… algo=… pubkey=… identity=…`. |
| `sip25519-key peer-pin --algo ALGORITHM --pubkey PUBLIC --peer PEER` | Print a server pin: `peer=… keyid=… algo=… pubkey=…`. |

`PUBLIC` is the base64url token printed by `public`, not a filename. The two entry commands take public input only, so operators can generate the entry on the relying host without transferring a private key. Entries are emitted one per line to stdout and must be accepted by the corresponding Sippy loader. The key ID is lowercase hex SHA-256 of the **decoded public bytes**, not of the base64url text. Identity and peer arguments must be valid single tokens for the relevant loader; whitespace or control characters must not be able to inject fields or additional records.

X25519 generation uses 32 bytes from the OS CSPRNG and the existing X25519 public-key API. Ristretto255 generation reduces 64 bytes from the OS CSPRNG with `scalar_reduce_wide`, retrying on zero; derivation validates the scalar and uses `schnorr_public_key`. Separate files shall be generated for the two key types. An X25519 key can be used with `X25519-HKDF-SHA256` or `X25519-HMAC-SHA256`; a Ristretto255 key is for `R25519-SCHNORR-SHA256`. The entry commands accept only supported SIP25519 algorithm tokens and validate public key encoding, length, and any key-form checks applicable to that algorithm. They cannot infer how an arbitrary public key was generated; the operator must select the matching algorithm.

## Ristretto255 target key ID (`generate --target-id`)

Some deployments want to be able to *look up* a key by a short tag
(the "SIP key ID"). `generate --target-id` produces a Ristretto255
key whose key ID matches a chosen 8-hex-digit value.

- **Definition.** The key ID is EXACTLY 8 hex digits
  (case-insensitive; leading zeros allowed), defined as the first
  four RAW bytes of `SHA-256` over the **canonical raw public key**
  (the 32-octet Ristretto255 encoding). It is NOT the leading bytes
  of the public key itself and NOT of any encoded form (base64url /
  hex). `sip25519-key public` prints the public key; the ID is the
  first 8 hex characters of the SHA-256 of its decoded 32 raw octets
  (lowercase).
- **Lookup hint only.** The ID is operator metadata for finding and
  referencing a key (a 32-bit tag). It is **not** an authentication
  factor and provides no security: the protocol authenticates the
  full 32-octet public key (challenge/response binds the whole
  public key), and two different keys can share an ID
  (birthday collision in 32 bits). Trust files, pins, and the
  runtime never accept an 8-digit ID as a substitute for the public
  key.
- **Search model.** The search runs a pool of CPU processes
  (`--workers W`; default: available CPU count, honoring the process
  CPU affinity via `sched_getaffinity` when the platform provides
  it). Every worker draws candidates **independently from its own OS
  CSPRNG stream** — there is no deterministic seed, and no
  user-accessible way to make a production run reproducible.
  `--max-candidates N` is a hard **aggregate** bound: the total
  number of candidates tested across all workers never exceeds N,
  and the CLI requires it for `--target-id` (no unbounded
  chosen-ID jobs exist). Expected work for a random 32-bit ID is
  ~2^32 candidates; size N accordingly.
- **Outcome.** On success the winning key passes a winner
  re-derivation check in the parent (canonical nonzero scalar,
  public-key derivation, ID match) and is written through the normal
  atomic no-clobber `0600` keyfile path; nothing is printed. If the
  bound is exhausted, the command exits `1` with a secret-free
  message and writes **nothing** (no file, no staging). Ctrl-C (SIGINT)
  terminates all workers cleanly, prints `interrupted`, exits `130`,
  and writes nothing. A crashing worker aborts the whole job the same
  way (exit `1`, no partial output). Usage errors (bad ID, zero/negative
  bound or worker count, `--target-id` on x25519, bound/workers without
  a target) exit `2`.
- **Reproducible testing.** The test suite drives a deterministic
  **test-only** seeded candidate sequence (`keygen.search(..., seed=)`;
  the CLI never passes a seed, so the deterministic mode is not
  reachable from the command line). One pinned seed has its first
  match at candidate ordinal 3 within a 10,000-candidate bound (the
  two-worker path and one-worker replay are covered by the fast
  tests); another pinned seed has its first match at exactly
  candidate ordinal 1,000,000, which the opt-in long test
  (`SIP25519_KEYGEN_LONG=1`) re-verifies with limited parallelism
  (proving no earlier match) and replays twice with one worker (same
  key, same ID).

## Private-key file format and compatibility

New files use a versioned, Sippy-specific PEM-style envelope. The only metadata is the key type and format version, both in the label. The exact v1 labels are `SIPPY X25519 PRIVATE KEY V1` and `SIPPY RISTRETTO255 PRIVATE KEY V1`. For example, the Ristretto255 layout is:

```text
-----BEGIN SIPPY RISTRETTO255 PRIVATE KEY V1-----
<44 characters of standard padded base64>
-----END SIPPY RISTRETTO255 PRIVATE KEY V1-----
```

The body encodes exactly 32 secret bytes using standard base64 (`+`, `/`, and one trailing `=`), not the unpadded base64url used for public output. The encoding must be canonical. Writers emit three ASCII lines with LF and a final newline; readers accept LF or CRLF, with or without a final newline. Require matching labels and reject unknown types or versions, additional fields, extra text, and multiple blocks. This is **not PKCS#8**, does not promise OpenSSL interoperability, and does **not encrypt** the key. SIP algorithm names, identities, realms, and peers are not stored in the envelope; public keys and key IDs are derived rather than stored.

Keep existing 32-byte raw files readable without migration. The CLI requires `--type` when reading raw bytes; the runtime takes the expected key type from the configured SIP algorithm(s). For an armored file, both the CLI and runtime reject a type mismatch, and a file beginning with `-----BEGIN ` is never retried as raw if envelope parsing fails. The raw format has no type metadata, so a legacy file cannot provide this mismatch check. `generate` writes only the typed format in v1. The CLI and runtime loader support must ship together so generated files are usable as `clientkey` or `serverkey`.

## File handling and failure behavior

- Generate with mode `0600` or stricter from the first write. Publish the destination only after writing the complete key (unique private staging file in the same operator-controlled directory, published by an atomic no-clobber hard link — `link(2)` needs the same filesystem, which always holds since staging sits in the destination's own directory); never overwrite an existing path or follow a destination symlink, and a racing path published before ours always wins and is preserved. Clean up the private staging file on failure. Use an operator-controlled directory.
- Read only regular private files with the same permission and format requirements as the runtime loader. Check the opened file, not just the path. No private input via argv or stdin; no private output via stdout, logs, or diagnostics.
- Public-output commands print exactly one newline-terminated line on success. Exit `0` on success, `2` for usage errors, and `1` for validation or I/O failures. Errors go to stderr without including key material; failures must not emit a usable-looking partial record.
- Do not edit trust files, pin files, or configuration in place. Do not revoke keys or reload the daemon. Operators stage and review the generated lines, then use the existing dual-key/dual-pin rotation and reload procedure.

## Example: stage a new R25519 server key and pin

On the server, in a private directory:

```sh
sip25519-key generate --type ristretto255 --out server-next.key
sip25519-key public --private server-next.key
```

Transfer only the printed public value to the peer operator through an authenticated channel. On the peer, with that value in `SERVER_PUBLIC`:

```sh
sip25519-key peer-pin --algo R25519-SCHNORR-SHA256 \
  --pubkey "$SERVER_PUBLIC" --peer example.net
```

Review and add the new pin alongside the old one before switching `serverkey`; follow the [rotation order](sip25519-operations.md#3-rotation-and-revocation-procedure-no-in-band-protocol). For a client rotation, use `trust-entry` with the existing client identity instead.

To generate a R25519 key with a chosen 8-hex-digit lookup ID (see
[Ristretto255 target key ID](#ristretto255-target-key-id-generate---target-id)):

```sh
sip25519-key generate --type ristretto255 --out next.key \
  --target-id 8f531590 --max-candidates 5000000000 --workers 8
sip25519-key public --private next.key   # whose SHA-256 starts 8f531590
```

If the bound is exhausted the command exits `1` and writes nothing;
run it again (the search is stateless) or raise the bound.

## Acceptance checks for implementation

- Both generated secret types load in the runtime and derive the same public bytes as its corresponding algorithm API. Generation keeps the private file owner-only even under a permissive umask.
- Legacy raw files still load in the runtime. The CLI requires an explicit type for raw input, infers the type for armored input, and rejects a conflicting explicit type. The runtime rejects an armored key of the wrong type for either `clientkey` or `serverkey`.
- Malformed envelopes (including unknown versions, mismatched labels, extra blocks, and noncanonical base64) are rejected without falling back to raw decoding.
- Trust and pin output round-trip through the actual loaders, with canonical unpadded base64url and matching key IDs. Distinct keys can coexist for the same identity or peer during rotation.
- Existing destinations, symlink destinations, insecure private inputs, wrong lengths, zero/noncanonical Ristretto scalars, invalid public values, unsupported algorithms, and malformed tokens fail cleanly. No test or command prints private bytes.
