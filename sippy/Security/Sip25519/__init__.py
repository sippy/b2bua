#
# sippy/Security/Sip25519 — SIP25519 Digest public-key authentication
# protocol support.
#
# Shared foundations:
#   - transcript.py   : byte-exact Transcript framing per draft §5
#   - hkdf.py        : HKDF-SHA256 (RFC 5869), stdlib-only
#   - digest_ext.py  : strict extension-parameter parsing/validation
#                      (server-pubkey, client-pubkey, client-challenge,
#                      server-response), pre-challenge shape detection
#   - registry.py    : independent auth-strategy registry (classic Digest
#                      registry in sippy.SipAuthorization is untouched)
#   - trust.py       : scoped public-key trust / identity lookup, peer pins,
#                      keyfile format, private-credential references
#   - config.py      : opt-in configuration plumbing (default: radius,
#                      classic behavior unchanged)
#
# Protocol cores, nonce/replay state and SIP integration are separate from
# these foundations; importing the package does not load eddsa.
#
# The draft (draft-sip-digest-auth-X25519-Ristretto255-Schnorr, pinned
# efccf8ca) is authoritative. Illustrative example values in the draft's
# section 13 are syntactic only and MUST NOT be used as crypto vectors.
#
