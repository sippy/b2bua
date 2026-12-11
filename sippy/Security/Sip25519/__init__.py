#
# sippy/Security/Sip25519 — SIP25519 Digest public-key authentication
# protocol support (B2BUA integration).
#
# The offline key-management side (typed v1 / legacy private-key files,
# public-key trust keyfiles, peer pins, the sip25519-key provisioning
# CLI, the bounded Ristretto255 target key-ID search, and the
# X25519/HMAC/R25519 protocol cores) is NOT implemented here: it is the
# standalone `sip25519-km` PyPI package (sip25519_km), pinned in
# requirements.txt.  This package re-exports it under the historical
# sippy.Security.Sip25519 import names so existing imports keep working
# (module-level re-exports AND sys.modules aliases, so both
# `from sippy.Security.Sip25519 import keyfile` and
# `import sippy.Security.Sip25519.keyfile` resolve to the package's
# modules).  The B2BUA owns no copy of the provisioning implementation
# and registers no competing sip25519-key console script (the
# sip25519-km package provides it).
#
# Kept in the B2BUA (SIP transaction/auth logic, not key management):
#   - auth_flow.py   : challenge/retry flow, UAC/UAS adapters, replay
#                      state, nonce handling
#   - nonce_ext.py   : nonce/replay codec and live nonce table
#
# The draft (draft-sip-digest-auth-X25519-Ristretto255-Schnorr) is
# authoritative.  Illustrative example values in the draft's section 13
# are syntactic only and MUST NOT be used as crypto vectors.
#
# sip25519-km is a declared dependency (requirements.txt), so re-exporting
# its protocol modules here pulls in eddsa on first import of this
# package; the lazy-eddsa discipline is preserved inside sip25519_km
# itself.

import sys as _sys

from sip25519_km import (
    config,
    digest_ext,
    hkdf,
    keyfile,
    registry,
    ristretto_schnorr,
    transcript,
    trust,
    wire,
    x25519_algs,
    x25519_hmac_algs,
)
# The provisioning CLI (generate / public / trust-entry / peer-pin /
# target-id search) lives in sip25519-km; re-exported under the
# historical name only.  It is NOT re-registered as a console script
# here (the sip25519-km package owns the sip25519-key entry point).
from sip25519_km import cli, keygen

# Full import-path compatibility: `import sippy.Security.Sip25519.<mod>`
# (and `from sippy.Security.Sip25519.<mod> import ...`) resolves to the
# sip25519_km module objects.
for _name in ('cli', 'config', 'digest_ext', 'hkdf', 'keyfile', 'keygen',
              'registry', 'ristretto_schnorr', 'transcript', 'trust',
              'wire', 'x25519_algs', 'x25519_hmac_algs'):
    _sys.modules[__name__ + '.' + _name] = globals()[_name]
del _name, _sys
