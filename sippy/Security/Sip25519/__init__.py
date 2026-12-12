#
# sippy/Security/Sip25519 — SIP25519 Digest public-key authentication
# protocol support (B2BUA integration).
#
# The offline key-management side (typed v1 / legacy private-key files,
# public-key trust keyfiles, peer pins, the sip25519-key provisioning
# CLI, the bounded Ristretto255 target key-ID search, and the
# X25519/HMAC/R25519 protocol cores) is NOT implemented here: it is the
# standalone `sip25519-km` PyPI package (sip25519_km), pinned in
# requirements.txt.  Sippy registers no competing sip25519-key console
# script (the sip25519-km package provides it).
#
# Kept in the B2BUA (SIP transaction/auth logic, not key management):
#   - auth_flow.py   : challenge/retry flow, UAC/UAS adapters, replay
#                      state, nonce handling
#   - nonce_ext.py   : nonce/replay codec and live nonce table
#   - late_offer.py  : the authenticated offerless INVITE (late offer)
#                      runtime glue for draft section 13 (the shared
#                      proof core is sip25519_km.late_offer): UAC 2xx
#                      offer-proof verification + dialog-ACK
#                      answer-proof (INVITE credentials preserved
#                      unmodified), UAS 2xx Authentication-Info
#                      construction + dialog-ACK verification, fail-
#                      closed policy, no silent fallback
#
# Historical import compatibility is provided by THIN LAZY SHIMS only:
#   - `from sippy.Security.Sip25519 import <name>` resolves through the
#     module-level __getattr__ and imports the corresponding
#     sip25519_km module on first use.
#   - `import sippy.Security.Sip25519.<name>` (bare submodule imports)
#     resolve through sys.modules proxies that defer the actual
#     sip25519_km import to first attribute access.
#   Importing this package therefore loads NOTHING from sip25519_km
#   (and no eddsa); importing auth_flow loads only the X25519-side
#   modules (x25519_algs & friends), exactly as the pre-migration
#   package did.  Ristretto255/CLI/multiprocessing are loaded only when
#   a R25519 or CLI code path is actually used.
#
# The draft (draft-sip-digest-auth-X25519-Ristretto255-Schnorr) is
# authoritative.  Illustrative example values in the draft's section 13
# are syntactic only and MUST NOT be used as crypto vectors.

import importlib as _importlib
import sys as _sys
import types as _types

# Historical names that now live in the sip25519-km package (the
# B2BUA's own modules are auth_flow and nonce_ext).
_SHIMMED = (
    'cli', 'config', 'digest_ext', 'hkdf', 'keyfile', 'keygen',
    'registry', 'ristretto_schnorr', 'transcript', 'trust', 'wire',
    'x25519_algs', 'x25519_hmac_algs',
)


def _real_module(name):
    """Import sip25519_km.<name> once and pin the historical alias."""
    mod = _importlib.import_module('sip25519_km.' + name)
    _sys.modules[__name__ + '.' + name] = mod
    return mod


def __getattr__(name):
    # PEP 562: lazy `from sippy.Security.Sip25519 import <name>`.
    if name in _SHIMMED:
        mod = _real_module(name)
        globals()[name] = mod
        return mod
    raise AttributeError('module %r has no attribute %r' % (__name__, name))


__all__ = list(_SHIMMED) + ['auth_flow', 'nonce_ext']


class _ShimModule(_types.ModuleType):
    """Lazy proxy registered under sippy.Security.Sip25519.<name>.

    Supports `import sippy.Security.Sip25519.<name>` and
    `from sippy.Security.Sip25519.<name> import ...` without importing
    the real module (and its eddsa/multiprocessing dependencies) until
    the first attribute access.  On first access the sys.modules alias
    is replaced by the real sip25519_km module, so later imports get
    the genuine module object (stable identity).
    """

    def __init__(self, name):
        _types.ModuleType.__init__(self, __name__ + '.' + name)
        self.__doc__ = (
            'Historical import shim for sip25519_km.%s '
            '(lazy; see the package __init__).' % name)
        self._km_name = name
        # PEP 562 looks up __getattr__ in the module instance dict, so
        # the bound method must live there (not only on the class).
        self.__getattr__ = self._delegate

    def _delegate(self, attr):
        real = _real_module(self._km_name)
        _sys.modules[self.__name__] = real
        return getattr(real, attr)


# Register the lazy proxies (no sip25519_km import happens here).
for _n in _SHIMMED:
    _sys.modules[__name__ + '.' + _n] = _ShimModule(_n)
del _n
