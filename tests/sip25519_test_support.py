import unittest

try:
    import eddsa
    RISTRETTO_AVAILABLE = hasattr(eddsa, 'schnorr_prove')
    RISTRETTO_SKIP_REASON = None
except ImportError:
    RISTRETTO_AVAILABLE = False
    RISTRETTO_SKIP_REASON = 'eddsa module not installed'
else:
    if not RISTRETTO_AVAILABLE:
        RISTRETTO_SKIP_REASON = 'installed eddsa lacks Ristretto255 Schnorr support'

skipUnlessRistretto = unittest.skipUnless(
    RISTRETTO_AVAILABLE,
    RISTRETTO_SKIP_REASON or 'Ristretto255 not available')


def require_ristretto():
    """Raise unittest.SkipTest if Ristretto255 primitives are unavailable.

    Call this at module level BEFORE importing Ristretto-dependent code
    (e.g. `from eddsa import ristretto255_base, ...` or
    `from sippy.Security.Sip25519 import ristretto_schnorr`).  The
    unittest loader catches the SkipTest and marks the whole module as
    skipped (no per-test skip ceremony needed for pure-Ristretto modules).
    """
    if not RISTRETTO_AVAILABLE:
        raise unittest.SkipTest(
            RISTRETTO_SKIP_REASON or 'Ristretto255 not available')
