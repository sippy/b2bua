#
# Ristretto255 availability gate for the B2BUA test suite.
#
# STRICT (no silent skips): the B2BUA pins sip25519-km, which in turn
# pins eddsa==1.0.0 (py-eddsa) -- the release that provides the
# Ristretto255 Schnorr primitives (schnorr_prove / schnorr_verify /
# scalar_reduce_wide / ristretto255_*).  If the installed eddsa does
# not, that is a broken dependency environment and the suite must
# FAIL (the historical skip behaviour existed for the pre-1.0 wheels,
# which are no longer installable through the pin).
#
# NOTE: the released-eddsa-0.9.0 compatibility test
# (test_sip25519_r25519_uas.TestReleasedWheelCompatibility) is a
# separate, explicitly-expected skip: it exercises a locally kept
# 0.9.0 wheel artifact and skips only when that artifact is not
# present in the checkout (it never runs in a fresh CI checkout).
#

import unittest

try:
    import eddsa
    RISTRETTO_AVAILABLE = hasattr(eddsa, 'schnorr_prove')
    RISTRETTO_SKIP_REASON = None if RISTRETTO_AVAILABLE else (
        'installed eddsa lacks Ristretto255 Schnorr support '
        '(expected: the pinned eddsa==1.0.0 via sip25519-km provides it)')
except ImportError:
    RISTRETTO_AVAILABLE = False
    RISTRETTO_SKIP_REASON = 'eddsa module not installed (sip25519-km ' \
                            'pins eddsa==1.0.0)'


def _require_ristretto():
    """Fail (never skip) when Ristretto255 support is unavailable."""
    if not RISTRETTO_AVAILABLE:
        raise RuntimeError(
            'strict Ristretto255 gate failed: %s' % RISTRETTO_SKIP_REASON)


def require_ristretto():
    """Call at module level before importing Ristretto-dependent code.

    A missing Ristretto255 environment is a hard failure, not a skip:
    the unittest loader turns the RuntimeError into a module error."""
    _require_ristretto()


def skipUnlessRistretto(test_item):
    """Strict gate (name kept for the existing call sites): runs the
    test only in a valid environment and FAILS instead of silently
    skipping when the Ristretto255 primitives are unavailable."""
    _require_ristretto()
    return test_item
