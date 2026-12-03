#
# Tests for sippy.Security.Sip25519.registry: strategy interface
# (challenge_fields/response_gen/verify/nonce_version), independent frozen
# shared-registry snapshots, intentionally extensible fresh registries, and
# classic Digest registry isolation.
#

import unittest

from sippy.SipAuthorization import _HASH_FUNC, IsDigestAlgSupported
from sippy.Security.Sip25519 import registry
from sippy.Security.Sip25519.registry import (
    AuthStrategy, AuthStrategyRegistry, RegistryError, StrategyNotImplemented,
    X25519_HKDF_SHA256, X25519_HMAC_SHA256, R25519_SCHNORR_SHA256,
    STATUS_UNIMPLEMENTED, STATUS_IMPLEMENTED)


class TestRegistry(unittest.TestCase):
    def test_default_tokens_registered_unimplemented(self):
        reg = registry.strategy_registry()
        for tok in (X25519_HKDF_SHA256, X25519_HMAC_SHA256,
                    R25519_SCHNORR_SHA256):
            self.assertTrue(reg.is_known(tok))
            self.assertFalse(reg.is_supported(tok))
            s = reg.get(tok)
            self.assertIsNotNone(s)
            self.assertEqual(s.status, STATUS_UNIMPLEMENTED)
            # No fabricated nonce convention: step 1 leaves it None.
            self.assertIsNone(s.nonce_version)

    def test_default_tokens_remain_unusable(self):
        """All default tokens stay unusable after the fix: generating or
        verifying raises StrategyNotImplemented (fail-closed)."""
        reg = registry.strategy_registry()
        for tok in (X25519_HKDF_SHA256, X25519_HMAC_SHA256,
                    R25519_SCHNORR_SHA256):
            s = reg.get(tok)
            with self.assertRaises(StrategyNotImplemented):
                s.response_gen(None, None, 'INVITE', 'sip:x', 'auth', b'')
            with self.assertRaises(StrategyNotImplemented):
                s.verify(None, None, None)

    def test_plan_shape_challenge_fields(self):
        reg = registry.strategy_registry()
        self.assertEqual(
            reg.get(X25519_HKDF_SHA256).challenge_fields, ('server-pubkey',))
        self.assertEqual(
            reg.get(X25519_HMAC_SHA256).challenge_fields, ('server-pubkey',))
        self.assertEqual(
            reg.get(R25519_SCHNORR_SHA256).challenge_fields,
            ('server-pubkey', 'server-response'))

    def test_exact_case_sensitive_matching_no_aliases(self):
        reg = registry.strategy_registry()
        self.assertIsNone(reg.get('x25519-hkdf-sha256'))
        self.assertFalse(reg.is_known('X25519-HKDF-SHA256 '))
        self.assertFalse(reg.is_known('X25519-HKDF-SHA256v2'))
        self.assertFalse(reg.is_known('MD5'))
        self.assertFalse(reg.is_known(None))

    def test_register_and_duplicate_in_fresh(self):
        reg = AuthStrategyRegistry()
        reg.register(AuthStrategy('Test-1', STATUS_UNIMPLEMENTED))
        self.assertTrue(reg.is_known('Test-1'))
        with self.assertRaises(RegistryError):
            reg.register(AuthStrategy('Test-1', STATUS_UNIMPLEMENTED))
        with self.assertRaises(RegistryError):
            AuthStrategy('Test-1', 'bogus-status')

    def test_implemented_status_is_usable_flag(self):
        s = AuthStrategy('X', STATUS_IMPLEMENTED)
        self.assertTrue(s.implemented)
        self.assertFalse(AuthStrategy('Y', STATUS_UNIMPLEMENTED).implemented)

    def test_strategy_validation(self):
        with self.assertRaises(RegistryError):
            AuthStrategy('', STATUS_UNIMPLEMENTED)
        with self.assertRaises(RegistryError):
            AuthStrategy('bad name!', STATUS_UNIMPLEMENTED)
        with self.assertRaises(RegistryError):
            AuthStrategy('X', STATUS_UNIMPLEMENTED, challenge_fields='server-pubkey')
        with self.assertRaises(RegistryError):
            AuthStrategy('X', STATUS_UNIMPLEMENTED, challenge_fields=('a', 'a'))
        with self.assertRaises(RegistryError):
            AuthStrategy('X', STATUS_UNIMPLEMENTED, nonce_version=-1)
        with self.assertRaises(RegistryError):
            AuthStrategy('X', STATUS_UNIMPLEMENTED, nonce_version=True)
        s = AuthStrategy('X', STATUS_UNIMPLEMENTED, challenge_fields=('a',),
                         nonce_version=1)
        self.assertEqual(s.nonce_version, 1)
        self.assertEqual(s.challenge_fields, ('a',))


class TestSharedRegistryContract(unittest.TestCase):
    """The shared registry is frozen; strategy_registry() returns
    independent frozen snapshots; fresh registries are intentionally
    extensible."""

    def test_default_registry_frozen(self):
        reg = registry.default_registry()
        self.assertTrue(reg.frozen)
        with self.assertRaises(RegistryError):
            reg.register(AuthStrategy('New-1', STATUS_UNIMPLEMENTED))

    def test_snapshot_is_frozen_and_independent(self):
        a = registry.strategy_registry()
        b = registry.strategy_registry()
        self.assertTrue(a.frozen)
        self.assertTrue(b.frozen)
        self.assertIsNot(a, b)
        with self.assertRaises(RegistryError):
            a.register(AuthStrategy('New-1', STATUS_UNIMPLEMENTED))
        # Snapshots are disjoint from each other and from the master:
        # registering into a FRESH registry must not leak into any of them.
        fresh = AuthStrategyRegistry()
        fresh.register(AuthStrategy('Fresh-1', STATUS_UNIMPLEMENTED))
        self.assertFalse(a.is_known('Fresh-1'))
        self.assertFalse(b.is_known('Fresh-1'))
        self.assertFalse(registry.is_registered('Fresh-1'))

    def test_fresh_registry_extensible_until_frozen(self):
        reg = AuthStrategyRegistry()
        self.assertFalse(reg.frozen)
        reg.register(AuthStrategy('Test-1', STATUS_IMPLEMENTED))
        self.assertTrue(reg.is_supported('Test-1'))
        reg.freeze()
        self.assertTrue(reg.frozen)
        with self.assertRaises(RegistryError):
            reg.register(AuthStrategy('Test-2', STATUS_UNIMPLEMENTED))

    def test_copy_preserves_state(self):
        reg = AuthStrategyRegistry()
        reg.register(AuthStrategy('Test-1', STATUS_UNIMPLEMENTED))
        reg.freeze()
        snap = reg.copy()
        self.assertTrue(snap.frozen)
        self.assertTrue(snap.is_known('Test-1'))
        with self.assertRaises(RegistryError):
            snap.register(AuthStrategy('Test-2', STATUS_UNIMPLEMENTED))

    def test_snapshot_isolation_status_mutation(self):
        # Attribute mutation through one snapshot
        # must not make another snapshot or the default supported; the
        # original global registry remains unimplemented.
        x, y = registry.strategy_registry(), registry.strategy_registry()
        tok = X25519_HKDF_SHA256
        self.assertIsNot(x.get(tok), y.get(tok))
        x.get(tok).status = STATUS_IMPLEMENTED
        self.assertTrue(x.is_supported(tok))          # local to x's copy
        self.assertFalse(y.is_supported(tok))         # y unaffected
        self.assertEqual(
            registry.default_registry().get(tok).status, STATUS_UNIMPLEMENTED)
        self.assertFalse(
            registry.default_registry().is_supported(tok))
        self.assertEqual(
            registry.strategy_registry().get(tok).status, STATUS_UNIMPLEMENTED)
        self.assertEqual(
            registry.is_registered(tok), True)        # registration intact

    def test_snapshot_isolation_docstring_and_repr_untouched(self):
        x = registry.strategy_registry()
        tok = X25519_HKDF_SHA256
        doc_before = x.get(tok).doc
        x.get(tok).doc = 'mutated'
        self.assertEqual(
            registry.default_registry().get(tok).doc, doc_before)
        self.assertEqual(
            registry.strategy_registry().get(tok).doc, doc_before)

    def test_copy_preserves_subclass_type(self):
        # Subclass strategies are preserved (not flattened) by copy().
        class MyStrategy(AuthStrategy):
            def verify(self, authorization, trust_result, nonce_state):
                return 'verified-by-subclass'

        reg = AuthStrategyRegistry()
        reg.register(MyStrategy('Sub-1', STATUS_IMPLEMENTED,
                                challenge_fields=('server-pubkey',)))
        snap = reg.copy()
        s = snap.get('Sub-1')
        self.assertIsNotNone(s)
        self.assertIs(type(s), MyStrategy)
        self.assertEqual(s.verify(None, None, None), 'verified-by-subclass')
        # attribute isolation through the subclass instance
        s.status = STATUS_UNIMPLEMENTED
        self.assertTrue(reg.is_supported('Sub-1'))
        self.assertFalse(snap.is_supported('Sub-1'))

    def test_token_alphabet_positive(self):
        # RFC 3261 section 25.1 special characters, spelled out as an
        # independent list (NOT copied from the implementation literal):
        #   - . ! % * _ + chr(96) chr(39) ~   (backtick and apostrophe)
        allowed = ['-', '.', '!', '%', '*', '_', '+', chr(96), chr(39), '~']
        for ch in allowed:
            AuthStrategy('a%sb' % ch, STATUS_UNIMPLEMENTED)
        # Explicit apostrophe acceptance:
        AuthStrategy("a'b", STATUS_UNIMPLEMENTED)
        for tok in (X25519_HKDF_SHA256, X25519_HMAC_SHA256,
                    R25519_SCHNORR_SHA256):
            AuthStrategy(tok, STATUS_UNIMPLEMENTED)
        AuthStrategy('A1b2-C3.d4', STATUS_UNIMPLEMENTED)
        # The implementation alphabet must equal the RFC 3261 set exactly:
        from sippy.Security.Sip25519.registry import _TOKEN_CHARS
        expected = frozenset(allowed) | frozenset(
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
            'abcdefghijklmnopqrstuvwxyz'
            '0123456789')
        self.assertEqual(_TOKEN_CHARS, expected)

    def test_token_alphabet_negative(self):
        # Explicitly NOT allowed by RFC 3261 token: DQUOTE, parentheses,
        # comma, #, $, &, |, plus ^, space, non-ASCII, empty.
        for bad in ('"', '(', ')', ',', '#', '$', '&', '|', '^',
                    ' ', 'a b', '\u00e9x', ''):
            with self.assertRaises(RegistryError, msg=repr(bad)):
                AuthStrategy(bad, STATUS_UNIMPLEMENTED)


class TestClassicRegistryUntouched(unittest.TestCase):
    def test_classic_hash_func_unchanged(self):
        for alg in ('MD5', 'MD5-sess', 'SHA-256', 'SHA-256-sess'):
            self.assertIn(alg, _HASH_FUNC)
        # No sip25519 token leaked into the classic hash registry (E11).
        for tok in (X25519_HKDF_SHA256, X25519_HMAC_SHA256,
                    R25519_SCHNORR_SHA256):
            self.assertNotIn(tok, _HASH_FUNC)
        self.assertTrue(IsDigestAlgSupported('MD5'))
        self.assertFalse(IsDigestAlgSupported(X25519_HKDF_SHA256))
        self.assertFalse(IsDigestAlgSupported('bogus'))


if __name__ == '__main__':
    unittest.main()
