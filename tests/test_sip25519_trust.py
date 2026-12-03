#
# Tests for sippy.Security.Sip25519.trust: scoped public trust, identity
# lookup (username present/absent), realm isolation, peer pins, keyfile
# parsing, private-credential references, and secret-safe repr/errors.
#

import unittest

from sippy.Security.Sip25519 import trust
from sippy.Security.Sip25519.trust import (
    TrustEntry, TrustError, PublicTrustStore, PeerPins, keyid_of,
    parse_keyfile, PrivateCredentialRef, CredentialActivationError)

PK1 = bytes(range(1, 33))
PK2 = bytes(range(2, 34))
PK3 = bytes(range(3, 35))
KID1 = 'ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9'
KID2 = '6f103f3d9ba4c7e4d49642fb221098b83bcf07ac955063cb28f093eab38c5444'
B64_1 = 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA'
B64_2 = 'AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE'
B64_3 = 'AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI'

ALGO = 'X25519-HKDF-SHA256'


def keyfile_line(pk, kid, identity, algo = ALGO):
    b64 = trust.b64url_encode_canonical(pk)
    return 'keyid=%s algo=%s pubkey=%s identity=%s' % (kid, algo, b64, identity)


class TestKeyid(unittest.TestCase):
    def test_keyid_of(self):
        self.assertEqual(keyid_of(PK1), KID1)
        self.assertEqual(keyid_of(PK2), KID2)

    def test_keyid_length_checked(self):
        with self.assertRaises(TrustError):
            keyid_of(b'\x01' * 31)
        with self.assertRaises(TrustError):
            keyid_of(b'\x01' * 33)


class TestPublicTrustStore(unittest.TestCase):
    def _store(self):
        s = PublicTrustStore()
        s.add(TrustEntry('sip.example.net', 'alice', PK1, ALGO))
        s.add(TrustEntry('sip.example.net', 'bob', PK2, ALGO))
        # username-absent account bound to PK3 in the same realm
        s.add(TrustEntry('sip.example.net', None, PK3, ALGO))
        # same key in another realm (rotation/dual-realm case)
        s.add(TrustEntry('sip.other.net', 'alice', PK1, ALGO))
        return s

    def test_username_present_exact_match(self):
        s = self._store()
        self.assertTrue(s.verify_username('sip.example.net', 'alice', PK1))
        self.assertFalse(s.verify_username('sip.example.net', 'alice', PK2))
        self.assertFalse(s.verify_username('sip.example.net', 'ghost', PK1))
        self.assertFalse(s.verify_username('sip.example.net', 'alice', b'\x00' * 32))

    def test_realm_isolation(self):
        s = self._store()
        # PK1 is trusted for alice in sip.other.net but NOT in
        # sip.example.net under a different identity.
        self.assertFalse(s.verify_username('sip.example.net', 'carol', PK1))
        self.assertTrue(s.verify_username('sip.other.net', 'alice', PK1))
        # And a key trusted in one realm is not valid in another under the
        # same username unless explicitly bound there.
        self.assertFalse(s.verify_username('sip.example.net', 'alice', PK3))

    def test_username_absent_lookup(self):
        s = self._store()
        # PK3 is an identity-less account: known key, no named identity.
        self.assertIsNone(s.lookup_identity('sip.example.net', PK3))
        self.assertTrue(s.verify('sip.example.net', None, PK3))
        # PK1 is bound to 'alice' in the realm: a username-absent
        # presentation of PK1 is identified as alice by local policy
        # (draft 6) -> trusted.
        self.assertEqual(s.lookup_identity('sip.example.net', PK1), 'alice')
        self.assertTrue(s.verify('sip.example.net', None, PK1))
        # Unknown key in the realm -> not trusted.
        self.assertIsNone(s.lookup_identity('sip.example.net', b'\x00' * 32))
        self.assertFalse(s.verify('sip.example.net', None, b'\x00' * 32))

    def test_unified_verify(self):
        s = self._store()
        self.assertTrue(s.verify('sip.example.net', 'alice', PK1))
        self.assertFalse(s.verify('sip.example.net', 'alice', PK2))
        self.assertTrue(s.verify('sip.example.net', None, PK3))
        self.assertFalse(s.verify('other.realm', 'alice', PK1))

    def test_identity_for_username_rotation(self):
        s = PublicTrustStore()
        s.add(TrustEntry('r', 'alice', PK1, ALGO))
        s.add(TrustEntry('r', 'alice', PK2, ALGO))
        self.assertEqual(s.identities_for('r', 'alice'), sorted([KID1, KID2]))

    def test_ambiguous_identity_rejected(self):
        s = PublicTrustStore()
        s.add(TrustEntry('r', 'alice', PK1, ALGO))
        s.add(TrustEntry('r', 'bob', PK1, ALGO))
        # One key bound to two identities -> ambiguous local policy.
        with self.assertRaises(TrustError):
            s.lookup_identity('r', PK1)

    def test_secret_safe_repr_and_errors(self):
        e = TrustEntry('r', 'alice', PK1, ALGO)
        rep = repr(e)
        self.assertIn(KID1, rep)
        self.assertNotIn(PK1.hex(), rep)
        with self.assertRaises(TrustError):
            TrustEntry('r', 'bad identity!', PK1)
        with self.assertRaises(TrustError):
            TrustEntry('r', 'alice', PK1, 'Bogus-1')


class TestPeerPins(unittest.TestCase):
    def test_pin_match(self):
        p = PeerPins()
        p.add_pin('sip.example.net', PK1)
        self.assertTrue(p.verify('sip.example.net', PK1))
        self.assertFalse(p.verify('sip.example.net', PK2))

    def test_no_cross_peer_fallback(self):
        p = PeerPins()
        p.add_pin('sip.example.net', PK1)
        p.add_pin('sip.other.net', PK2)
        # PK1 must not be accepted for a different peer.
        self.assertFalse(p.verify('sip.other.net', PK1))
        self.assertTrue(p.verify('sip.other.net', PK2))

    def test_secret_safe_repr(self):
        p = PeerPins()
        p.add_pin('sip.example.net', PK1)
        rep = repr(p)
        self.assertIn('sip.example.net', rep)
        self.assertIn(KID1, rep)
        self.assertNotIn(PK1.hex(), rep)

    def test_bad_inputs(self):
        p = PeerPins()
        with self.assertRaises(TrustError):
            p.add_pin('', PK1)
        with self.assertRaises(TrustError):
            p.add_pin('x', b'\x01' * 31)


class TestKeyfileParsing(unittest.TestCase):
    def test_valid_keyfile(self):
        text = '\n'.join([
            '# public trust for realm sip.example.net',
            keyfile_line(PK1, KID1, 'alice'),
            keyfile_line(PK2, KID2, 'bob'),
            '',
        ])
        s = parse_keyfile(text, 'sip.example.net')
        self.assertTrue(s.verify_username('sip.example.net', 'alice', PK1))
        self.assertTrue(s.verify_username('sip.example.net', 'bob', PK2))

    def test_keyid_mismatch(self):
        text = keyfile_line(PK1, KID2, 'alice')
        with self.assertRaises(TrustError):
            parse_keyfile(text, 'r')

    def test_bad_pubkey_encoding(self):
        text = 'keyid=%s algo=%s pubkey=QQ== identity=alice' % (KID1, ALGO)
        with self.assertRaises(TrustError):
            parse_keyfile(text, 'r')

    def test_bad_keyid_format(self):
        text = 'keyid=ZZZZ algo=%s pubkey=%s identity=alice' % (ALGO, B64_1)
        with self.assertRaises(TrustError):
            parse_keyfile(text, 'r')

    def test_unregistered_algo(self):
        text = 'keyid=%s algo=Bogus-1 pubkey=%s identity=alice' % (KID1, B64_1)
        with self.assertRaises(TrustError):
            parse_keyfile(text, 'r')

    def test_duplicate_entry(self):
        line = keyfile_line(PK1, KID1, 'alice')
        with self.assertRaises(TrustError):
            parse_keyfile(line + '\n' + line, 'r')

    def test_missing_fields_and_unknown_field(self):
        with self.assertRaises(TrustError):
            parse_keyfile('keyid=%s algo=%s' % (KID1, ALGO), 'r')
        with self.assertRaises(TrustError):
            parse_keyfile(
                'keyid=%s algo=%s pubkey=%s identity=alice extra=1'
                % (KID1, ALGO, B64_1), 'r')

    def test_error_messages_secret_safe(self):
        text = 'keyid=%s algo=%s pubkey=%s identity=alice' % (KID2, ALGO, B64_1)
        try:
            parse_keyfile(text, 'r')
            self.fail('expected TrustError')
        except TrustError as e:
            self.assertNotIn(B64_1, str(e))
            self.assertNotIn(PK1.hex(), str(e))


class TestPrivateCredentialRef(unittest.TestCase):
    def test_reference_holds_no_material(self):
        ref = PrivateCredentialRef('file:/etc/b2bua/client.key',
                                   realm='sip.example.net', algo=ALGO)
        rep = repr(ref)
        self.assertIn('file:/etc/b2bua/client.key', rep)
        self.assertFalse(ref.active)

    def test_activation_deferred(self):
        ref = PrivateCredentialRef('file:/etc/b2bua/client.key')
        with self.assertRaises(CredentialActivationError):
            ref.activate()

    def test_bad_reference(self):
        with self.assertRaises(TrustError):
            PrivateCredentialRef('')


if __name__ == '__main__':
    unittest.main()
