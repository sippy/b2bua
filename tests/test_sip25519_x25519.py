#
# Tests for sippy.Security.Sip25519.x25519_algs (draft section 7).
#
# Verification approach:
#   1. X25519 itself is tested against (a) the pinned RFC 7748 section 6.1
#      vector, and (b) a
#      from-scratch pure-Python reference implementation of the curve25519
#      group law (v^2 = u^3 + 486662*u^2 + u over F_p, short-Montgomery
#      addition, RFC 7748 clamping), which is itself checked for
#      correctness via on-curve assertions on every operation.  The
#      reference is compared against the eddsa wheel on random keypairs.
#      NOTE: the repo's src/py-eddsa/test/x25519-table.h is NOT a
#      straight (scalar, point, result) RFC 7748 5.2 table (both the
#      eddsa wheel and the system cryptography package fail the same
#      508/1024 entries when read that way); it is therefore not used
#      for verification here.
#   2. HKDF is already covered by test_sip25519_hkdf.py (RFC 5869
#      Appendix A vectors); here we only check the transcript framing
#      (labels/field names) feeds HKDF deterministically.
#   3. The draft 7.3 all-zero-Z rejection and the 64-char lowercase hex
#      response shape are checked directly.
#   4. Registry/strategy integration checks the registry contract (token
#      registered + STATUS_IMPLEMENTED, default registry untouched).
#
# Protocol assumption: transcript field names are the draft-formula
# identifiers; they are isolated in PROTOCOL_TEXTS so
# a later pinning is a one-table change.  These tests exercise the
# current table; they must be re-run if PROTOCOL_TEXTS changes.
#

import hashlib
import hmac
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from sippy.Security.Sip25519 import x25519_algs as X
from sippy.Security.Sip25519.hkdf import hkdf
from sippy.Security.Sip25519.transcript import Transcript
from sippy.Security.Sip25519.registry import (
    AuthStrategyRegistry, RegistryError)


# ---------------------------------------------------------------------------
# From-scratch X25519 reference (test-only).  curve25519 per RFC 7748:
# v^2 = u^3 + 486662*u^2 + u over F_p, p = 2^255 - 19.  Affine short-
# Montgomery addition with explicit inverses (slow, readable, every
# operation asserted on-curve).  Clamping per RFC 7748 5.1 (b0 &= 0xf8,
# b31 &= 0x7f, b31 |= 0x40).
# ---------------------------------------------------------------------------
_p = 2 ** 255 - 19
_A = 486662


def _inv(x):
    return pow(x, _p - 2, _p)


def _sqrt(r):
    s = pow(r, (_p + 3) // 8, _p)
    if (s * s - r) % _p != 0:
        s = s * pow(2, (_p - 1) // 4, _p) % _p
    return s


def _on_curve(u, v):
    return (v * v - (u * u * u + _A * u * u + u) % _p) % _p == 0


def _recover_v(u):
    r = (u * ((u * u + _A * u + 1) % _p)) % _p
    return _sqrt(r)


def _add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    u1, v1 = P
    u2, v2 = Q
    if u1 == u2 and (v1 + v2) % _p == 0:
        return None
    if u1 == u2 and v1 == v2:
        m = (3 * u1 * u1 % _p + 2 * _A * u1 % _p + 1) * _inv(2 * v1 % _p) % _p
    else:
        m = (v2 - v1) * _inv((u2 - u1) % _p) % _p
    u3 = (m * m - _A - u1 - u2) % _p
    v3 = (m * (u1 - u3) - v1) % _p
    assert _on_curve(u3, v3), 'reference group law produced off-curve point'
    return (u3, v3)


def _mul(k, P):
    R = None
    while k:
        if k & 1:
            R = _add(R, P)
        P = _add(P, P)
        k >>= 1
    return R


def _clamp(scalar32):
    b = bytearray(scalar32)
    b[0] &= 0xf8
    b[31] &= 0x7f
    b[31] |= 0x40
    return int.from_bytes(bytes(b), 'little')


def ref_x25519(scalar32, u32):
    k = _clamp(scalar32)
    u = int.from_bytes(u32, 'little')
    if u in (0, 1, _p - 1):
        # small-order points: every clamped scalar (k == 0 mod 8) yields
        # the all-zero u-coordinate
        return (0).to_bytes(32, 'little')
    R = _mul(k, (u, _recover_v(u)))
    if R is None:
        return (0).to_bytes(32, 'little')
    return R[0].to_bytes(32, 'little')


def ref_base(scalar32):
    return ref_x25519(scalar32, (9).to_bytes(32, 'little'))


# Pinned RFC 7748 section 6.1 vector.
RFC7748_A = bytes.fromhex(
    '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
RFC7748_A_PK = bytes.fromhex(
    '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
RFC7748_B = bytes.fromhex(
    '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
RFC7748_B_PK = bytes.fromhex(
    'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
RFC7748_K = bytes.fromhex(
    '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')


class TestX25519Reference(unittest.TestCase):
    """The from-scratch reference itself, before it is used to check the
    eddsa wheel used by x25519_algs."""

    def test_rfc7748_section_61(self):
        self.assertEqual(ref_base(RFC7748_A), RFC7748_A_PK)
        self.assertEqual(ref_base(RFC7748_B), RFC7748_B_PK)
        self.assertEqual(ref_x25519(RFC7748_A, RFC7748_B_PK), RFC7748_K)
        self.assertEqual(ref_x25519(RFC7748_B, RFC7748_A_PK), RFC7748_K)

    def test_clamping_ignores_low_bits(self):
        # RFC 7748 clamping clears the low 3 bits: scalars 1..7 all clamp
        # to the same (2^254) scalar, and 8 differs.
        b1 = ref_base((1).to_bytes(32, 'little'))
        for k in (2, 3, 4, 5, 6, 7):
            self.assertEqual(ref_base((k).to_bytes(32, 'little')), b1)
        self.assertNotEqual(ref_base((8).to_bytes(32, 'little')), b1)

    def test_small_order_points_give_all_zero(self):
        for u in (0, 1, _p - 1):
            for k in (bytes(32), (1).to_bytes(32, 'little'),
                      (0xff).to_bytes(32, 'little')):
                self.assertEqual(ref_x25519(k, u.to_bytes(32, 'little')),
                                 bytes(32))

    def test_reference_matches_eddsa_wheel_random(self):
        from eddsa import x25519, x25519_base
        rng = random.Random(0xC0FFEE)
        for _ in range(50):
            s1 = bytes(rng.randrange(256) for _ in range(32))
            s2 = bytes(rng.randrange(256) for _ in range(32))
            p1 = x25519_base(s1)
            p2 = x25519_base(s2)
            self.assertEqual(ref_x25519(s1, p2), x25519(s1, p2))
            self.assertEqual(ref_x25519(s2, p1), x25519(s2, p1))
            self.assertEqual(ref_base(s1), p1)


class TestComputeZ(unittest.TestCase):
    def test_rfc7748_shared_secret(self):
        z1 = X.compute_z(RFC7748_A, RFC7748_B_PK)
        z2 = X.compute_z(RFC7748_B, RFC7748_A_PK)
        self.assertEqual(z1, z2)
        self.assertEqual(z1, RFC7748_K)

    def test_all_zero_rejected(self):
        # u = 0 (identity), u = 1 (order 2), u = p-1 (order 2) are the
        # small-order points; any of them as the peer key must raise.
        for u in (0, 1, _p - 1):
            with self.assertRaises(X.X25519Error):
                X.compute_z(RFC7748_A, u.to_bytes(32, 'little'))

    def test_key_lengths(self):
        with self.assertRaises(X.X25519Error):
            X.compute_z(b'\x01' * 31, RFC7748_B_PK)
        with self.assertRaises(X.X25519Error):
            X.compute_z(RFC7748_A, RFC7748_B_PK + b'\x00')
        with self.assertRaises(X.X25519Error):
            X.compute_z(RFC7748_A, 'not-bytes')

    def test_z_is_32_bytes(self):
        z = X.compute_z(RFC7748_A, RFC7748_B_PK)
        self.assertEqual(len(z), 32)
        self.assertIsInstance(z, bytes)


def _transcript_hex(label, fields):
    """Independent framing re-derivation for tests (same rules as the
    draft section 5 / transcript module): label LF then
    name:len:value LF per field."""
    out = label.encode('ascii') + b'\n'
    for name, value in fields:
        if isinstance(value, str):
            value = value.encode('ascii')
        out += name.encode('ascii') + b':'
        out += str(len(value)).encode('ascii') + b':'
        out += value + b'\n'
    return out


class TestKeyDerivation(unittest.TestCase):
    """K = HKDF-SHA256(Z, salt, info, 32) with draft section 5 framing."""

    def test_key_matches_independent_framing_and_hkdf(self):
        nonce, cnonce = 'nonce-1234', 'cnonce-5678'
        username, realm = 'alice', 'example.com'
        spk, cpk = RFC7748_B_PK, RFC7748_A_PK
        z = RFC7748_K
        salt = _transcript_hex(X.PROTOCOL_TEXTS['salt_label'], [
            ('nonce', nonce), ('cnonce', cnonce)])
        info = _transcript_hex(X.PROTOCOL_TEXTS['info_label'], [
            ('algorithm', X.ALGORITHM), ('username', username),
            ('realm', realm), ('nonce', nonce), ('cnonce', cnonce),
            ('server-pubkey', spk), ('client-pubkey', cpk)])
        expected = hkdf(z, salt, info, 32)
        got = X.compute_key(z, X.ALGORITHM, username, realm, nonce, cnonce,
                            spk, cpk)
        self.assertEqual(got, expected)
        self.assertEqual(len(got), 32)

    def test_key_deterministic(self):
        args = (RFC7748_K, X.ALGORITHM, 'alice', 'example.com',
                'nonce-1', 'cnonce-1', RFC7748_B_PK, RFC7748_A_PK)
        self.assertEqual(X.compute_key(*args), X.compute_key(*args))

    def test_key_depends_on_all_inputs(self):
        base = (RFC7748_K, X.ALGORITHM, 'alice', 'example.com',
                'nonce-1', 'cnonce-1', RFC7748_B_PK, RFC7748_A_PK)
        k0 = X.compute_key(*base)
        self.assertNotEqual(X.compute_key(RFC7748_B, *base[1:]), k0)
        self.assertNotEqual(X.compute_key(*base[:1], 'X25519', *base[2:]), k0)
        self.assertNotEqual(X.compute_key(*base[:2], 'bob', *base[3:]), k0)
        self.assertNotEqual(X.compute_key(*base[:3], 'other.realm',
                                          *base[4:]), k0)
        self.assertNotEqual(X.compute_key(*base[:4], 'nonce-2',
                                          *base[5:]), k0)
        self.assertNotEqual(X.compute_key(*base[:5], 'cnonce-2',
                                          *base[6:]), k0)
        self.assertNotEqual(X.compute_key(*base[:6], RFC7748_A_PK,
                                          *base[7:]), k0)
        self.assertNotEqual(X.compute_key(*base[:7], RFC7748_B_PK), k0)

    def test_username_absent_is_empty_string(self):
        # Draft section 6: absent username == zero-length string.
        k_absent = X.compute_key(RFC7748_K, X.ALGORITHM, '', 'example.com',
                                 'n1', 'c1', RFC7748_B_PK, RFC7748_A_PK)
        k_none = X.compute_key(RFC7748_K, X.ALGORITHM, None, 'example.com',
                               'n1', 'c1', RFC7748_B_PK, RFC7748_A_PK)
        self.assertEqual(k_absent, k_none)

    def test_pubkey_length_validation(self):
        with self.assertRaises(X.X25519Error):
            X.compute_key(RFC7748_K, X.ALGORITHM, 'u', 'r', 'n', 'c',
                          b'\x00' * 31, RFC7748_A_PK)
        with self.assertRaises(X.X25519Error):
            X.compute_key(RFC7748_K, X.ALGORITHM, 'u', 'r', 'n', 'c',
                          RFC7748_B_PK, b'\x00' * 33)


class TestResponse(unittest.TestCase):
    def _args(self, **kw):
        d = dict(z=RFC7748_K, algorithm=X.ALGORITHM, username='alice',
                 realm='example.com', method='INVITE',
                 digest_uri='sip:bob@example.com', qop='auth',
                 nonce='nonce-1', nc='00000001', cnonce='cnonce-1',
                 server_pubkey=RFC7748_B_PK, client_pubkey=RFC7748_A_PK,
                 body=b'')
        d.update(kw)
        return d

    def test_shape(self):
        r = X.compute_response(**self._args())
        self.assertEqual(len(r), 64)
        self.assertEqual(r, r.lower())
        int(r, 16)  # parses as hex

    def test_matches_independent_framing(self):
        a = self._args()
        k = X.compute_key(a['z'], a['algorithm'], a['username'], a['realm'],
                          a['nonce'], a['cnonce'], a['server_pubkey'],
                          a['client_pubkey'])
        ha1 = hashlib.sha256(_transcript_hex(X.PROTOCOL_TEXTS['ha1_label'], [
            ('username', a['username']), ('realm', a['realm']), ('K', k)
        ])).digest()
        ha2 = hashlib.sha256(_transcript_hex(X.PROTOCOL_TEXTS['ha2_label'], [
            ('method', a['method']), ('digest-uri', a['digest_uri']),
            ('qop', a['qop']), ('body-hash', b'')])).digest()
        expected = hashlib.sha256(_transcript_hex(
            X.PROTOCOL_TEXTS['resp_label'], [
                ('HA1', ha1), ('nonce', a['nonce']), ('nc', a['nc']),
                ('cnonce', a['cnonce']), ('qop', a['qop']), ('HA2', ha2)
            ])).hexdigest()
        self.assertEqual(X.compute_response(**a), expected)

    def test_auth_int_includes_body_hash(self):
        body = b'hello SIP body'
        r_auth = X.compute_response(**self._args(qop='auth-int', body=body))
        r_auth_no_body = X.compute_response(**self._args(qop='auth-int',
                                                         body=b''))
        r_auth_other = X.compute_response(**self._args(qop='auth-int',
                                                       body=body + b'!'))
        self.assertNotEqual(r_auth, r_auth_no_body)
        self.assertNotEqual(r_auth, r_auth_other)
        # qop=auth ignores the body entirely
        r_auth_qop = X.compute_response(**self._args(body=body))
        r_auth_qop_nobody = X.compute_response(**self._args())
        self.assertEqual(r_auth_qop, r_auth_qop_nobody)

    def test_body_must_be_octets(self):
        with self.assertRaises(X.X25519Error):
            X.compute_response(**self._args(body='not bytes'))

    def test_nc_validation(self):
        for bad_nc in ('', '1', '0000000g', '000000001', 'zz000001'):
            with self.assertRaises(X.X25519Error):
                X.compute_response(**self._args(nc=bad_nc))

    def test_qop_validation(self):
        for bad_qop in ('auth-abc', '', 'AUTH'):
            with self.assertRaises(X.X25519Error):
                X.compute_response(**self._args(qop=bad_qop))

    def test_username_absent(self):
        r_absent = X.compute_response(**self._args(username=''))
        r_none = X.compute_response(**self._args(username=None))
        self.assertEqual(r_absent, r_none)
        r_present = X.compute_response(**self._args(username='alice'))
        self.assertNotEqual(r_absent, r_present)

    def test_verify_response_constant_time_api(self):
        r = X.compute_response(**self._args())
        self.assertTrue(X.verify_response(r, r))
        self.assertTrue(X.verify_response(r, r.upper()))
        self.assertFalse(X.verify_response(r, '0' * 64))
        self.assertFalse(X.verify_response(r, r[:-1]))
        self.assertFalse(X.verify_response(123, r))
        self.assertFalse(X.verify_response(r, None))

    def test_end_to_end_two_sides(self):
        """UAC and UAS derive the same response from their respective
        keys (the draft section 7.4 exchange, library level)."""
        from eddsa import x25519_base
        client_sk = os.urandom(32)
        server_sk = os.urandom(32)
        client_pk = X._client_pubkey(client_sk)
        server_pk = X._client_pubkey(server_sk)
        uac_z = X.compute_z(client_sk, server_pk)
        uas_z = X.compute_z(server_sk, client_pk)
        common = dict(algorithm=X.ALGORITHM, username='alice',
                      realm='example.com', method='INVITE',
                      digest_uri='sip:bob@example.com', qop='auth',
                      nonce='nonce-1', nc='00000001', cnonce='cnonce-1',
                      body=b'')
        r1 = X.compute_response(uac_z, common['algorithm'], 'alice',
                                'example.com', 'INVITE',
                                'sip:bob@example.com', 'auth', 'nonce-1',
                                '00000001', 'cnonce-1', server_pk,
                                client_pk, b'')
        r2 = X.compute_response(uas_z, common['algorithm'], 'alice',
                                'example.com', 'INVITE',
                                'sip:bob@example.com', 'auth', 'nonce-1',
                                '00000001', 'cnonce-1', server_pk,
                                client_pk, b'')
        self.assertEqual(r1, r2)


class TestStrategyIntegration(unittest.TestCase):
    def test_make_registry_registers_implemented(self):
        reg = X.make_registry()
        self.assertTrue(reg.frozen)
        self.assertTrue(reg.is_known(X.ALGORITHM))
        strat = X.get_strategy(reg)
        self.assertIsNotNone(strat)
        self.assertEqual(strat.name, X.ALGORITHM)
        self.assertEqual(strat.status, 'implemented')
        self.assertEqual(strat.challenge_fields, ('server-pubkey',))

    def test_default_registry_untouched(self):
        from sippy.Security.Sip25519.registry import default_registry
        before = default_registry().frozen
        X.make_registry()
        # The process-wide default is frozen; the token may or may
        # not be present there (we never mutate it), but it must remain
        # frozen either way.
        self.assertTrue(default_registry().frozen)
        self.assertEqual(before, default_registry().frozen)

    def test_existing_frozen_foreign_registry(self):
        # A frozen registry without the token: make_registry must not
        # mutate it, and must return a usable registry.
        foreign = AuthStrategyRegistry()
        foreign.freeze()
        reg = X.make_registry(foreign)
        self.assertFalse(foreign.is_known(X.ALGORITHM))
        self.assertTrue(foreign.frozen)
        self.assertTrue(reg.is_known(X.ALGORITHM))

    def test_extensible_registry_reused(self):
        reg = AuthStrategyRegistry()
        out = X.make_registry(reg)
        self.assertIs(out, reg)
        self.assertTrue(reg.is_known(X.ALGORITHM))

    def test_strategy_response_gen_and_verify_roundtrip(self):
        from eddsa import x25519_base
        client_sk = os.urandom(32)
        server_sk = os.urandom(32)
        server_pk = x25519_base(server_sk)
        strat = X.strategy()
        challenge = {
            'realm': 'example.com',
            'nonce': 'nonce-rt',
            'algorithm': X.ALGORITHM,
            'server_pubkey': server_pk,
            'username': 'alice',
        }
        facts = {'method': 'INVITE',
                 'digest_uri': 'sip:bob@example.com',
                 'body_octets': b'body!'}
        params = strat.response_gen(challenge, client_sk, 'INVITE',
                                    'sip:bob@example.com', 'auth', b'body!')
        self.assertEqual(len(params['response']), 64)
        self.assertEqual(params['nc'], '00000001')
        self.assertEqual(params['client_pubkey'], x25519_base(client_sk))
        auth = {
            'realm': params['realm'],
            'username': params['username'],
            'nonce': params['nonce'],
            'nc': params['nc'],
            'cnonce': params['cnonce'],
            'qop': params['qop'],
            'response': params['response'],
            'client_pubkey': params['client_pubkey'],
            'request_facts': facts,
            'server_secret': server_sk,
            'server_pubkey': server_pk,
        }
        ok, reason = strat.verify(auth, None, None)
        self.assertTrue(ok, reason)
        # tampered response fails
        bad = dict(auth)
        bad['response'] = '0' * 64
        ok2, reason2 = strat.verify(bad, None, None)
        self.assertFalse(ok2)
        self.assertEqual(reason2, 'response mismatch')
        # wrong server secret fails
        ok3, reason3 = strat.verify(
            dict(auth, server_secret=os.urandom(32)), None, None)
        self.assertFalse(ok3)
        # body change (auth-int) fails
        facts2 = dict(facts, method='INVITE',
                      digest_uri='sip:bob@example.com', body_octets=b'other')
        auth_int = {k: v for k, v in params.items() if k != 'response'}
        auth_int['qop'] = 'auth-int'
        auth_int['response'] = X.compute_response(
            X.compute_z(client_sk, server_pk), X.ALGORITHM, 'alice',
            'example.com', 'INVITE', 'sip:bob@example.com', 'auth-int',
            'nonce-rt', '00000001', params['cnonce'], server_pk,
            x25519_base(client_sk), b'body!')
        auth_int['client_pubkey'] = x25519_base(client_sk)
        auth_int['request_facts'] = facts
        auth_int['server_secret'] = server_sk
        auth_int['server_pubkey'] = server_pk
        ok4, _ = strat.verify(auth_int, None, None)
        self.assertTrue(ok4)
        ok5, _ = strat.verify(dict(auth_int, request_facts=facts2),
                             None, None)
        self.assertFalse(ok5)
        # missing server material is a protocol failure, not an exception
        ok6, reason6 = strat.verify({k: v for k, v in auth_int.items()
                                     if k != 'server_secret'}, None, None)
        self.assertFalse(ok6)
        self.assertIn('server_secret', reason6)
        # small-order peer point (server pubkey u=0) rejected at Z stage
        with self.assertRaises(X.X25519Error):
            strat.response_gen(
                dict(challenge, server_pubkey=(0).to_bytes(32, 'little')),
                client_sk, 'INVITE', 'sip:bob@example.com', 'auth', b'')

    def test_registry_token_not_usable_without_credentials(self):
        # A registered token is not a capability by itself;
        # verification requires valid key material (checked implicitly by
        # verify() above; here: the strategy refuses non-32-byte keys).
        with self.assertRaises(X.X25519Error):
            X.compute_z(b'short', b'\x00' * 32)


if __name__ == '__main__':
    unittest.main()
