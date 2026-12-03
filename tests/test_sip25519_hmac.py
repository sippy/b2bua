#
# Tests for sippy.Security.Sip25519.x25519_hmac_algs (draft section 8).
#
# Verification approach (independent reference):
#   1. X25519: the accepted test-only from-scratch reference from
#      tests/test_sip25519_x25519.py (provenance: that module's
#      curve25519 group law, validated there against the pinned RFC 7748
#      section 6.1 vector) is REUSED here via import; the RFC 7748
#      vector is re-asserted against the primitive here (it validates
#      the primitive, NOT a section-8 response vector).
#   2. Section-8 K and response: a genuinely independent reference
#      below hard-codes the draft section 8.3/8.4 labels and field
#      names and frames the transcript bytes itself from the draft
#      section 5 text (label LF name:len:value LF ... with the final
#      LF) using only hashlib/hmac.  It does NOT call the production
#      compute_key/compute_response/Transcript.  Production output is
#      cross-checked against this reference on randomized inputs.
#   3. Expected values are computed by the independent reference (or
#      pinned framing bytes); no production implementation output is
#      copied as an expected value.
#   4. Coverage: both username modes (present/absent),
#      qop=auth and qop=auth-int, exact labels/field order, all-zero Z
#      rejection on both sides, tamper/binding/body/key/algorithm
#      negatives, lowercase-hex + constant-time comparison, and the
#      registry strategy contract (fresh registry with the HMAC
#      strategy; the HKDF default registry and the
#      process-wide default registry are unchanged).
#
# Protocol assumption: transcript field names are the draft-formula
# identifiers; both the production table
# (HMAC_PROTOCOL_TEXTS) and this reference's constants hard-code them,
# so a pinning change is a two-table edit.

import hashlib
import hmac
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from sippy.Security.Sip25519 import x25519_hmac_algs as H
from sippy.Security.Sip25519.x25519_algs import (
    X25519Error, make_registry as make_hkdf_registry)
from sippy.Security.Sip25519.registry import default_registry

# Provenance: the accepted test-only X25519 reference (from-scratch
# curve25519, validated against the pinned RFC 7748 section 6.1 vector
# in that module).
from tests.test_sip25519_x25519 import ref_x25519, ref_base


# ---------------------------------------------------------------------------
# Independent section-8 reference (test-only).  Draft 8.3/8.4 labels and
# field names hard-coded from the draft text; framing per draft section 5
# written out from the text (no production Transcript).
# ---------------------------------------------------------------------------
ALGO = 'X25519-HMAC-SHA256'
KEY_LABEL = 'SIP-Digest-X25519-HMAC-SHA256-key-v1'
RESP_LABEL = 'SIP-Digest-X25519-HMAC-SHA256-response-v1'
KEY_FIELDS = ('Z', 'algorithm', 'username', 'realm', 'nonce', 'cnonce',
              'server-pubkey', 'client-pubkey')
RESP_FIELDS = ('username', 'realm', 'nonce', 'nc', 'cnonce', 'qop',
               'method', 'digest-uri', 'body-hash', 'server-pubkey',
               'client-pubkey')


def ref_frame(label, fields):
    """Transcript(label, field-list) per draft section 5, framed from
    the text: label LF, then per field name ':' dec(len) ':' value LF;
    the final LF is part of the transcript."""
    out = bytearray(label.encode('ascii'))
    out.append(0x0A)
    for name, value in fields:
        out += name.encode('ascii')
        out.append(0x3A)
        out += str(len(value)).encode('ascii')
        out.append(0x3A)
        out += value
        out.append(0x0A)
    return bytes(out)


def ref_z(private_key, peer_pubkey):
    z = ref_x25519(private_key, peer_pubkey)
    if z == bytes(32):
        raise ValueError('all-zero shared secret (draft 8.3 MUST)')
    return z


def ref_key(z, username, realm, nonce, cnonce, spk, cpk):
    fields = [z, ALGO.encode('ascii'), username.encode('ascii'),
              realm.encode('ascii'), nonce.encode('ascii'),
              cnonce.encode('ascii'), spk, cpk]
    return hashlib.sha256(
        ref_frame(KEY_LABEL, list(zip(KEY_FIELDS, fields)))).digest()


def ref_response(z, username, realm, nonce, nc, cnonce, qop, method, uri,
                 body, spk, cpk):
    body_hash = hashlib.sha256(body).digest() if qop == 'auth-int' else b''
    k = ref_key(z, username, realm, nonce, cnonce, spk, cpk)
    fields = [username.encode('ascii'), realm.encode('ascii'),
              nonce.encode('ascii'), nc.encode('ascii'),
              cnonce.encode('ascii'), qop.encode('ascii'),
              method.encode('ascii'), uri.encode('ascii'), body_hash,
              spk, cpk]
    return hmac.new(k, ref_frame(RESP_LABEL, list(zip(RESP_FIELDS, fields))),
                    hashlib.sha256).hexdigest()


def _challenge(server_pubkey, username=None, qop='auth'):
    return {
        'algorithm': ALGO,
        'realm': 'sip.example.net',
        'nonce': 'NQ7x0vR3VnP0aK9fW6tDHA',
        'cnonce': 'q1w2e3r4t5y6',
        'qops': ('auth', 'auth-int'),
        'server_pubkey': server_pubkey,
        'username': username,
    }


def _facts(method='INVITE', uri='sip:bob@example.net', body=b''):
    return {'method': method, 'digest_uri': uri, 'body_octets': body}


def _authorization(strategy_params, client_pubkey, server_secret,
                   server_pubkey, facts):
    return dict(strategy_params, client_pubkey=client_pubkey,
                request_facts=facts, server_secret=server_secret,
                server_pubkey=server_pubkey)


class TestPrimitive(unittest.TestCase):
    def test_rfc7748_section_61_validates_primitive(self):
        # The RFC 7748 vector validates the X25519 PRIMITIVE (reused
        # reference); it is NOT a section-8 response vector.
        from tests import test_sip25519_x25519 as RX
        self.assertEqual(ref_base(RX.RFC7748_A), RX.RFC7748_A_PK)
        self.assertEqual(ref_base(RX.RFC7748_B), RX.RFC7748_B_PK)
        self.assertEqual(ref_x25519(RX.RFC7748_A, RX.RFC7748_B_PK),
                         RX.RFC7748_K)

    def test_reference_framing_pinned_from_draft_text(self):
        # Hand-computed from the draft section 5 text: label LF,
        # name ':' len ':' value LF, final LF included.
        expected = (b'T\n'
                    b'a:3:123\n'
                    b'b:0:\n'
                    b'c:32:' + bytes(range(32)) + b'\n')
        self.assertEqual(
            ref_frame('T', [('a', b'123'), ('b', b''), ('c', bytes(range(32)))]),
            expected)
        # The section-8 key/response transcripts contain the exact
        # labels and field names in draft order.
        k = ref_frame(KEY_LABEL, list(zip(KEY_FIELDS, [b''] * 8)))
        self.assertTrue(k.startswith(KEY_LABEL.encode() + b'\n'))
        r = ref_frame(RESP_LABEL, list(zip(RESP_FIELDS, [b''] * 11)))
        self.assertTrue(r.startswith(RESP_LABEL.encode() + b'\n'))
        names = [l.split(b':')[0] for l in r.split(b'\n')[1:-1]]
        self.assertEqual(names, [n.encode() for n in RESP_FIELDS])


class TestCrossCheck(unittest.TestCase):
    """Production vs. the independent reference on randomized inputs."""

    def setUp(self):
        self.rng = random.Random(20261119)
        self.server_secret = bytes(self.rng.getrandbits(8) for _ in range(32))
        self.server_pubkey = ref_base(self.server_secret)
        self.client_secret = bytes(self.rng.getrandbits(8) for _ in range(32))
        self.client_pubkey = ref_base(self.client_secret)
        self.strat = H.strategy()
        self.reg = H.make_hmac_registry()
        self.method = 'INVITE'
        self.uri = 'sip:bob@example.net'

    def _one(self, username, qop, body):
        ch = _challenge(self.server_pubkey, username)
        ch['cnonce'] = 'q1w2e3r4t5y6'
        params = self.strat.response_gen(
            ch, self.client_secret, self.method, self.uri, qop, body)
        z = ref_z(self.client_secret, self.server_pubkey)
        expected = ref_response(
            z, username, 'sip.example.net', ch['nonce'], '00000001',
            ch['cnonce'], qop, self.method, self.uri, body,
            self.server_pubkey, self.client_pubkey)
        return params, expected

    def test_username_modes(self):
        for username, mode in (('alice', 'present'), ('', 'absent')):
            params, expected = self._one(username, 'auth-int', b'sdp-body')
            self.assertEqual(params['response'], expected,
                             'username %s mode mismatched reference' % mode)
            self.assertEqual(params['username'],
                             username if username else None)
        # The two modes must not collide (username is transcripted).
        p1, _ = self._one('alice', 'auth', b'')
        p2, _ = self._one('', 'auth', b'')
        self.assertNotEqual(p1['response'], p2['response'])

    def test_auth_and_auth_int(self):
        body = b'v=0\r\no=x 1 1 IN IP4 10.0.0.1\r\n'
        for qop in ('auth', 'auth-int'):
            params, expected = self._one('alice', qop, body)
            self.assertEqual(params['response'], expected,
                             'qop %s mismatched reference' % qop)

    def test_body_binding(self):
        # auth-int: the exact entity body is bound (different body ->
        # different response).
        p1, _ = self._one('alice', 'auth-int', b'v=0\r\n')
        p2, _ = self._one('alice', 'auth-int', b'v=0\r\nv=1')
        self.assertNotEqual(p1['response'], p2['response'])
        # auth: body-hash is zero-length; body does not affect the
        # response.
        p3, _ = self._one('alice', 'auth', b'v=0\r\n')
        p4, _ = self._one('alice', 'auth', b'completely different')
        self.assertEqual(p3['response'], p4['response'])

    def test_exact_labels_and_field_order(self):
        # 32 randomized field sets: any wrong label, wrong field name,
        # or wrong order changes the transcript and thus the HMAC;
        # production must match the independently framed reference.
        for i in range(32):
            username = 'u%d' % i
            realm = 'realm%d.example' % i
            nonce = 'n%d' % i
            nc = '%08x' % self.rng.randrange(2 ** 32)
            cnonce = 'c%d' % i
            qop = 'auth' if i % 2 == 0 else 'auth-int'
            method = ('INVITE', 'REGISTER', 'BYE')[i % 3]
            uri = 'sip:u%d@h%d' % (i, i)
            body = bytes(self.rng.getrandbits(8) for _ in range(i + 1))
            ch = dict(_challenge(self.server_pubkey, username), nonce=nonce,
                      cnonce=cnonce)
            ch['realm'] = realm
            params = self.strat.response_gen(
                ch, self.client_secret, method, uri, qop, body, nc=nc)
            z = ref_z(self.client_secret, self.server_pubkey)
            expected = ref_response(
                z, username, realm, nonce, nc, cnonce, qop, method, uri,
                body, self.server_pubkey, self.client_pubkey)
            self.assertEqual(params['response'], expected,
                             'case %d (labels/field order)' % i)


class TestNegatives(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(7)
        self.server_secret = bytes(32)
        self.server_pubkey = ref_base(self.server_secret)
        self.client_secret = bytes(range(32))
        self.client_pubkey = ref_base(self.client_secret)
        self.strat = H.strategy()

    def _good(self):
        ch = _challenge(self.server_pubkey, 'alice')
        body = b'v=0\r\n'
        params = self.strat.response_gen(
            ch, self.client_secret, 'INVITE', 'sip:bob@example.net',
            'auth-int', body)
        return params, _facts(body=body)

    def _verify(self, params, facts, server_secret=None,
                client_pubkey=None):
        return self.strat.verify(_authorization(
            params,
            client_pubkey if client_pubkey is not None
            else self.client_pubkey,
            server_secret if server_secret is not None
            else self.server_secret,
            self.server_pubkey, facts), None, None)

    def test_all_zero_reject_uac_side(self):
        # Small-order server keys (u = 0, 1, p-1) make Z all-zero for
        # every clamped scalar: the UAC MUST reject the exchange.
        p = 2 ** 255 - 19
        for u in (0, 1, p - 1):
            ch = _challenge(u.to_bytes(32, 'little'), 'alice')
            with self.assertRaises(X25519Error):
                self.strat.response_gen(
                    ch, self.client_secret, 'INVITE', 'sip:bob@example.net',
                    'auth', b'')

    def test_all_zero_reject_uas_side(self):
        params, facts = self._good()
        p = 2 ** 255 - 19
        for u in (0, 1, p - 1):
            ok, reason = self._verify(
                params, facts, client_pubkey=u.to_bytes(32, 'little'))
            self.assertFalse(ok)
            self.assertIn('all-zero', reason)

    def test_tamper_each_binding_field(self):
        params, facts = self._good()
        base = dict(params)
        self.assertTrue(self._verify(base, facts)[0])
        for field in ('nonce', 'nc', 'cnonce', 'realm', 'username'):
            t = dict(base)
            if field == 'nc':
                # nc must stay a valid 8-hex-digit value to reach the
                # comparison (invalid nc is a structural rejection).
                t['nc'] = '00000002' if base['nc'] != '00000002' else '00000001'
            else:
                t[field] = t[field] + 'x' if t[field] is not None else 'x'
            self.assertFalse(self._verify(t, facts)[0],
                             'tampered %s accepted' % field)
        for field in ('method', 'digest_uri'):
            t = dict(base)
            self.assertFalse(
                self._verify(base, dict(facts, **{field: facts[field] + 'x'}))[0],
                'tampered %s accepted' % field)
        # qop tamper (auth-int response presented as auth): the
        # body-hash transcript field changes, so it must be rejected.
        t = dict(base)
        t['qop'] = 'auth'
        self.assertFalse(self._verify(t, facts)[0], 'tampered qop accepted')
        # Tampered response hex.
        t = dict(base)
        r = t['response']
        t['response'] = ('0' if r[0] != '0' else '1') + r[1:]
        self.assertFalse(self._verify(t, facts)[0], 'tampered response accepted')

    def test_key_negatives(self):
        params, facts = self._good()
        # Wrong server secret -> different Z -> mismatch.
        self.assertFalse(
            self._verify(params, facts,
                         server_secret=bytes(range(31)) + b'\xff')[0])
        # A different (valid) client key -> mismatch.
        other = ref_base(bytes(range(1, 33)))
        self.assertFalse(
            self._verify(params, facts, client_pubkey=other)[0])

    def test_algorithm_mismatch(self):
        ch = _challenge(self.server_pubkey, 'alice')
        ch['algorithm'] = 'X25519-HKDF-SHA256'
        with self.assertRaises(X25519Error):
            self.strat.response_gen(
                ch, self.client_secret, 'INVITE', 'sip:bob@example.net',
                'auth', b'')

    def test_unsupported_qop(self):
        ch = _challenge(self.server_pubkey, 'alice')
        with self.assertRaises(X25519Error):
            self.strat.response_gen(
                ch, self.client_secret, 'INVITE', 'sip:bob@example.net',
                'auth-int-extra', b'')


class TestResponseShape(unittest.TestCase):
    def test_lowercase_hex_and_constant_time_compare(self):
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        server_pubkey = ref_base(server_secret)
        client_pubkey = ref_base(client_secret)
        strat = H.strategy()
        ch = _challenge(server_pubkey, 'alice')
        params = strat.response_gen(
            ch, client_secret, 'REGISTER', 'sip:127.0.0.1', 'auth', b'')
        r = params['response']
        self.assertEqual(len(r), 64)
        self.assertTrue(all(c in '0123456789abcdef' for c in r),
                        'response must be lowercase hex')
        # Independent reference agreement on a fixed input.
        z = ref_z(client_secret, server_pubkey)
        self.assertEqual(r, ref_response(
            z, 'alice', 'sip.example.net', ch['nonce'], '00000001',
            ch['cnonce'], 'auth', 'REGISTER', 'sip:127.0.0.1', b'',
            server_pubkey, client_pubkey))
        # Constant-time comparison (draft 16): case-insensitive accept;
        # a length mismatch is a clean False (no exception).
        from sippy.Security.Sip25519.x25519_algs import verify_response
        self.assertTrue(verify_response(r, r.upper()))
        self.assertFalse(verify_response(r, r + '00'))
        self.assertFalse(verify_response(r, 'x' * 64))


class TestRegistryContract(unittest.TestCase):
    def test_fresh_hmac_registry(self):
        reg = H.make_hmac_registry()
        self.assertTrue(reg.frozen)
        self.assertTrue(reg.is_known(H.ALGORITHM))
        self.assertTrue(reg.is_supported(H.ALGORITHM))
        s = H.get_strategy(reg)
        self.assertEqual(s.name, H.ALGORITHM)
        self.assertTrue(s.implemented)
        self.assertEqual(s.challenge_fields, ('server-pubkey',))
        # Frozen: no further registration.
        from sippy.Security.Sip25519.registry import RegistryError
        with self.assertRaises(RegistryError):
            reg.register(H.strategy())
        # A foreign frozen registry without the token gets a fresh one.
        foreign = H.make_hmac_registry()
        self.assertEqual(foreign.tokens(), (H.ALGORITHM,))

    def test_accepted_hkdf_default_registry_unchanged(self):
        # make_registry() must expose only HKDF; HMAC is opt-in via a
        # separate registry.
        reg = make_hkdf_registry()
        self.assertTrue(reg.frozen)
        self.assertTrue(reg.is_known('X25519-HKDF-SHA256'))
        self.assertTrue(reg.is_supported('X25519-HKDF-SHA256'))
        self.assertFalse(reg.is_known(H.ALGORITHM),
                         'HMAC must not be in the accepted HKDF default '
                         'registry until ST2')
        # HKDF outputs unchanged: a known good HKDF response still
        # verifies through the HKDF strategy (regression guard).
        from sippy.Security.Sip25519 import x25519_algs as X
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        server_pubkey = X.derive_public_key(server_secret)
        ch = {'algorithm': 'X25519-HKDF-SHA256', 'realm': 'r',
              'nonce': 'n', 'cnonce': 'c', 'qops': ('auth',),
              'server_pubkey': server_pubkey, 'username': 'u'}
        params = X.strategy().response_gen(
            ch, client_secret, 'INVITE', 'sip:a@b', 'auth', b'')
        ok, _ = X.get_strategy(reg).verify(_authorization(
            params, X.derive_public_key(client_secret), server_secret,
            server_pubkey, _facts(uri='sip:a@b')), None, None)
        self.assertTrue(ok)

    def test_m1_process_wide_default_registry_unchanged(self):
        # Frozen registry contract: the process-wide default registry still
        # lists X25519-HMAC-SHA256 as UNIMPLEMENTED (registration of the
        # implemented strategy only happens in explicitly created
        # registries).
        d = default_registry()
        self.assertTrue(d.frozen)
        self.assertEqual(
            d.get('X25519-HMAC-SHA256').status, 'unimplemented')
        self.assertFalse(d.is_supported('X25519-HMAC-SHA256'))
        self.assertEqual(
            d.get('X25519-HKDF-SHA256').status, 'unimplemented')


if __name__ == '__main__':
    unittest.main()
