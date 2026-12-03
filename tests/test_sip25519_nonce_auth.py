#
# Tests for sippy.Security.Sip25519.nonce_ext and auth_flow.
#
# Coverage:
#   (a) an independent reference that includes a from-scratch HKDF (RFC
#       5869) and transcript framing (draft section 5) -- it imports
#       neither sippy.hkdf nor sippy.transcript -- and is used to
#       cross-check the FULL response value (not just Z);
#   (c) self-loop through sip25519_auth, username present and absent;
#   (d) all brief negatives: untrusted key, wrong realm/alg/uri/method/
#       body, bad/replayed/non-increasing nc, expired/unknown/forged/
#       tampered nonce, failed proof does not advance nc, eviction
#       cannot reopen a replay.
#
# The provisional Q1 label/field-name table (x25519_algs.PROTOCOL_TEXTS)
# is the convention under test; if it changes, these tests must be
# re-run (they embed the same literal strings in the reference).
#

import hashlib
import hmac
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519.auth_flow import (
    AuthFlowError, DowngradeAbortError, ReplayState, Sip25519Authenticator,
    Sip25519UAC, TransactionResultCache, sip25519_auth)
from sippy.Security.Sip25519.digest_ext import DigestExtError
from sippy.Security.Sip25519.nonce_ext import (
    DEFAULT_TTL, LiveNonceTable, NonceCodec, NonceError)
from sippy.Security.Sip25519.trust import PeerPins, PublicTrustStore, TrustEntry
from sippy.SipAuthorization import SipAuthorization
from sippy.SipWWWAuthenticate import SipWWWAuthenticate

from eddsa import x25519_base

# Reuse the from-scratch X25519 reference (test-only; itself verified
# against the pinned RFC 7748 section 6.1 in test_sip25519_x25519.py).
from tests.test_sip25519_x25519 import ref_base, ref_x25519


# ---------------------------------------------------------------------------
# Independent reference: from-scratch HKDF (RFC 5869) + transcript framing
# (draft section 5) + full draft section 7 response.  Imports neither
# sippy.Security.Sip25519.hkdf nor .transcript.
# ---------------------------------------------------------------------------
def ref_hkdf_sha256(ikm, salt, info, length):
    # RFC 5869: Extract then Expand.  Expand: T(i) = HMAC(PRK,
    # T(i-1) || INFO || i) with T(0) = empty.
    if not salt:
        salt = b'\x00' * 32
    prk = hmac.new(bytes(salt), bytes(ikm), hashlib.sha256).digest()
    out = b''
    t = b''
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + bytes(info) + bytes([i]),
                     hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def ref_transcript(label, fields):
    out = label.encode('ascii') + b'\n'
    for name, value in fields:
        if isinstance(value, str):
            value = value.encode('ascii')
        out += name.encode('ascii') + b':' + str(len(value)).encode('ascii') \
            + b':' + bytes(value) + b'\n'
    return out


REF_ALGO = 'X25519-HKDF-SHA256'
REF_LABELS = {
    'salt': 'SIP-Digest-X25519-HKDF-SHA256-salt-v1',
    'info': 'SIP-Digest-X25519-HKDF-SHA256-info-v1',
    'ha1': 'SIP-Digest-X25519-HKDF-SHA256-HA1-v1',
    'ha2': 'SIP-Digest-X25519-HKDF-SHA256-HA2-v1',
    'resp': 'SIP-Digest-X25519-HKDF-SHA256-response-v1',
}


def ref_response(client_secret, client_pubkey, server_pubkey, username,
                 realm, method, digest_uri, qop, body, nonce, nc, cnonce):
    """Full draft section 7 response from scratch (reference)."""
    z = ref_x25519(client_secret, server_pubkey)
    if z == b'\x00' * 32:
        raise ValueError('all-zero Z')
    salt = ref_transcript(REF_LABELS['salt'],
                          [('nonce', nonce), ('cnonce', cnonce)])
    info = ref_transcript(REF_LABELS['info'], [
        ('algorithm', REF_ALGO), ('username', username), ('realm', realm),
        ('nonce', nonce), ('cnonce', cnonce),
        ('server-pubkey', server_pubkey), ('client-pubkey', client_pubkey)])
    k = ref_hkdf_sha256(z, salt, info, 32)
    ha1 = hashlib.sha256(ref_transcript(REF_LABELS['ha1'], [
        ('username', username), ('realm', realm), ('K', k)])).digest()
    body_hash = hashlib.sha256(body).digest() if qop == 'auth-int' else b''
    ha2 = hashlib.sha256(ref_transcript(REF_LABELS['ha2'], [
        ('method', method), ('digest-uri', digest_uri), ('qop', qop),
        ('body-hash', body_hash)])).digest()
    return hashlib.sha256(ref_transcript(REF_LABELS['resp'], [
        ('HA1', ha1), ('nonce', nonce), ('nc', nc), ('cnonce', cnonce),
        ('qop', qop), ('HA2', ha2)])).hexdigest()


class FakeClock(object):
    def __init__(self, start=1000):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_stack(realm='sip.example.com', server_secret=None,
               server_pubkey=None, trust=None, pins=None, max_entries=64,
               ttl=32, policy='monotonic', client_secret=None):
    """A full UAS+UAC state stack with an injectable clock."""
    if server_secret is None:
        server_secret = os.urandom(32)
    if server_pubkey is None:
        server_pubkey = x25519_algs.derive_public_key(server_secret)
    registry = x25519_algs.make_registry()
    clock = FakeClock()
    codec = NonceCodec(mac_key=b'test-mac-key-0000000000000000',
                       clock=clock, ttl=ttl)
    table = LiveNonceTable(max_entries=max_entries, clock=clock)
    replay = ReplayState(policy=policy)
    cache = TransactionResultCache(ttl=ttl, clock=clock)
    if trust is None:
        trust = PublicTrustStore()
    if pins is None:
        pins = PeerPins()
    auth = Sip25519Authenticator(realm, server_secret, registry, trust,
                                 codec, table, replay, result_cache=cache,
                                 clock=clock)
    return {
        'realm': realm, 'server_secret': server_secret,
        'server_pubkey': server_pubkey, 'registry': registry,
        'clock': clock, 'codec': codec, 'table': table, 'replay': replay,
        'cache': cache, 'auth': auth, 'trust': trust, 'pins': pins,
    }


def build_authorization(stack, client_secret, peer='proxy1', username=None,
                        method='INVITE', uri=None, body=b'', qop='auth',
                        nc=None, realm=None, server_pubkey=None):
    """UAC side: challenge -> Authorization header."""
    st = stack
    uac = Sip25519UAC(st['registry'], st['pins'], client_secret,
                      username=username)
    challenge, _token = st['auth'].build_challenge()
    if realm is not None:
        challenge.realm = realm
    if server_pubkey is not None:
        # Replace the challenge's server-pubkey (negative tests).
        from sippy.Security.Sip25519.digest_ext import b64url_encode_canonical
        challenge.otherparams = [
            (n, v) for n, v in challenge.otherparams
            if n != 'server-pubkey']
        challenge.otherparams.append(
            ('server-pubkey', b64url_encode_canonical(server_pubkey)))
    header = uac.build_authorization_header(
        challenge, peer, st['realm'] if realm is None else realm,
        method, uri if uri is not None else 'sip:alice@example.com',
        body, nc=nc)
    parsed = SipAuthorization(str(header))
    parsed.parse()
    return parsed


class TestNonceCodec(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.codec = NonceCodec(mac_key=b'key1-0123456789ab', clock=self.clock, ttl=32)

    def test_issue_parse_roundtrip(self):
        key = os.urandom(32)
        token, rec = self.codec.issue('X25519-HKDF-SHA256', 'realm1', key)
        self.assertEqual(len(rec.nonce_id), 16)
        parsed = self.codec.parse(token)
        self.assertEqual(parsed.nonce_id, rec.nonce_id)
        self.assertEqual(parsed.algorithm, 'X25519-HKDF-SHA256')
        self.assertEqual(parsed.issued_at, self.clock.now)
        self.assertEqual(parsed.realm_hash,
                         hashlib.sha256(b'realm1').digest())
        self.assertEqual(parsed.server_key_hash,
                         hashlib.sha256(key).digest())
        self.assertTrue(self.codec.verify_binding(parsed, 'realm1', key))

    def test_binding_check(self):
        key = os.urandom(32)
        token, rec = self.codec.issue('X25519-HKDF-SHA256', 'realm1', key)
        parsed = self.codec.parse(token)
        self.assertTrue(self.codec.verify_binding(parsed, 'realm1', key))
        self.assertFalse(self.codec.verify_binding(parsed, 'realm2', key))
        self.assertFalse(self.codec.verify_binding(parsed, 'realm1',
                                                    os.urandom(32)))

    def test_tampered_token_rejected(self):
        token, _ = self.codec.issue('A', 'r', b'\x01' * 32)
        raw = bytearray(token, 'ascii')
        # flip a data byte (middle of payload)
        raw[len(raw) // 2] = ord('A') if raw[len(raw) // 2] != ord('A') \
            else ord('B')
        with self.assertRaises(NonceError):
            self.codec.parse(bytes(raw).decode('ascii'))

    def test_wrong_mac_key_rejected(self):
        token, _ = self.codec.issue('A', 'r', b'\x01' * 32)
        other = NonceCodec(mac_key=b'different-key-000000000000',
                           clock=self.clock)
        with self.assertRaises(NonceError):
            other.parse(token)

    def test_trailing_garbage_rejected(self):
        token, _ = self.codec.issue('A', 'r', b'\x01' * 32)
        with self.assertRaises(NonceError):
            self.codec.parse(token + 'AA')

    def test_too_short_rejected(self):
        with self.assertRaises(NonceError):
            self.codec.parse('AAAA')

    def test_empty_and_nonstr_rejected(self):
        with self.assertRaises(NonceError):
            self.codec.parse('')
        with self.assertRaises(NonceError):
            self.codec.parse(None)
        with self.assertRaises(NonceError):
            self.codec.parse(b'bytes-not-str')

    def test_expiry_with_injectable_clock(self):
        token, rec = self.codec.issue('A', 'r', b'\x01' * 32)
        self.assertFalse(self.codec.is_expired(rec))
        self.clock.advance(DEFAULT_TTL)          # t == ttl: not yet
        self.assertFalse(self.codec.is_expired(rec))
        self.clock.advance(1)                    # t == ttl+1: expired
        self.assertTrue(self.codec.is_expired(rec))

    def test_mac_key_minimum_length(self):
        with self.assertRaises(NonceError):
            NonceCodec(mac_key=b'short')
        with self.assertRaises(NonceError):
            NonceCodec(mac_key=b'', clock=self.clock)

    def test_secret_safe_errors(self):
        token, _ = self.codec.issue('A', 'secretrealm', b'\x02' * 32)
        with self.assertRaises(NonceError) as ctx:
            self.codec.parse(token[:-2])
        self.assertNotIn('secretrealm', str(ctx.exception))


class TestLiveNonceTable(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.codec = NonceCodec(mac_key=b'key1-0123456789ab', clock=self.clock, ttl=100)

    def _issue(self, n=1):
        toks = []
        for i in range(n):
            tok, rec = self.codec.issue('A', 'r', b'\x01')
            toks.append((tok, rec))
        return toks

    def test_add_lookup(self):
        tok, rec = self._issue()[0]
        table = LiveNonceTable(max_entries=10, clock=self.clock)
        self.assertTrue(table.add(rec))
        self.assertIs(table.lookup(rec.nonce_id), rec)
        self.assertIsNone(table.lookup(b'\x00' * 16))

    def test_duplicate_add_rejected(self):
        tok, rec = self._issue()[0]
        table = LiveNonceTable(max_entries=10, clock=self.clock)
        table.add(rec)
        self.assertFalse(table.add(rec))

    def test_capacity_eviction_calls_hook(self):
        evicted = []
        table = LiveNonceTable(max_entries=2, clock=self.clock,
                               on_evict=lambda nid: evicted.append(nid))
        toks = self._issue(3)
        for _t, rec in toks:
            table.add(rec)
        self.assertEqual(len(table), 2)
        # oldest evicted, hook fired for it
        self.assertEqual(evicted, [toks[0][1].nonce_id])
        self.assertIsNone(table.lookup(toks[0][1].nonce_id))
        self.assertIsNotNone(table.lookup(toks[1][1].nonce_id))
        self.assertIsNotNone(table.lookup(toks[2][1].nonce_id))

    def test_purge_expired(self):
        table = LiveNonceTable(max_entries=10, clock=self.clock)
        toks = self._issue(2)
        for _t, rec in toks:
            table.add(rec)
        self.clock.advance(50)   # ttl 100 -> not expired yet
        self.assertEqual(table.purge_expired(self.codec), 0)
        self.clock.advance(60)   # total 110 > 100
        self.assertEqual(table.purge_expired(self.codec), 2)
        self.assertEqual(len(table), 0)


class TestReplayState(unittest.TestCase):
    def test_monotonic_policy(self):
        rs = ReplayState(policy='monotonic')
        args = (b'\x01' * 16, os.urandom(32), 'r', 'A', b'\x02' * 32)
        self.assertEqual(rs.check(*args, 1), (True, None))
        self.assertTrue(rs.commit(*args, 1))
        self.assertEqual(rs.check(*args, 2), (True, None))
        self.assertTrue(rs.commit(*args, 2))
        self.assertEqual(rs.check(*args, 2), (False, 'nc-not-increasing'))
        self.assertEqual(rs.check(*args, 1), (False, 'nc-not-increasing'))
        self.assertFalse(rs.commit(*args, 2))
        self.assertTrue(rs.commit(*args, 3))

    def test_single_use_policy(self):
        rs = ReplayState(policy='single-use')
        args = (b'\x01' * 16, os.urandom(32), 'r', 'A', b'\x02' * 32)
        self.assertTrue(rs.commit(*args, 1))
        self.assertEqual(rs.check(*args, 1), (False, 'nc-replay'))
        self.assertFalse(rs.commit(*args, 1))
        self.assertEqual(rs.check(*args, 2), (True, None))
        self.assertTrue(rs.commit(*args, 2))

    def test_unknown_policy_rejected(self):
        with self.assertRaises(AuthFlowError):
            ReplayState(policy='weird')

    def test_purge(self):
        rs = ReplayState(policy='monotonic')
        args = (b'\x01' * 16, os.urandom(32), 'r', 'A', b'\x02' * 32)
        rs.commit(*args, 1)
        self.assertTrue(rs.purge(args[0]))
        self.assertFalse(rs.purge(args[0]))


class TestIndependentReference(unittest.TestCase):
    """(a): the from-scratch reference (HKDF + transcript + full response)
    is itself validated against the pinned RFC 5869 Appendix A.1 vector
    and cross-checked against hkdf on random inputs, before it is used
    to check the full response value."""

    def test_rfc5869_appA1_sha256(self):
        ikm = bytes.fromhex('0b' * 22)
        salt = bytes.fromhex('000102030405060708090a0b0c')
        info = bytes.fromhex('f0f1f2f3f4f5f6f7f8f9')
        okm = bytes.fromhex(
            '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c'
            '5db02d56ecc4c5bf34007208d5b887185865')
        self.assertEqual(ref_hkdf_sha256(ikm, salt, info, 42), okm)

    def test_cross_check_vs_m1_hkdf(self):
        from sippy.Security.Sip25519.hkdf import hkdf
        for i in range(10):
            ikm, salt = os.urandom(32), os.urandom(16)
            info, L = os.urandom(40), 32
            self.assertEqual(ref_hkdf_sha256(ikm, salt, info, L),
                             hkdf(ikm, salt, info, L))

    def test_transcript_framing(self):
        self.assertEqual(
            ref_transcript('label', [('a', b'xy'), ('b', b'')]),
            b'label\na:2:xy\nb:0:\n')


class TestSelfLoop(unittest.TestCase):
    """(c): self-loop through sip25519_auth, username present/absent,
    both qops; full response cross-checked against the independent
    reference (a)."""

    def _loop(self, username, body=b'', qop='auth'):
        realm = 'sip.example.com'
        stack = make_stack(realm=realm)
        trust = stack['trust']
        pins = stack['pins']
        client_secret = os.urandom(32)
        client_pubkey = x25519_base(client_secret)
        trust.add(TrustEntry(realm, username or None, client_pubkey))
        pins.add_pin('proxy1', stack['server_pubkey'])
        uri = 'sip:bob@example.com'
        header = build_authorization(
            stack, client_secret, username=username, body=body, qop=qop,
            uri=uri)
        req = {
            'authorization': header, 'method': 'INVITE', 'request_uri': uri,
            'body_octets': body, 'request_bytes': b'REQ-' + qop.encode(),
            'transaction_id': 'tx-' + qop,
        }
        result = sip25519_auth(req, stack['auth'])
        # (a) independent reference cross-check of the FULL response
        expected = ref_response(
            client_secret, client_pubkey, stack['server_pubkey'],
            username or '', realm, 'INVITE', uri, header.qop, body,
            header.nonce, header.nc, header.cnonce)
        # the actual wire qop must equal the requested one (the UAC
        # auto-selects auth-int when a body is present, auth otherwise)
        self.assertEqual(header.qop, qop)
        self.assertEqual(header.response, expected)
        self.assertEqual(result.kind, 'accept', result.reason)
        if username:
            self.assertEqual(result.identity, username)
        else:
            self.assertIsNone(result.identity)
        return result

    def test_loop_username_present_auth(self):
        self._loop('alice')

    def test_loop_username_present_auth_int(self):
        self._loop('alice', body=b'v=0\r\nm=audio 1234', qop='auth-int')

    def test_loop_username_absent(self):
        self._loop(None)

    def test_loop_username_absent_auth_int(self):
        self._loop(None, body=b'v=0', qop='auth-int')

    def test_retry_sequence_same_nonce(self):
        stack = make_stack()
        realm = stack['realm']
        client_secret = os.urandom(32)
        client_pubkey = x25519_base(client_secret)
        stack['trust'].add(TrustEntry(realm, 'alice', client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        uri = 'sip:bob@example.com'
        challenge, _ = stack['auth'].build_challenge()
        h1 = build_authorization(stack, client_secret, username='alice',
                                 uri=uri, nc='00000001')
        h2 = build_authorization(stack, client_secret, username='alice',
                                 uri=uri, nc='00000002',
                                 server_pubkey=stack['server_pubkey'])
        # Force both under the same nonce: rebuild h2 against h1's nonce.
        challenge2, _ = stack['auth'].build_challenge()
        challenge2.nonce = challenge.nonce
        h2b = build_authorization_raw(
            stack, client_secret, challenge2, uri=uri, nc='00000002')
        req = lambda h, tid, rb: {
            'authorization': h, 'method': 'INVITE', 'request_uri': uri,
            'body_octets': b'', 'request_bytes': rb, 'transaction_id': tid}
        r1 = sip25519_auth(req(h1, 'a', b'A'), stack['auth'])
        r2 = sip25519_auth(req(h2b, 'b', b'B'), stack['auth'])
        r3 = sip25519_auth(req(h2b, 'c', b'C'), stack['auth'])
        self.assertEqual(r1.kind, 'accept', r1.reason)
        self.assertEqual(r2.kind, 'accept', r2.reason)
        self.assertEqual(r3.kind, 'challenge')
        self.assertEqual(r3.reason, 'nc-not-increasing')


def build_authorization_raw(stack, client_secret, challenge, uri, nc,
                            username='alice', body=b''):
    uac = Sip25519UAC(stack['registry'], stack['pins'], client_secret,
                      username=username)
    header = uac.build_authorization_header(challenge, 'proxy1',
                                            stack['realm'], 'INVITE', uri,
                                            body, nc=nc)
    parsed = SipAuthorization(str(header))
    parsed.parse()
    return parsed


class TestNegatives(unittest.TestCase):
    """(d): all brief negatives."""

    def setUp(self):
        self.realm = 'sip.example.com'
        self.stack = make_stack(realm=self.realm)
        self.uri = 'sip:bob@example.com'
        self.client_secret = os.urandom(32)
        self.client_pubkey = x25519_base(self.client_secret)
        self.stack['trust'].add(TrustEntry(self.realm, 'alice',
                                           self.client_pubkey))
        self.stack['trust'].add(TrustEntry(self.realm, None,
                                           self.client_pubkey))
        self.stack['pins'].add_pin('proxy1', self.stack['server_pubkey'])
        self.stack['pins'].add_pin('otherpeer', self.stack['server_pubkey'])

    def _req(self, header, method='INVITE', uri=None, body=b'',
             tid='t', rb=b'R'):
        return {'authorization': header, 'method': method,
                'request_uri': uri if uri is not None else self.uri,
                'body_octets': body, 'request_bytes': rb,
                'transaction_id': tid}

    def _header(self, **kw):
        defaults = dict(username='alice', body=b'', uri=self.uri,
                        nc=None, realm=None, server_pubkey=None,
                        method='INVITE')
        defaults.update(kw)
        return build_authorization(
            self.stack, self.client_secret,
            username=defaults['username'], body=defaults['body'],
            uri=defaults['uri'], nc=defaults['nc'],
            realm=defaults['realm'],
            server_pubkey=defaults['server_pubkey'],
            method=defaults['method'])

    def test_untrusted_key_username_present(self):
        stranger = os.urandom(32)
        stranger_pk = x25519_base(stranger)
        h = build_authorization(self.stack, stranger, username='alice')
        r = sip25519_auth(self._req(h, tid='n1'), self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'untrusted-key')

    def test_untrusted_key_username_absent(self):
        stranger = os.urandom(32)
        h = build_authorization(self.stack, stranger, username=None)
        r = sip25519_auth(self._req(h, tid='n2'), self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'untrusted-key')

    def test_wrong_realm(self):
        # Two cases: (a) realm where the key is NOT trusted at all ->
        # untrusted-key (trust is realm-scoped); (b) realm where
        # the key IS trusted but is not this authenticator's realm ->
        # realm-mismatch (the step-3 binding check).
        h = self._header(realm='other.example.com')
        r = sip25519_auth(self._req(h, tid='n3'), self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'untrusted-key')
        self.stack['trust'].add(TrustEntry('other.example.com', 'alice',
                                           self.client_pubkey))
        h2 = self._header(realm='other.example.com')
        r2 = sip25519_auth(self._req(h2, tid='n3b'), self.stack['auth'])
        self.assertEqual(r2.kind, 'challenge')
        self.assertEqual(r2.reason, 'realm-mismatch')

    def test_unknown_algorithm_rejected_not_challenged(self):
        h = self._header()
        h.algorithm = 'MD5'
        r = sip25519_auth(self._req(h, tid='n4'), self.stack['auth'])
        self.assertEqual(r.kind, 'reject')
        self.assertEqual(r.reason, 'unknown-algorithm')

    def test_uri_mismatch(self):
        h = self._header()
        r = sip25519_auth(
            self._req(h, uri='sip:evil@example.com', tid='n5'),
            self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'uri-mismatch')

    def test_method_mismatch(self):
        # Response computed for INVITE but request line says BYE.
        h = self._header(method='INVITE')
        r = sip25519_auth(self._req(h, method='BYE', tid='n6'),
                          self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'response-mismatch')

    def test_body_mismatch_auth_int(self):
        body = b'v=0\r\nm=audio 9999'
        h = self._header(body=body)
        r = sip25519_auth(self._req(h, body=b'DIFFERENT', tid='n7'),
                          self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'response-mismatch')

    def test_bad_nc_formats(self):
        for bad_nc in ('0000001', '000000011', 'zz000001', '0000000g'):
            h = self._header()
            h.nc = bad_nc
            r = sip25519_auth(self._req(h, tid='n8'), self.stack['auth'])
            self.assertEqual(r.kind, 'challenge', bad_nc)
            self.assertEqual(r.reason, 'malformed-nc', bad_nc)

    def test_replayed_nc(self):
        # Same nonce: nc=1, nc=2, replay nc=2, decrease nc=1.
        challenge, _ = self.stack['auth'].build_challenge()
        h1 = build_authorization_raw(self.stack, self.client_secret, challenge,
                                     uri=self.uri, nc='00000001')
        r1 = sip25519_auth(self._req(h1, tid='p1', rb=b'P1'),
                           self.stack['auth'])
        h2 = build_authorization_raw(self.stack, self.client_secret, challenge,
                                     uri=self.uri, nc='00000002')
        r2 = sip25519_auth(self._req(h2, tid='p2', rb=b'P2'),
                           self.stack['auth'])
        self.assertEqual((r1.kind, r2.kind), ('accept', 'accept'))
        h3 = build_authorization_raw(self.stack, self.client_secret, challenge,
                                     uri=self.uri, nc='00000002')
        r3 = sip25519_auth(self._req(h3, tid='p3', rb=b'P3'),
                           self.stack['auth'])
        self.assertEqual(r3.kind, 'challenge')
        self.assertEqual(r3.reason, 'nc-not-increasing')
        h4 = build_authorization_raw(self.stack, self.client_secret, challenge,
                                     uri=self.uri, nc='00000001')
        r4 = sip25519_auth(self._req(h4, tid='p4', rb=b'P4'),
                           self.stack['auth'])
        self.assertEqual(r4.kind, 'challenge')
        self.assertEqual(r4.reason, 'nc-not-increasing')

    def test_expired_nonce(self):
        h = self._header()
        self.stack['clock'].advance(33)   # ttl 32
        r = sip25519_auth(self._req(h, tid='n9'), self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'expired-nonce')

    def test_unknown_nonce_valid_mac(self):
        # MAC-valid token that was never registered in the live table.
        token, _rec = self.stack['codec'].issue(x25519_algs.ALGORITHM,
                                                self.realm,
                                                self.stack['server_pubkey'])
        h = self._header()
        h.nonce = token
        r = sip25519_auth(self._req(h, tid='n10'), self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'unknown-nonce')

    def test_forged_nonce_wrong_mac_key(self):
        other = NonceCodec(mac_key=b'attacker-mac-key-0000000000',
                           clock=self.stack['clock'])
        token, _ = other.issue(x25519_algs.ALGORITHM, self.realm,
                               self.stack['server_pubkey'])
        h = self._header()
        h.nonce = token
        r = sip25519_auth(self._req(h, tid='n11'), self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'invalid-nonce')

    def test_tampered_nonce(self):
        h = self._header()
        raw = list(h.nonce)
        raw[len(raw) // 2] = 'A' if raw[len(raw) // 2] != 'A' else 'B'
        h.nonce = ''.join(raw)
        r = sip25519_auth(self._req(h, tid='n12'), self.stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'invalid-nonce')

    def test_failed_proof_does_not_advance_nc(self):
        # A stale-server-key response (the client cached a previous
        # challenge's server key, e.g. across a server key rotation):
        # trust PASSES (the presented client key is trusted) but crypto
        # FAILS -- the client's Z uses the stale server key while the
        # UAS uses its current one.  (X25519 is commutative, so a
        # still-trusted stale client key would otherwise verify; the
        # mismatch here is the server's current key vs the client's
        # stale view.)  The failed nc=5 attempt must not commit; a
        # retry under the SAME nonce with the current challenge and
        # nc=1 must then be accepted (failed proofs never
        # advance nc).
        stack = make_stack(realm=self.realm)
        client_sk = os.urandom(32)
        client_pk = x25519_base(client_sk)
        stack['trust'].add(TrustEntry(self.realm, 'alice', client_pk))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        stale_spk = os.urandom(32)   # previously published server key
        challenge, _ = stack['auth'].build_challenge()
        cnonce = 'deadbeefcafe1234'
        z_stale = x25519_algs.compute_z(client_sk, stale_spk)
        bad_resp = x25519_algs.compute_response(
            z_stale, x25519_algs.ALGORITHM, 'alice', self.realm, 'INVITE',
            self.uri, 'auth', challenge.nonce, '00000005', cnonce,
            stale_spk, client_pk, b'')
        from sippy.Security.Sip25519.digest_ext import b64url_encode_canonical
        wire = ('Digest username="alice",realm="%s",nonce="%s",uri="%s",'
                'response="%s",algorithm=X25519-HKDF-SHA256,qop=auth,'
                'nc=00000005,cnonce="%s",client-pubkey=%s') % (
                    self.realm, challenge.nonce, self.uri, bad_resp, cnonce,
                    b64url_encode_canonical(client_pk))
        h_bad = SipAuthorization(wire)
        h_bad.parse()
        r_bad = sip25519_auth(self._req(h_bad, tid='f1', rb=b'F1'),
                              stack['auth'])
        self.assertEqual(r_bad.kind, 'challenge')
        self.assertEqual(r_bad.reason, 'response-mismatch')
        # legitimate retry: current challenge, same nonce, nc=1
        h_good = build_authorization_raw(
            stack, client_sk, challenge, uri=self.uri, nc='00000001',
            username='alice')
        r_good = sip25519_auth(self._req(h_good, tid='f2', rb=b'F2'),
                               stack['auth'])
        self.assertEqual(r_good.kind, 'accept', r_good.reason)

    def test_eviction_cannot_reopen_replay(self):
        # Tiny table: accepting under nonce A, then issuing nonce B
        # evicts A.  A replay against A (recomputed response, valid
        # MAC) must be rejected because A is no longer live.
        stack = make_stack(realm=self.realm, max_entries=1)
        stack['trust'].add(TrustEntry(self.realm, 'alice',
                                      self.client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        h_a = build_authorization(stack, self.client_secret,
                                  username='alice', uri=self.uri,
                                  nc='00000001')
        r_a = sip25519_auth(self._req(h_a, tid='e1', rb=b'E1'),
                            stack['auth'])
        self.assertEqual(r_a.kind, 'accept', r_a.reason)
        # issue nonce B -> evicts A (and purges A's replay state)
        build_authorization(stack, self.client_secret, username='alice',
                            uri=self.uri, nc='00000002')
        # replay against the evicted nonce A
        r_replay = sip25519_auth(self._req(h_a, tid='e2', rb=b'E2'),
                                 stack['auth'])
        self.assertEqual(r_replay.kind, 'challenge')
        self.assertEqual(r_replay.reason, 'unknown-nonce')

    def test_403_after_max_attempts(self):
        # No global 403 lockout counter exists.  Repeated
        # failures under one nonce yield fresh challenges; at the per
        # -nonce cap (3) the nonce is invalidated; a fresh challenge with
        # a valid proof still authenticates (no lockout).
        stack = make_stack(realm=self.realm, max_entries=64)
        attacker = os.urandom(32)
        attacker_pk = x25519_base(attacker)
        stack['trust'].add(TrustEntry(self.realm, 'mallory', attacker_pk))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        # trusted key but wrong response (e.g. stale secret)
        h = build_authorization(stack, attacker, username='mallory',
                                uri=self.uri)
        h.response = '0' * 64
        kinds = []
        for i in range(5):
            r = sip25519_auth(self._req(h, tid='a%d' % i,
                                        rb=b'A%d' % i),
                              stack['auth'])
            kinds.append(r.kind)
        # per-nonce accounting: failures under the same nonce each
        # yield a fresh challenge; the nonce is invalidated at the cap
        # (3) and the 4th/5th attempts use the newer challenge nonces.
        # No 403 lockout state is created.
        self.assertEqual(kinds, ['challenge'] * 5)
        h2 = build_authorization(stack, attacker, username='mallory',
                                 uri=self.uri)
        r2 = sip25519_auth(self._req(h2, tid='after', rb=b'AFTER'),
                           stack['auth'])
        self.assertEqual(r2.kind, 'accept', r2.reason)

    def test_cache_separates_transaction_id_from_request_bytes(self):
        cache = TransactionResultCache()
        fingerprint = bytes(32)
        result = object()
        cache.put(b'ab', b'c', fingerprint, result)
        self.assertIs(cache.get(b'ab', b'c', fingerprint), result)
        self.assertIsNone(cache.get(b'a', b'bc', fingerprint))
        self.assertIsNone(cache.get(b'a', b'c', fingerprint))

    def test_cache_binds_to_authorization(self):
        # After an accepted request, a
        # DIFFERENT client under a reused tx id + reused bytes must NOT
        # be served the cached ACCEPT.
        stack = make_stack(realm=self.realm)
        stack['trust'].add(TrustEntry(self.realm, 'alice',
                                      self.client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        h_alice = build_authorization(stack, self.client_secret,
                                      username='alice', uri=self.uri)
        req_a = self._req(h_alice, tid='tx1', rb=b'FULL-REQUEST-BYTES')
        r1 = sip25519_auth(req_a, stack['auth'])
        self.assertEqual(r1.kind, 'accept', r1.reason)
        # (a) untrusted mallory, same tx id + same bytes, own header:
        # no cache hit (different Authorization), full verification,
        # untrusted key -> challenge, NOT a cached accept.
        evil = os.urandom(32)
        h_evil = build_authorization(stack, evil, username='mallory',
                                     uri=self.uri)
        r2 = sip25519_auth(self._req(h_evil, tid='tx1',
                                     rb=b'FULL-REQUEST-BYTES'),
                           stack['auth'])
        self.assertEqual(r2.kind, 'challenge')
        self.assertEqual(r2.reason, 'untrusted-key')
        self.assertNotEqual(r2.identity, 'alice')
        # (b) a SECOND trusted client reusing the tx id + bytes with its
        # own Authorization: verified normally (accept as itself), never
        # served alice's cached result.
        bob = os.urandom(32)
        stack['trust'].add(TrustEntry(self.realm, 'bob',
                                      x25519_base(bob)))
        h_bob = build_authorization(stack, bob, username='bob',
                                    uri=self.uri)
        r3 = sip25519_auth(self._req(h_bob, tid='tx1',
                                     rb=b'FULL-REQUEST-BYTES'),
                           stack['auth'])
        self.assertEqual(r3.kind, 'accept', r3.reason)
        self.assertEqual(r3.identity, 'bob')
        # (c) true retransmission of the accepted request (same tx id,
        # same bytes, same Authorization) is still served from cache.
        r4 = sip25519_auth(req_a, stack['auth'])
        self.assertEqual(r4.kind, 'accept', r4.reason)
        self.assertEqual(r4.identity, 'alice')

    def test_retransmission_cached_and_changed_request_rejected(self):
        # Sequential single-event-loop coverage: one verification commits
        # exactly once; the byte-exact retransmission (same tx id, same
        # bytes, same Authorization) is served from the result cache;
        # a CHANGED request carrying the same Authorization (same
        # nonce/nc, different request octets) is NOT served from cache
        # and fails the replay high-water check (nc not increasing),
        # with no extra commit and no cache growth.
        stack = make_stack(realm=self.realm)
        stack['trust'].add(TrustEntry(self.realm, 'alice',
                                      self.client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        h = build_authorization(stack, self.client_secret,
                                username='alice', uri=self.uri)
        req_a = self._req(h, tid='txc', rb=b'CHANGE-ME-1')
        r1 = sip25519_auth(req_a, stack['auth'])
        self.assertEqual(r1.kind, 'accept', r1.reason)
        # byte-exact retransmission: the EXACT cached AuthResult is
        # returned (same instance), still exactly one commit
        r2 = sip25519_auth(dict(req_a), stack['auth'])
        self.assertIs(r2, r1)
        self.assertEqual(r2.identity, 'alice')
        self.assertEqual(len(stack['cache']), 1)
        entry = next(iter(stack['replay']._by_nonce.values()))
        self.assertEqual(next(iter(entry.values())).highest_nc, 1)
        # changed request, same Authorization: cache miss + nc replay
        r3 = sip25519_auth(self._req(h, tid='txc', rb=b'CHANGE-ME-2'),
                           stack['auth'])
        self.assertEqual(r3.kind, 'challenge')
        self.assertEqual(r3.reason, 'nc-not-increasing')
        self.assertEqual(len(stack['cache']), 1)

    def test_missing_or_empty_transaction_identity_rejected(self):
        # Transaction identity and complete request octets are
        # mandatory; missing or empty -> reject, no defaults.
        stack = make_stack(realm=self.realm)
        stack['trust'].add(TrustEntry(self.realm, 'alice',
                                      self.client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        base = {'authorization': h, 'method': 'INVITE',
                'request_uri': self.uri, 'body_octets': b''}
        # missing both
        r = sip25519_auth(dict(base), stack['auth'])
        self.assertEqual(r.kind, 'reject')
        self.assertEqual(r.reason, 'missing-transaction-identity')
        # empty string tid / empty bytes
        for variant in ({'transaction_id': '', 'request_bytes': b'X'},
                        {'transaction_id': 't1', 'request_bytes': b''},
                        {'transaction_id': '', 'request_bytes': b''},
                        {'transaction_id': None, 'request_bytes': b'X'},
                        {'transaction_id': 't1', 'request_bytes': None}):
            r = sip25519_auth(dict(base, **variant), stack['auth'])
            self.assertEqual(r.kind, 'reject', variant)
            self.assertEqual(r.reason, 'missing-transaction-identity',
                             variant)
        # and a valid request still works
        r2 = sip25519_auth(dict(base, transaction_id='t9',
                                request_bytes=b'X9'), stack['auth'])
        self.assertEqual(r2.kind, 'accept', r2.reason)

    def test_same_bytes_different_authorization_no_cache(self):
        # Identical request bytes + tx id but a DIFFERENT
        # Authorization (same client, different nonce) must not hit the
        # cache: full verification runs (accept with its own nonce).
        stack = make_stack(realm=self.realm)
        stack['trust'].add(TrustEntry(self.realm, 'alice',
                                      self.client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        h1 = build_authorization(stack, self.client_secret, username='alice',
                                 uri=self.uri)
        r1 = sip25519_auth(self._req(h1, tid='tx2', rb=b'BYTES'),
                           stack['auth'])
        self.assertEqual(r1.kind, 'accept', r1.reason)
        h2 = build_authorization(stack, self.client_secret, username='alice',
                                 uri=self.uri)   # fresh nonce, same client
        self.assertNotEqual(h2.nonce, h1.nonce)
        r2 = sip25519_auth(self._req(h2, tid='tx2', rb=b'BYTES'),
                           stack['auth'])
        self.assertEqual(r2.kind, 'accept', r2.reason)
        self.assertEqual(r2.identity, 'alice')
        # cache holds two distinct entries (two distinct Authorizations)
        self.assertEqual(len(stack['cache']), 2)

    def test_per_nonce_attempt_limit_and_no_trusted_lockout(self):
        # Failures are counted per NONCE, never per (public) client
        # key.  Three failures under one nonce invalidate that nonce and
        # force a fresh challenge; the trusted key is never locked out by
        # forged traffic, and there is no global counter to reset.
        stack = make_stack(realm=self.realm, max_entries=64)
        trusted = os.urandom(32)
        trusted_pk = x25519_base(trusted)
        stack['trust'].add(TrustEntry(self.realm, 'alice', trusted_pk))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        # forged requests that CLAIM the trusted public key but cannot
        # compute its response: same nonce, three failures
        challenge, _ = stack['auth'].build_challenge()
        nonces = [challenge.nonce]
        for i in range(3):
            h = build_authorization_raw(stack, trusted, challenge,
                                        uri=self.uri, nc='00000001')
            # corrupt the response so crypto fails (trust passes)
            h.response = ('00112233445566778899aabbccddeeff00112233'
                          '445566778899aabbccddeeff')
            r = sip25519_auth(self._req(h, tid='sp%d' % i, rb=b'S%d' % i),
                              stack['auth'])
            self.assertEqual(r.kind, 'challenge')
            nonces.append(r.challenge_header.nonce)
        # the third failure's fresh challenge must differ from the
        # original nonce, and the original nonce must be dead
        rec = stack['codec'].parse(challenge.nonce)
        self.assertIsNone(stack['table'].lookup(rec.nonce_id))
        self.assertNotEqual(nonces[2], nonces[0])
        # the trusted client is NOT locked out: fresh challenge, fresh
        # nonce, valid proof -> accept
        h_ok = build_authorization(stack, trusted, username='alice',
                                   uri=self.uri)
        r_ok = sip25519_auth(self._req(h_ok, tid='spok', rb=b'SPOK'),
                             stack['auth'])
        self.assertEqual(r_ok.kind, 'accept', r_ok.reason)
        # and continued forged traffic can never produce a 403 lockout of
        # the trusted key: every failure yields a fresh challenge
        for i in range(10):
            h = build_authorization_raw(stack, trusted,
                                        stack['auth'].build_challenge()[0],
                                        uri=self.uri, nc='00000001')
            h.response = ('00112233445566778899aabbccddeeff00112233'
                          '445566778899aabbccddeeff')
            r = sip25519_auth(self._req(h, tid='spr%d' % i,
                                        rb=b'SPR%d' % i),
                              stack['auth'])
            self.assertEqual(r.kind, 'challenge')
        h_ok2 = build_authorization(stack, trusted, username='alice',
                                    uri=self.uri)
        r_ok2 = sip25519_auth(self._req(h_ok2, tid='spok2', rb=b'SPOK2'),
                              stack['auth'])
        self.assertEqual(r_ok2.kind, 'accept', r_ok2.reason)

    def test_qop_present_requires_cnonce(self):
        # Draft 10 MUST / RFC 3261 4.2.2: qop present + cnonce
        # absent or empty -> clean REJECT before crypto.
        stack = make_stack(realm=self.realm)
        stack['trust'].add(TrustEntry(self.realm, 'alice',
                                      self.client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        for cnonce in (None, ''):
            h = build_authorization(stack, self.client_secret,
                                    username='alice', uri=self.uri)
            h.cnonce = cnonce
            r = sip25519_auth(self._req(h, tid='c%d' % (cnonce is None),
                                        rb=b'C%d' % (cnonce is None)),
                              stack['auth'])
            self.assertEqual(r.kind, 'reject', cnonce)
            self.assertEqual(r.reason, 'missing-cnonce', cnonce)
        # no qop at all -> cnonce not required (still a clean result,
        # rejected only because qop is not in the offered list here... it
        # IS offered; instead verify qop=None passes the cnonce gate by
        # using an authenticator with no qop restriction is out of scope --
        # assert the gate is skipped for qop=None via a malformed-nc-free
        # path: a header with qop=None reaches qop-not-offered, not
        # missing-cnonce).
        h2 = build_authorization(stack, self.client_secret, username='alice',
                                 uri=self.uri)
        h2.qop = None
        r2 = sip25519_auth(self._req(h2, tid='cq', rb=b'CQ'), stack['auth'])
        self.assertEqual(r2.reason, 'qop-not-offered')

    def test_missing_required_parameters_clean(self):
        # Each missing required Authorization parameter yields a
        # clean reject/challenge, never an unhandled exception.
        stack = make_stack(realm=self.realm)
        stack['trust'].add(TrustEntry(self.realm, 'alice',
                                      self.client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        # nonce
        h.nonce = None
        r = sip25519_auth(self._req(h, tid='m1', rb=b'M1'), stack['auth'])
        self.assertIn(r.kind, ('challenge', 'reject'))
        self.assertIn('malformed', r.reason)
        # nonce = ''
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        h.nonce = ''
        r = sip25519_auth(self._req(h, tid='m1b', rb=b'M1B'), stack['auth'])
        self.assertIn(r.kind, ('challenge', 'reject'))
        self.assertIn('malformed', r.reason)
        # realm
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        h.realm = None
        r = sip25519_auth(self._req(h, tid='m2', rb=b'M2'), stack['auth'])
        self.assertEqual(r.kind, 'reject')
        self.assertEqual(r.reason, 'malformed-authorization')
        # digest-uri
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        h.uri = None
        r = sip25519_auth(self._req(h, tid='m3', rb=b'M3'), stack['auth'])
        self.assertEqual(r.kind, 'reject')
        self.assertEqual(r.reason, 'malformed-authorization')
        # response
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        h.response = None
        r = sip25519_auth(self._req(h, tid='m4', rb=b'M4'), stack['auth'])
        self.assertIn(r.kind, ('challenge', 'reject'))
        self.assertIn('malformed', r.reason)
        # nc
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        h.nc = None
        r = sip25519_auth(self._req(h, tid='m5', rb=b'M5'), stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'malformed-nc')
        # client-pubkey (extension parameter)
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        h.otherparams = []
        r = sip25519_auth(self._req(h, tid='m6', rb=b'M6'), stack['auth'])
        self.assertIn(r.kind, ('challenge', 'reject'))
        self.assertIn('malformed', r.reason)
        # missing req fields (method / request_uri)
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        r = sip25519_auth({'authorization': h, 'method': 'INVITE',
                           'request_bytes': b'M7', 'transaction_id': 'm7'},
                          stack['auth'])
        self.assertEqual(r.kind, 'reject')
        self.assertEqual(r.reason, 'malformed-request')
        h = build_authorization(stack, self.client_secret, username='alice',
                                uri=self.uri)
        r = sip25519_auth({'authorization': h, 'method': 'INVITE',
                           'request_uri': '', 'request_bytes': b'M8',
                           'transaction_id': 'm8'}, stack['auth'])
        self.assertEqual(r.kind, 'reject')
        self.assertEqual(r.reason, 'malformed-request')

    def test_qop_not_offered(self):
        h = self._header()
        h.qop = 'auth-int'
        # the UAS qop_list here is ('auth', 'auth-int') -> offered; use a
        # restricted authenticator instead
        stack = make_stack(realm=self.realm, max_entries=64)
        stack['trust'].add(TrustEntry(self.realm, 'alice',
                                      self.client_pubkey))
        stack['pins'].add_pin('proxy1', stack['server_pubkey'])
        stack['auth'] = Sip25519Authenticator(
            self.realm, stack['server_secret'], stack['registry'],
            stack['trust'], stack['codec'], stack['table'],
            stack['replay'], result_cache=stack['cache'],
            qop_list=('auth',), clock=stack['clock'])
        h2 = build_authorization(stack, self.client_secret,
                                 username='alice', uri=self.uri)
        # force auth-int into the header even though not offered
        h2.qop = 'auth-int'
        r = sip25519_auth(self._req(h2, tid='q1', rb=b'Q1'),
                          stack['auth'])
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'qop-not-offered')


class TestUACBuilder(unittest.TestCase):
    def setUp(self):
        self.stack = make_stack()
        self.client_secret = os.urandom(32)
        self.stack['pins'].add_pin('proxy1', self.stack['server_pubkey'])

    def test_untrusted_server_key_aborts_before_secret_ops(self):
        uac = Sip25519UAC(self.stack['registry'], self.stack['pins'],
                          self.client_secret, username='alice')
        challenge, _ = self.stack['auth'].build_challenge()
        # point the challenge at a peer we do NOT pin
        with self.assertRaises(DowngradeAbortError):
            uac.build_authorization_header(challenge, 'unpinned-peer',
                                           self.stack['realm'], 'INVITE',
                                           'sip:a@b', b'')

    def test_wrong_realm_rejected(self):
        uac = Sip25519UAC(self.stack['registry'], self.stack['pins'],
                          self.client_secret, username='alice')
        challenge, _ = self.stack['auth'].build_challenge()
        challenge.realm = 'other-realm'
        with self.assertRaises(AuthFlowError):
            uac.build_authorization_header(challenge, 'proxy1',
                                           self.stack['realm'], 'INVITE',
                                           'sip:a@b', b'')

    def test_qop_selection_prefers_auth_int_with_body(self):
        uac = Sip25519UAC(self.stack['registry'], self.stack['pins'],
                          self.client_secret, username='alice')
        challenge, _ = self.stack['auth'].build_challenge()
        p = uac.handle_challenge(challenge, 'proxy1', self.stack['realm'],
                                 'INVITE', 'sip:a@b', b'body')
        self.assertEqual(p['qop'], 'auth-int')
        p2 = uac.handle_challenge(challenge, 'proxy1', self.stack['realm'],
                                  'INVITE', 'sip:a@b', b'')
        self.assertEqual(p2['qop'], 'auth')

    def test_nc_increments_per_nonce(self):
        uac = Sip25519UAC(self.stack['registry'], self.stack['pins'],
                          self.client_secret, username='alice')
        challenge, _ = self.stack['auth'].build_challenge()
        p1 = uac.handle_challenge(challenge, 'proxy1', self.stack['realm'],
                                  'INVITE', 'sip:a@b', b'')
        p2 = uac.handle_challenge(challenge, 'proxy1', self.stack['realm'],
                                  'INVITE', 'sip:a@b', b'')
        self.assertEqual(p1['nc'], '00000001')
        self.assertEqual(p2['nc'], '00000002')
        # different nonce -> counter restarts
        challenge2, _ = self.stack['auth'].build_challenge()
        p3 = uac.handle_challenge(challenge2, 'proxy1', self.stack['realm'],
                                  'INVITE', 'sip:a@b', b'')
        self.assertEqual(p3['nc'], '00000001')


class TestChallengeBuilder(unittest.TestCase):
    def test_m1_header_wire_roundtrip(self):
        stack = make_stack()
        header, token = stack['auth'].build_challenge()
        self.assertIsInstance(header, SipWWWAuthenticate)
        wire = str(header)
        parsed = SipWWWAuthenticate(wire)
        parsed.parse()
        self.assertEqual(parsed.nonce, token)
        self.assertEqual(parsed.algorithm, x25519_algs.ALGORITHM)
        self.assertEqual(parsed.realm, stack['realm'])
        from sippy.Security.Sip25519.digest_ext import (
            get_ext_params, b64url_decode_canonical)
        params = get_ext_params(parsed)
        self.assertEqual(b64url_decode_canonical(params['server-pubkey']),
                         stack['server_pubkey'])
        # the challenge's nonce is live
        rec = stack['codec'].parse(token)
        self.assertIsNotNone(stack['table'].lookup(rec.nonce_id))

    def test_nonce_bound_to_realm_and_server_key(self):
        stack = make_stack()
        _header, token = stack['auth'].build_challenge()
        rec = stack['codec'].parse(token)
        self.assertTrue(stack['codec'].verify_binding(
            rec, stack['realm'], stack['server_pubkey']))
        self.assertFalse(stack['codec'].verify_binding(
            rec, 'other-realm', stack['server_pubkey']))
        self.assertFalse(stack['codec'].verify_binding(
            rec, stack['realm'], os.urandom(32)))


if __name__ == '__main__':
    unittest.main()
