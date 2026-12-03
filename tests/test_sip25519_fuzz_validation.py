# -*- coding: utf-8 -*-
"""Deterministic seeded malformed-input validation fuzz.

All 3 algorithms (X25519-HKDF-SHA256, X25519-HMAC-SHA256,
R25519-SCHNORR-SHA256) at the ACTUAL parser -> authenticator boundary:
every case is a fresh full protocol loop (fresh nonce mint, real client
proof generation through the UAC), the resulting Authorization WIRE is
mutated, re-parsed with ``SipAuthorization`` (the real parser), and fed to
``Sip25519Authenticator.verify`` (the real UAS boundary).

Oracle discipline:
  * VALID CONTROL: N unmutated fresh loops must be ACCEPTED (proves the
    harness is a genuine boundary, not a code mirror, and that nothing
    rejects all input).
  * MUTATED-INVALID: exactly one field is mutated from a valid proof;
    the outcome must be a CLEAN REJECT: kind in {reject, challenge}
    (i.e. no 200 / no authenticated identity), no exception/traceback.
  * We never claim "all random input must reject": randomness only seeds
    mutations of known-valid proofs; every case has a concrete expected
    outcome.
  * Replay high-water: rejects must not poison the nonce high-water
    (checked in test_09).

Bounded: a few hundred cases total, far below the ~1000 cap. Local stdlib
only (random, re, json, time, base64); no Hypothesis, no service, no
network. Seed + per-class counts + observed outcomes are recorded to
fuzz_seed_counts.json ONLY when
SIP25519_VALIDATION_OUTPUT_DIR is set; default runs write no artifacts.
"""
import base64
import json
import os
import random
import re
import string
import time
import unittest
from tests.sip25519_test_support import RISTRETTO_AVAILABLE

from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519 import x25519_hmac_algs
if RISTRETTO_AVAILABLE:
    from sippy.Security.Sip25519 import ristretto_schnorr as R
else:
    R = None
from sippy.Security.Sip25519.auth_flow import (
    Sip25519Authenticator,
    Sip25519UACAdapter,
    ReplayState,
)
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.registry import (
    X25519_HKDF_SHA256, X25519_HMAC_SHA256, R25519_SCHNORR_SHA256)
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry, PeerPins
from sippy.SipAuthorization import SipAuthorization
if RISTRETTO_AVAILABLE:
    from tests.test_sip25519_r25519_uac import r_scalar
else:
    r_scalar = None

REALM = '127.0.0.1'
URI = 'sip:dst@127.0.0.1'
METHOD = 'INVITE'
BODY = b''
BODY_AUTHINT = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'

OUT_DIR_ENV = 'SIP25519_VALIDATION_OUTPUT_DIR'
# Write artifacts only to the explicitly configured output directory.
# Default test runs write nothing.
RAW_DIR = os.path.abspath(os.environ[OUT_DIR_ENV]) \
    if os.environ.get(OUT_DIR_ENV) else None

# RFC 9496 A.2 invalid 32-octet encodings (first bytes)
R_INVALID_ENC = b'\x05' + b'\x00' * 31
# a VALID encoding (01 00...00) with the sign bit flipped: valid point,
# non-canonical encoding
R_NONCANON_ENC = b'\x01' + b'\x00' * 30 + b'\x80'
IDENTITY_ENC = b'\x00' * 32


def _b64url(b):
    return base64.urlsafe_b64encode(b).decode('ascii').rstrip('=')


def _wire_set_param(wire, name, value, quoted):
    """Replace one parameter value in a Digest header wire string.
    Returns (new_wire, replaced: bool)."""
    if quoted:
        pat = re.compile(r'(%s[ \t]*=[ \t]*)"[^"]*"' % re.escape(name))
        rep = r'\g<1>"%s"' % value
    else:
        pat = re.compile(r'(%s[ \t]*=[ \t]*)[^,]*' % re.escape(name))
        rep = r'\g<1>%s' % value
    new, n = pat.subn(rep, wire, count=1)
    return new, n > 0


def _wire_drop_param(wire, name):
    pat = re.compile(r',?[ \t]*%s[ \t]*=[^,]*' % re.escape(name))
    new, n = pat.subn('', wire, count=1)
    return new, n > 0


class Case(object):
    __slots__ = ('cls', 'name', 'expect', 'ok', 'reason', 'kind')

    def __init__(self, cls, name, expect):
        self.cls = cls
        self.name = name
        self.expect = expect        # 'reject' | 'accept'
        self.ok = False
        self.reason = None
        self.kind = None


class AlgoEnv(object):
    """One algorithm's full-loop machinery (fresh per call)."""

    def __init__(self, algo, seed):
        self.algo = algo
        self.rng = random.Random(seed)
        self.is_r = algo == R25519_SCHNORR_SHA256
        if self.is_r:
            self.server_secret = r_scalar(self.rng)
            self.client_secret = r_scalar(self.rng)
        else:
            self.server_secret = self.rng.randbytes(32)
            self.client_secret = self.rng.randbytes(32)
        self.server_pubkey = self._pubkey(self.server_secret)
        self.client_pubkey = self._pubkey(self.client_secret)
        self._n = 0

    def _pubkey(self, secret):
        if self.is_r:
            return R.derive_public_key(secret)
        return x25519_algs.derive_public_key(secret)

    def _registry(self):
        if self.is_r:
            return R.make_r25519_registry()
        if self.algo == X25519_HMAC_SHA256:
            return x25519_hmac_algs.make_hmac_registry()
        return x25519_algs.make_registry()

    def _authn(self, clock=None):
        reg = self._registry()
        trust = PublicTrustStore()
        trust.add(TrustEntry(REALM, 'alice', self.client_pubkey, self.algo))
        nonce_table = LiveNonceTable(clock=clock) if clock is not None \
            else LiveNonceTable()
        return Sip25519Authenticator(
            REALM, self.server_secret, reg, trust, NonceCodec(), nonce_table,
            ReplayState(), algorithm=self.algo)

    def _uac(self):
        reg = self._registry()
        pins = PeerPins()
        pins.add_pin(REALM, self.server_pubkey)
        kw = {'require_server_proof': True} if self.is_r else {}
        return Sip25519UACAdapter(reg, pins, self.client_secret, REALM,
                                  'alice', **kw)

    def _challenge(self, authn, client_challenge=None):
        if client_challenge is not None:
            return authn.build_challenge(METHOD, URI, client_challenge)
        return authn.build_challenge()

    def _client_build(self, uac, challenge, cc, body):
        if self.is_r:
            sr = None
            for n, v in (challenge.otherparams or []):
                if str(n).lower() == 'server-response':
                    sr = v
            return uac.build(challenge, METHOD, URI, body,
                             client_challenge=cc, server_response=sr,
                             qop_list=','.join(challenge.qop or []))
        return uac.build(challenge, METHOD, URI, body)

    def request_bytes(self, wire, n, body):
        return (
            '%s %s SIP/2.0\r\n'
            'Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKm5f-%d\r\n'
            'From: <sip:alice@127.0.0.1>;tag=ftag%d\r\n'
            'To: <sip:dst@127.0.0.1>\r\n'
            'Call-ID: m5fuzz-%d@127.0.0.1\r\n'
            'CSeq: 1 %s\r\n'
            'Max-Forwards: 70\r\n'
            '%s\r\n'
            'Content-Length: %d\r\n'
            '\r\n' % (METHOD, URI, n, n, n, METHOD, wire, len(body))
        ).encode('utf-8') + body

    def verify_wire(self, authn, wire, n, body):
        """Parse the wire (real parser) and verify (real boundary)."""
        h = SipAuthorization(wire)
        h.parse()
        return authn.verify({
            'authorization': h,
            'method': METHOD,
            'request_uri': URI,
            'body_octets': body,
            'request_bytes': self.request_bytes(wire, n, body),
            'transaction_id': 'm5fuzz-%d@127.0.0.1|z9hG4bKm5f-%d|1'
                              % (n, n),
        })

    def fresh_loop(self, body=BODY):
        """One fresh valid loop. Returns (authn, wire, n)."""
        self._n += 1
        n = self._n
        cc = self.rng.randbytes(32) if self.is_r else None
        authn = self._authn()
        challenge, _tok = self._challenge(authn, cc)
        uac = self._uac()
        hdr = self._client_build(uac, challenge, cc, body)
        return authn, str(hdr), n

    def control(self):
        authn, wire, n = self.fresh_loop()
        return self.verify_wire(authn, wire, n, BODY), n


class TestFuzzAllAlgorithms(unittest.TestCase):
    SEED = 20261121
    CONTROL_N = 10
    BODY_N = 8

    # Class-level counters: unittest instantiates the TestCase per method,
    # so per-instance state would not aggregate across tests.
    counts = None
    failures = None

    @classmethod
    def setUpClass(cls):
        cls.counts = {}
        cls.failures = []

    def setUp(self):
        algos = (X25519_HKDF_SHA256, X25519_HMAC_SHA256)
        if RISTRETTO_AVAILABLE:
            algos += (R25519_SCHNORR_SHA256,)
        self.envs = {}
        for i, algo in enumerate(algos):
            self.envs[algo] = AlgoEnv(algo, self.SEED + 1000 * (i + 1))
        self._cur_env = None

    # ---- recording ------------------------------------------------------
    def _record(self, algo, case, res, kind):
        key = '%s/%s' % (algo, case.cls)
        self.counts.setdefault(key, {'cases': 0, 'ok': 0, 'fail': 0,
                                     'kinds': {}})
        self.counts[key]['cases'] += 1
        self.counts[key]['kinds'][kind] = \
            self.counts[key]['kinds'].get(kind, 0) + 1
        if case.expect == 'reject':
            ok = kind in ('reject', 'challenge')
        else:
            ok = kind == 'accept'
        case.ok = ok
        if ok:
            self.counts[key]['ok'] += 1
        else:
            self.counts[key]['fail'] += 1
            reason = res.reason
            case.reason = 'expect=%s got kind=%s reason=%s' % (
                case.expect, kind, reason)
            self.failures.append((algo, case.cls, case.name, case.reason))

    # ---- tests -----------------------------------------------------------
    def test_01_valid_controls(self):
        # Unmutated fresh loops MUST accept (genuine boundary proof).
        for env in self.envs.values():
            for i in range(self.CONTROL_N):
                case = Case('control', 'valid-loop-%d' % i, 'accept')
                try:
                    res, _n = env.control()
                except Exception as e:
                    self._record(env.algo, case, e, 'traceback')
                    continue
                self._record(env.algo, case, res, res.kind)
        self._assert_clean()

    def _bad_param_values(self, rng, param):
        """(label, bad_value) mutations appropriate to the param's wire
        encoding (X response = lowercase hex; R response = b64url;
        keys = b64url; cnonce = hex token; nc = 8 hex; qop = token;
        nonce = opaque token)."""
        good_tok = rng.randbytes(32)
        hexs = _b64url(good_tok)
        bads = []
        if param in ('client-pubkey',):
            bads.append(('bad-alphabet', hexs + '$'))
            bads.append(('plus-alphabet', hexs.replace('-', '+', 1)
                         if '-' in hexs else hexs[:16] + '+' + hexs[16:]))
            bads.append(('slash-alphabet', hexs.replace('_', '/', 1)
                         if '_' in hexs else hexs[:16] + '/' + hexs[16:]))
            bads.append(('pad-char', hexs + '='))
            b = bytearray(good_tok[:3]); b[2] = (b[2] & 0x3F) | 0x03
            bads.append(('noncanonical-padbits', _b64url(bytes(b))))
            bads.append(('too-short', hexs[:-4]))
            bads.append(('too-long', hexs + 'A'))
            bads.append(('empty', ''))
            bads.append(('whitespace', hexs[:4] + ' ' + hexs[4:]))
            bads.append(('hex-prefix', '0x' + hexs[:8]))
            bads.append(('newlines', hexs[:4] + '\n' + hexs[4:]))
            bads.append(('len-31', _b64url(rng.randbytes(31))))
            bads.append(('len-33', _b64url(rng.randbytes(33))))
        elif param == 'response':
            env = self._cur_env
            if env.is_r:
                bads.append(('bad-alphabet', hexs + '$'))
                bads.append(('pad-char', hexs + '='))
                bads.append(('too-short', hexs[:-4]))
                bads.append(('too-long', hexs + 'A'))
                bads.append(('empty', ''))
                bads.append(('len-63-raw', _b64url(rng.randbytes(63))))
                bads.append(('len-65-raw', _b64url(rng.randbytes(65))))
                bads.append(('zero-proof', _b64url(b'\x00' * 64)))
            else:
                hx = rng.randbytes(32).hex()
                bads.append(('bad-hex-char', hx[:-1] + 'g'))
                bads.append(('too-short-63', hx[:-1]))
                bads.append(('too-long-65', hx + '0'))
                bads.append(('empty', ''))
                bads.append(('whitespace', hx[:4] + ' ' + hx[4:]))
                bads.append(('hex-prefix', '0x' + hx[:8]))
                bads.append(('b64-confusion', _b64url(rng.randbytes(32))))
        elif param == 'cnonce':
            bads.append(('empty', ''))
            bads.append(('too-short', 'ab'))
            bads.append(('too-long', 'ab' * 32))
            bads.append(('bad-chars', '!@#$'))
            bads.append(('non-hex', 'zz' * 8))
        elif param == 'nonce':
            bads.append(('empty', ''))
            bads.append(('short', 'AQ'))
            bads.append(('bad-chars', '!' * 8))
            bads.append(('forged', 'AQAAAA' + rng.randbytes(20).hex()))
        elif param == 'nc':
            bads.append(('zero', '00000000'))
            bads.append(('len-7', '0000001'))
            bads.append(('len-9', '000000001'))
            bads.append(('non-hex', 'gg000001'))
        elif param == 'qop':
            bads.append(('bogus', 'bogus'))
            bads.append(('not-offered', 'auth-int-extended'))
        elif param == 'algorithm':
            env = self._cur_env
            # a genuinely different token per env (HKDF env must NOT be
            # mutated to itself)
            bad = X25519_HKDF_SHA256 if (env.is_r or
                                         env.algo == X25519_HMAC_SHA256) \
                else X25519_HMAC_SHA256
            bads.append(('wrong-algo', bad))
        return bads

    # ---- param mutation runner -------------------------------------------
    def _param_sweep(self, params):
        for env in self.envs.values():
            self._cur_env = env
            rng = env.rng
            for param in params:
                quoted = param in ('response', 'cnonce', 'nonce', 'username')
                for label, bad in self._bad_param_values(rng, param):
                    case = Case('b64url-param', '%s/%s' % (param, label),
                                'reject')
                    authn, wire, n = env.fresh_loop()
                    w2, okrep = _wire_set_param(wire, param, bad, quoted)
                    if not okrep:
                        # param not present on this wire (e.g. algorithm
                        # variant) -> skip, not a failure
                        continue
                    try:
                        res = env.verify_wire(authn, w2, n, BODY)
                    except Exception as e:
                        self._record(env.algo, case, e, 'traceback')
                        continue
                    self._record(env.algo, case, res, res.kind)
        self._assert_clean()

    def test_02_response_cnonce_nonce(self):
        self._param_sweep(('response', 'cnonce', 'nonce', 'client-pubkey'))

    def test_03_nc_qop_algorithm(self):
        self._param_sweep(('nc', 'qop', 'algorithm'))

    def test_04_keys(self):
        for env in self.envs.values():
            self._cur_env = env
            if env.is_r:
                cases = [
                    ('client-pubkey/identity-R', _b64url(IDENTITY_ENC)),
                    ('client-pubkey/noncanonical-enc', _b64url(R_NONCANON_ENC)),
                    ('client-pubkey/invalid-enc-05', _b64url(R_INVALID_ENC)),
                    ('client-pubkey/wrong-trusted-key',
                     _b64url(r_scalar(env.rng))),
                ]
            else:
                cases = [
                    ('client-pubkey/allzero-X', _b64url(IDENTITY_ENC)),
                    ('client-pubkey/wrong-trusted-key',
                     _b64url(env.rng.randbytes(32))),
                    ('client-pubkey/len-31', _b64url(env.rng.randbytes(31))),
                    ('client-pubkey/len-33', _b64url(env.rng.randbytes(33))),
                ]
            for name, bad in cases:
                case = Case('keys', name, 'reject')
                authn, wire, n = env.fresh_loop()
                w2, okrep = _wire_set_param(wire, 'client-pubkey', bad,
                                            quoted=False)
                self.assertTrue(okrep)
                try:
                    res = env.verify_wire(authn, w2, n, BODY)
                except Exception as e:
                    self._record(env.algo, case, e, 'traceback')
                    continue
                self._record(env.algo, case, res, res.kind)
        self._assert_clean()

    @unittest.skipUnless(RISTRETTO_AVAILABLE,
                         'R25519-SCHNORR-SHA256 requires Ristretto255')
    def test_05_r_proof_scalar(self):
        env = self.envs[R25519_SCHNORR_SHA256]
        self._cur_env = env
        # Ristretto255/Ed25519 scalar order L (RFC 9496 section 4).
        L = 2 ** 252 + 27742317777372353535851937790883648493
        cases = [
            ('s_s-ge-L', _b64url(env.rng.randbytes(32)
                                 + (L + 1).to_bytes(32, 'little'))),
            ('s_s-topbit-set', _b64url(
                env.rng.randbytes(32)
                + (1 << 255).to_bytes(32, 'little'))),
        ]
        for name, bad in cases:
            case = Case('r-scalar', name, 'reject')
            authn, wire, n = env.fresh_loop()
            w2, okrep = _wire_set_param(wire, 'response', bad, quoted=True)
            self.assertTrue(okrep)
            try:
                res = env.verify_wire(authn, w2, n, BODY)
            except Exception as e:
                self._record(env.algo, case, e, 'traceback')
                continue
            self._record(env.algo, case, res, res.kind)
        self._assert_clean()

    def test_06_expired_nonce(self):
        import time as _t
        for env in self.envs.values():
            case = Case('expired', 'fake-clock-beyond-ttl', 'reject')
            authn = env._authn()
            cc = env.rng.randbytes(32) if env.is_r else None
            challenge, _tok = env._challenge(authn, cc)
            uac = env._uac()
            hdr = env._client_build(uac, challenge, cc, BODY)
            env._n += 1
            n = env._n
            # advance the authenticator's own clock far beyond the TTL
            # (expiry is checked against self._clock in verify())
            authn._clock = lambda: int(_t.time()) + 10 ** 9
            try:
                res = env.verify_wire(authn, str(hdr), n, BODY)
            except Exception as e:
                self._record(env.algo, case, e, 'traceback')
                continue
            self._record(env.algo, case, res, res.kind)
        self._assert_clean()

    def test_07_header_ext_wire(self):
        for env in self.envs.values():
            self._cur_env = env
            rng = env.rng
            cases = []
            for i in range(4):
                authn, wire, n = env.fresh_loop()
                # duplicate STANDARD param: parser is last-wins
                # (deterministic; the last value is the original valid one
                # -> clean accept; cnonce is transcript-bound so an
                # attacker-chosen value would fail response verification)
                cases.append(('dup-cnonce-last-wins', authn,
                              wire.replace('cnonce="',
                                           'cnonce="AAAA",cnonce="', 1),
                              n, 'accept'))
                # duplicate EXTENSION param: strict parser contract -> clean
                # reject (get_ext_params raises on duplicates)
                cases.append(('dup-client-pubkey', authn,
                              wire.replace('client-pubkey=',
                                           'client-pubkey=AAAA,client-pubkey=',
                                           1),
                              n, 'reject'))
                # (2) truncated header
                cases.append(('truncated', authn, wire[:len(wire) // 2], n,
                              'reject'))
                # (3) non-ASCII inside cnonce
                w3 = wire.replace('cnonce="', 'cnonce="\u00e9', 1)
                cases.append(('non-ascii', authn, w3, n, 'reject'))
                # (4) ASCII control byte inside cnonce
                w4 = wire.replace('cnonce="', 'cnonce="\x01', 1)
                cases.append(('ctrl-byte', authn, w4, n, 'reject'))
            for name, authn, w2, n, expect in cases:
                case = Case('header-ext', name, expect)
                try:
                    res = env.verify_wire(authn, w2, n, BODY)
                except Exception as e:
                    self._record(env.algo, case, e, 'traceback')
                    continue
                self._record(env.algo, case, res, res.kind)
        self._assert_clean()

    def test_08_body_binding(self):
        # auth-int: the exact entity body octets are bound into the proof.
        for env in self.envs.values():
            self._cur_env = env
            for i in range(self.BODY_N):
                case = Case('binding', 'auth-int-body-%d' % i, 'reject')
                authn, challenge, cc, hdr, n = self._fresh_hdr(env,
                                                               BODY_AUTHINT)
                other = env.rng.randbytes(16)
                wire = str(hdr)
                rb = env.request_bytes(wire, n, BODY_AUTHINT)
                h = SipAuthorization(wire)
                h.parse()
                try:
                    res = authn.verify({
                        'authorization': h, 'method': METHOD,
                        'request_uri': URI, 'body_octets': other,
                        'request_bytes': rb,
                        'transaction_id':
                            'm5fuzz-%d@127.0.0.1|z9hG4bKm5f-%d|1' % (n, n)})
                except Exception as e:
                    self._record(env.algo, case, e, 'traceback')
                    continue
                self._record(env.algo, case, res, res.kind)
        self._assert_clean()

    def _fresh_hdr(self, env, body):
        env._n += 1
        n = env._n
        cc = env.rng.randbytes(32) if env.is_r else None
        authn = env._authn()
        challenge, _tok = env._challenge(authn, cc)
        uac = env._uac()
        hdr = env._client_build(uac, challenge, cc, body)
        return authn, challenge, cc, hdr, n

    def test_09_replay_highwater(self):
        for env in self.envs.values():
            self._cur_env = env
            # (a) control: fresh valid loop accepts
            authn, wire, n = env.fresh_loop()
            r1 = env.verify_wire(authn, wire, n, BODY)
            self._record(env.algo, Case('replay', 'control-accept',
                                        'accept'), r1, r1.kind)
            # (b) same proof, NEW transaction identity -> clean reject
            rb2 = env.request_bytes(wire, n + 1000, BODY)
            h2 = SipAuthorization(wire)
            h2.parse()
            r2 = authn.verify({
                'authorization': h2, 'method': METHOD, 'request_uri': URI,
                'body_octets': BODY, 'request_bytes': rb2,
                'transaction_id':
                    'm5fuzz-%d@127.0.0.1|z9hG4bKm5f-%d|1' % (n + 1000,
                                                             n + 1000)})
            self._record(env.algo, Case('replay', 'same-proof-new-tx',
                                        'reject'), r2, r2.kind)
            # (c) nc decrease on the same nonce -> clean reject
            w3, okc = _wire_set_param(wire, 'nc', '00000000', quoted=False)
            self.assertTrue(okc)
            r3 = env.verify_wire(authn, w3, n + 2000, BODY)
            self._record(env.algo, Case('replay', 'nc-decrease',
                                        'reject'), r3, r3.kind)
            # (d) rejects above must NOT poison: a fresh nonce from the
            # SAME authenticator + valid proof still accepts.
            cc2 = env.rng.randbytes(32) if env.is_r else None
            ch2, _t2 = env._challenge(authn, cc2)
            uac2 = env._uac()
            hdr2 = env._client_build(uac2, ch2, cc2, BODY)
            env._n += 1
            n2 = env._n
            r4 = env.verify_wire(authn, str(hdr2), n2, BODY)
            self._record(env.algo, Case('replay', 'fresh-nonce-still-accepts',
                                        'accept'), r4, r4.kind)
        self._assert_clean()

    def _assert_clean(self):
        self.assertEqual(
            self.failures, [],
            'clean-reject violations: %r' % (self.failures[:10],))

    def test_99_dump_counts(self):
        total = sum(v['cases'] for v in self.counts.values())
        ok = sum(v['ok'] for v in self.counts.values())
        out = {
            'seed': self.SEED,
            'total_cases': total,
            'total_ok': ok,
            'total_fail': len(self.failures),
            'per_class': self.counts,
            'failures': self.failures[:50],
            'generated_at': time.time(),
            'oracle': ('mutated-invalid: exactly one field of a valid '
                       'proof mutated on the WIRE, re-parsed by the real '
                       'parser, verified by the real authenticator; expect '
                       'kind in {reject, challenge}, no traceback. valid '
                       'control: unmutated fresh loop must accept. This is '
                       'NOT a claim that all random input rejects.'),
        }
        if RAW_DIR is not None:
            os.makedirs(RAW_DIR, exist_ok=True)
            with open(os.path.join(RAW_DIR, 'fuzz_seed_counts.json'), 'w') as f:
                json.dump(out, f, indent=1)
        self.assertGreater(total, 0)
        self.assertEqual(self.failures, [])


if __name__ == '__main__':
    unittest.main()
