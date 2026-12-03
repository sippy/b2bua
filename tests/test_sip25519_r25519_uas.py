#
# R25519-SCHNORR-SHA256 UAS-side SIP wiring (bounded server half).
#
# Real-UDP full stack (INVITE) with the R25519 core:
#   - explicit R25519 configured server realm, canonical nonzero LE
#     scalar provisioning, algorithm-aware Ristretto public-key
#     derivation (X defaults preserved),
#   - E4 (draft 9.1) prechallenge: initial Authorization with
#     algorithm + client-challenge only -> 401 with a server-response
#     bound to the actual method/URI/realm/nonce/raw qop-list/
#     server-pubkey/client-challenge; no echo; no auth / no RADIUS /
#     no forwarding / no failure-budget charge;
#   - plain initial request (no Authorization) -> ordinary unsigned
#     challenge (documented local policy),
#   - full R authorization responses: both username modes, auth /
#     auth-int, non-ASCII exact wire octets; malformed / non-canonical
#     proof / point / scalar; cross X/R substitution; replay, forged /
#     expired nonce, decreased nc; TM retransmission cache replays the
#     same 401 once,
#   - file-based MyConfigParser.read -> CallMap path with 0600 scalar +
#     trust entries; R+X combination explicitly rejected; both-X and
#     no-config regressions.
#
# Reuses the UAS fixture (tests/test_sip25519_uas.py: UASenv helpers,
# make_invite, recv_response, free_port) and the independent reference
# (tests/test_sip25519_ristretto.py: ref_verify_server_proof).
# The UAS fixture scopes its own rtpsynth stub and must be imported first.
#
import base64
import hashlib
import os
import socket
import tempfile
import threading
import time
import unittest
from tests.sip25519_test_support import (
    skipUnlessRistretto, require_ristretto)

require_ristretto()

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from sippy.Core.EventDispatcher import ED2
from sippy.MyConfigParser import MyConfigParser
from sippy.SipTransactionManager import SipTransactionManager
from sippy.B2B.Route import B2BRoute
from sippy.b2bua import CallMap
from sippy.SipAuthorization import SipAuthorization

from sippy.Security.Sip25519 import x25519_algs, x25519_hmac_algs
from sippy.Security.Sip25519 import ristretto_schnorr as R
from sippy.Security.Sip25519.config import Sip25519ConfigError
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.auth_flow import (
    Sip25519Authenticator, ReplayState, AuthFlowError)

from tests.test_sip25519_uas import (
    UASenv, recv_response, free_port, make_invite, REALM, ALGO,
    FakeLogger, _StubRadius)
from tests.test_sip25519_ristretto import ref_verify_server_proof

R_ALGO = R.ALGORITHM


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


class R25519env(object):
    """Same shape as UASenv but with R25519-SCHNORR-SHA256 key form
    (canonical nonzero scalars; Ristretto public keys via the accepted
    group primitives)."""

    def __init__(self, mode = 'local', realm = REALM, algos = R_ALGO,
                 absent = False):
        self.mode = mode
        self.realm = realm
        self.radius_stub = _StubRadius()
        L = 2**252 + 27742317777372353535851937790883648493
        import random
        rng = random.Random()

        def rs():
            while True:
                s = int.from_bytes(rng.randbytes(64), 'little') % L
                if s:
                    return s.to_bytes(32, 'little')

        self.client_secret = rs()
        self.server_secret = rs()
        self.client_pubkey = R.derive_public_key(self.client_secret)
        self.server_pubkey = R.derive_public_key(self.server_secret)
        self.sip_port = free_port()
        self.dst_port = free_port()
        self.tmpdir = tempfile.mkdtemp(prefix = 'sip25519-st2r-')
        entries = [('alice', self.client_pubkey)]
        self.client2_secret = None
        self.client2_pubkey = None
        if absent:
            self.client2_secret = rs()
            self.client2_pubkey = R.derive_public_key(self.client2_secret)
            entries.append(('account1', self.client2_pubkey))
        kf = os.path.join(self.tmpdir, 'trust.key')
        with open(kf, 'w') as f:
            for identity, pubkey in entries:
                f.write('keyid=%s algo=%s pubkey=%s identity=%s\n' % (
                    hashlib.sha256(pubkey).hexdigest(), R_ALGO,
                    b64url(pubkey), identity))
        self.keyfile = kf
        self.serverkey = os.path.join(self.tmpdir, 'server.key')
        with open(self.serverkey, 'wb') as f:
            f.write(self.server_secret)
        os.chmod(self.serverkey, 0o600)

        self.cfg = MyConfigParser()
        self.cfg['auth_enable'] = True
        self.cfg['digest_auth'] = True
        self.cfg['acct_enable'] = False
        self.cfg['start_acct_enable'] = False
        self.cfg['keepalive_ans'] = 300
        self.cfg['keepalive_orig'] = 300
        self.cfg['_uaname'] = 'st2r-test'
        self.cfg['_pass_headers'] = ()
        self.cfg['_sip_address'] = '127.0.0.1'
        self.cfg['_sip_port'] = self.sip_port
        self.cfg['_sip_logger'] = FakeLogger()
        self.cfg['_radius_client'] = self.radius_stub
        self.cfg['_static_routes'] = {'': B2BRoute('dst@127.0.0.1:%d' % self.dst_port)}
        self.cfg.add_section('sip25519')
        self.cfg.set('sip25519', 'realm', realm)
        self.cfg.set('sip25519', 'mode', mode)
        self.cfg.set('sip25519', 'algos', algos)
        self.cfg.set('sip25519', 'keyfile', self.keyfile)
        self.cfg.set('sip25519', 'serverkey', self.serverkey)

        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(('127.0.0.1', 0))
        self.client_port = self.client_sock.getsockname()[1]
        self.dst_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dst_sock.bind(('127.0.0.1', self.dst_port))
        self.dst_sock.settimeout(6.0)

        self.tm = SipTransactionManager(self.cfg)
        self.cfg['_sip_tm'] = self.tm
        self.callmap = CallMap(self.cfg)
        self.cfg['_cmap'] = self.callmap
        self.tm.req_cb = self.callmap.recvRequest
        self.ed2_thread = threading.Thread(target = ED2.loop, name = 'ed2-st2r',
                                           daemon = True)
        self.ed2_thread.start()
        self._sent = 0

    @property
    def rauth(self):
        return self.cfg['_sip25519_realms'][self.realm]['authenticators'][0]

    def send_invite(self, auth = None, body = b'', cl = None,
                    branch = None, cseq = 1, uri = None):
        self._sent += 1
        branch = branch or ('z9hG4bKst2r-%d' % self._sent)
        uri = uri or ('sip:dst@%s' % self.realm)
        msg = make_invite(uri, 'st2r-call-%d@127.0.0.1' % self._sent,
                          branch, cseq, self.client_port, auth = auth,
                          body = body, cl = cl)
        self.client_sock.sendto(msg, ('127.0.0.1', self.sip_port))
        return uri, branch

    def e4_invite(self, challenge_value, branch = None):
        """Initial INVITE carrying the E4 prechallenge Authorization
        (algorithm + client-challenge only -- no realm/nonce/response)."""
        wire = ('Digest algorithm=%s,client-challenge="%s"') % (
            R_ALGO, challenge_value)
        return self.send_invite(auth = SipAuthorization(body = wire), branch = branch)

    CNONCE = 'r25519cnonce01'

    def r_auth_header(self, challenge, username, body_octets = b'',
                      secret = None, nc = None, response = None):
        """Client Authorization for a received R25519 challenge via the
        core (this builds the
        response directly with the LOCALLY REMEMBERED
        client-challenge when the challenge carries a server-response
        and rejects the challenge when the proof does not verify).
        """
        op = dict(challenge.otherparams)
        if 'server-response' in op:
            ok, reason = R.verify_server_proof(
                op['server-response'], R_ALGO, 'INVITE',
                'sip:dst@%s' % self.realm, self.realm, challenge.nonce,
                ','.join(challenge.qop), self.server_pubkey,
                self._remembered_cc)
            if not ok:
                raise AuthFlowError('server proof rejected: %s' % reason)
        if response is not None:
            resp = response
        else:
            resp = R.make_uac_proof(
                secret or self.client_secret, R_ALGO,
                username if username else '', self.realm, challenge.nonce,
                nc or '00000001', self.CNONCE, self._pick_qop(
                    challenge, bool(body_octets)), 'INVITE',
                'sip:dst@%s' % self.realm, bytes(body_octets),
                self.server_pubkey)
        # Render as a raw wire string: the kwargs constructor renders
        # username="None" when the username is absent (pre-existing Sippy
        # quirk), which the UAS would parse as the literal username
        # 'None'.  The draft permits omitting the username parameter.
        parts = []
        if username:
            parts.append('username="%s"' % username)
        parts += [
            'realm="%s"' % self.realm,
            'nonce="%s"' % challenge.nonce,
            'uri="sip:dst@%s"' % self.realm,
            'response="%s"' % resp,
            'algorithm=%s' % R_ALGO,
            'qop=%s' % self._pick_qop(challenge, bool(body_octets)),
            'nc=%s' % (nc or '00000001'),
            'cnonce="%s"' % self.CNONCE,
            'client-pubkey=%s' % b64url(
                R.derive_public_key(secret or self.client_secret)),
        ]
        return SipAuthorization(body = 'Digest ' + ','.join(parts))

    def _pick_qop(self, challenge, has_body):
        if has_body and 'auth-int' in list(challenge.qop):
            return 'auth-int'
        return 'auth'

    def wait_outgoing_invite(self, timeout = 6.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.dst_sock.settimeout(max(0.05, end - time.monotonic()))
            try:
                data, _addr = self.dst_sock.recvfrom(65536)
            except socket.timeout:
                break
            if data.startswith(b'INVITE '):
                return data
        return None

    def cc(self):
        # Last controller: in the E4 flow the prechallenge request
        # creates its own CallController before the authenticated one.
        return self.callmap.ccmap[-1] if self.callmap.ccmap else None

    def cleanup(self):
        try:
            for cc in list(self.callmap.ccmap):
                try:
                    cc.disconnect()
                except Exception:
                    pass
        except Exception:
            pass
        try:
            ED2.breakLoop()
            self.ed2_thread.join(2.0)
        except Exception:
            pass
        for s in (self.client_sock, self.dst_sock):
            try:
                s.close()
            except Exception:
                pass
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors = True)


@skipUnlessRistretto
class TestE4Prechallenge(unittest.TestCase):
    def setUp(self):
        self.envs = []

    def tearDown(self):
        for e in self.envs:
            e.cleanup()

    def env(self, **kw):
        e = R25519env(**kw)
        self.envs.append(e)
        return e

    # -- 1. E4 prechallenge -> 401 with a bound, independently verified
    #    server proof; no echo; no auth / no RADIUS / no forward / no
    #    failure-budget charge ------------------------------------------
    def test_e4_401_bound_proof_no_side_effects(self):
        e = self.env()
        cc = os.urandom(24)
        e._remembered_cc = cc
        uri, branch = e.e4_invite(b64url(cc))
        responses, datagrams = recv_response(e.client_sock, 401)
        chs = [h for r in responses for h in r.getHFBodys('www-authenticate')]
        self.assertEqual(len(chs), 1)
        ch = chs[0]
        self.assertEqual(ch.algorithm, R_ALGO)
        self.assertEqual(ch.realm, e.realm)
        op = dict(ch.otherparams)
        self.assertEqual(b64url(e.server_pubkey), op['server-pubkey'])
        self.assertIn('server-response', op,
                      'E4 challenge lacks the bound server-response')
        # MUST NOT echo client-challenge; no invented proof-required.
        self.assertNotIn('client-challenge', op)
        self.assertFalse(any('required' in k for k in op))
        # Independent (from-scratch) verification of the proof bound to
        # the ACTUAL method/URI/realm/nonce/raw qop-list/pubkey and the
        # LOCALLY REMEMBERED client-challenge.
        proof = base64.urlsafe_b64decode(
            op['server-response'] + '=' * (-len(op['server-response']) % 4))
        self.assertTrue(ref_verify_server_proof(
            e.server_pubkey, proof, cc, R_ALGO, 'INVITE',
            'sip:dst@%s' % e.realm, e.realm, ch.nonce,
            ','.join(ch.qop)),
            'independent reference rejected the E4 server proof')
        # The accepted core agrees.
        self.assertTrue(R.verify_server_proof(
            op['server-response'], R_ALGO, 'INVITE',
            'sip:dst@%s' % e.realm, e.realm, ch.nonce,
            ','.join(ch.qop), e.server_pubkey, cc)[0])
        # Not authenticated: no RADIUS, no forwarding.
        self.assertEqual(e.radius_stub.calls, [])
        self.assertIsNone(e.wait_outgoing_invite(timeout = 0.5))
        # No failure-budget charge: the E4 exchange never touches the
        # per-nonce failure accounting.
        calls = []
        rauth = e.rauth
        old = rauth._record_failure
        rauth._record_failure = lambda nid: (calls.append(nid), old(nid))
        e._remembered_cc = os.urandom(24)
        e.e4_invite(b64url(e._remembered_cc))
        recv_response(e.client_sock, 401)
        rauth._record_failure = old
        self.assertEqual(calls, [],
                         'E4 prechallenge charged the failure budget')

    # -- 2. E4 malformed / oversize / duplicate client-challenge -> 400 --
    def test_e4_malformed_client_challenge_400(self):
        e = self.env()
        bad_values = [
            b64url(os.urandom(15)),            # < 128 bits
            b64url(os.urandom(65)),            # > local bound
            b64url(os.urandom(24)) + '$',      # non-alphabet
            b64url(os.urandom(24)).rstrip() + '=',  # padded
        ]
        for v in bad_values:
            e.e4_invite(v)
            responses, _d = recv_response(e.client_sock, 400)
            self.assertTrue(any(r.getSCode()[0] == 400 for r in responses),
                            'malformed client-challenge did not get 400')
        # Duplicate client-challenge parameter.
        wire = ('Digest algorithm=%s,client-challenge="%s",'
                'client-challenge="%s"') % (R_ALGO,
                                            b64url(os.urandom(24)),
                                            b64url(os.urandom(24)))
        e.send_invite(auth = SipAuthorization(body = wire))
        responses, _d = recv_response(e.client_sock, 400)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses))
        # None of these reached RADIUS or forwarded.
        self.assertEqual(e.radius_stub.calls, [])
        self.assertIsNone(e.wait_outgoing_invite(timeout = 0.5))

    # -- 3. E4 -> full R authorization (username present) -> accept -----
    def test_e4_then_full_auth_accept(self):
        e = self.env()
        cc = os.urandom(24)
        e._remembered_cc = cc
        uri, _b = e.e4_invite(b64url(cc))
        responses, _d = recv_response(e.client_sock, 401)
        ch = [h for r in responses for h in r.getHFBodys(
            'www-authenticate')][0]
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        auth = e.r_auth_header(ch, 'alice', body_octets = body)
        e.send_invite(auth = auth, body = body)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        out = e.wait_outgoing_invite()
        self.assertIsNotNone(out, 'call did not continue after E4 auth')
        self.assertEqual(e.cc().username, 'alice')

    # -- 4. username-absent mode over E4 ---------------------------------
    def test_e4_then_full_auth_username_absent(self):
        e = self.env(absent = True)
        cc = os.urandom(24)
        e._remembered_cc = cc
        uri, _b = e.e4_invite(b64url(cc))
        responses, _d = recv_response(e.client_sock, 401)
        ch = [h for r in responses for h in r.getHFBodys(
            'www-authenticate')][0]
        auth = e.r_auth_header(ch, None, secret = e.client2_secret)
        e.send_invite(auth = auth)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        self.assertIsNotNone(e.wait_outgoing_invite())
        self.assertEqual(e.cc().username, 'account1')
        self.assertNotIn('username', str(auth))

    # -- 5. auth-int over non-ASCII exact wire octets (after E4) --------
    def test_e4_then_auth_int_non_ascii_body(self):
        e = self.env()
        cc = os.urandom(24)
        e._remembered_cc = cc
        uri, _b = e.e4_invite(b64url(cc))
        responses, _d = recv_response(e.client_sock, 401)
        ch = [h for r in responses for h in r.getHFBodys(
            'www-authenticate')][0]
        body = b'v=0\r\n\xc3\xa9 \xd7\xa9\r\nm=audio 1 RTP/AVP 0\r\n'
        auth = e.r_auth_header(ch, 'alice', body_octets = body)
        e.send_invite(auth = auth, body = body)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        self.assertIsNotNone(e.wait_outgoing_invite())

    # -- 6. plain initial request (no Authorization) -> ordinary unsigned
    #    challenge (documented local policy: the authenticated form is
    #    opt-in per draft 9.1) -------------------------------------------
    def test_plain_request_unsigned_challenge(self):
        e = self.env()
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        self.assertEqual(ch.algorithm, R_ALGO)
        op = dict(ch.otherparams)
        self.assertIn('server-pubkey', op)
        self.assertNotIn('server-response', op,
                         'unsigned challenge must not carry a proof')
        self.assertEqual(e.radius_stub.calls, [])

    # -- 7. TM retransmission cache: identical E4 retransmit replays the
    #    same cached 401 once (no second dispatch) ------------------------
    def test_e4_retransmit_same_cached_401(self):
        e = self.env()
        cc = os.urandom(24)
        e._remembered_cc = cc
        uri, branch = e.e4_invite(b64url(cc))
        responses, _d = recv_response(e.client_sock, 401)
        first401 = [d for d in _d if d.startswith(b'SIP/2.0 401')][0]
        # Exact retransmission of the same octets: the TM's l1rcache
        # replays the stored response without a second upper-level
        # dispatch (no fresh 100 Trying, no new CallController).  Any
        # datagram seen in the window must be that same cached 401.
        msg = make_invite('sip:dst@%s' % e.realm,
                          'st2r-call-1@127.0.0.1', branch, 1,
                          e.client_port,
                          auth = SipAuthorization(
                              body = ('Digest algorithm=%s,'
                                      'client-challenge="%s"') %
                              (R_ALGO, b64url(cc))))
        e.client_sock.sendto(msg, ('127.0.0.1', e.sip_port))
        e.client_sock.settimeout(0.4)
        got = []
        try:
            while True:
                d, _a = e.client_sock.recvfrom(65536)
                got.append(d)
        except socket.timeout:
            pass
        self.assertTrue(got, 'retransmission produced no response')
        self.assertTrue(all(d == first401 for d in got),
                        'retransmission did not replay the same cached '
                        '401 (got %d datagram(s))' % len(got))


@skipUnlessRistretto
class TestRAuthorizationRejections(unittest.TestCase):
    def setUp(self):
        self.envs = []

    def tearDown(self):
        for e in self.envs:
            e.cleanup()

    def env(self, **kw):
        e = R25519env(**kw)
        self.envs.append(e)
        return e

    def _e4_challenge(self, e):
        cc = os.urandom(24)
        e._remembered_cc = cc
        e.e4_invite(b64url(cc))
        responses, _d = recv_response(e.client_sock, 401)
        chs = [h for r in responses for h in r.getHFBodys(
            'www-authenticate')]
        self.assertTrue(chs, 'E4 401 carried no challenge')
        return chs[0]

    # -- 8. malformed / non-canonical R responses -> clean 401 -----------
    def test_malformed_and_noncanonical_responses(self):
        e = self.env()
        ch = self._e4_challenge(e)
        good = R.make_uac_proof(e.client_secret, R_ALGO, 'alice',
                                e.realm, ch.nonce, '00000001',
                                'r25519cnonce01', 'auth', 'INVITE',
                                'sip:dst@%s' % e.realm, b'',
                                e.server_pubkey)
        raw = base64.urlsafe_b64decode(
            good + '=' * (-len(good) % 4))
        L = 2**252 + 27742317777372353535851937790883648493
        cases = [
            b64url(raw[:63] + bytes([raw[63] ^ 1])),   # forged proof
            b64url(raw[:32] + (L % (2**256)).to_bytes(32, 'little')),
                                                         # non-canonical s
            b64url(bytes.fromhex(
                '010000000000000000000000000000000000000000000000000000'
                '00000000') + raw[32:]),                # invalid R (A.2)
            raw.hex(),                                  # X hex shape
            good[:-1],                                  # truncated
            base64.urlsafe_b64encode(raw + b'\x01').decode().rstrip('='),
                                                         # 65 octets
        ]
        for i, resp in enumerate(cases):
            auth = SipAuthorization(username = 'alice',
                                    uri = 'sip:dst@%s' % e.realm,
                                    realm = e.realm, nonce = ch.nonce,
                                    response = resp)
            auth.algorithm = R_ALGO
            auth.qop = 'auth'
            auth.nc = '00000001'
            auth.cnonce = 'r25519cnonce01'
            auth.otherparams.append(('client-pubkey',
                                     b64url(e.client_pubkey)))
            e.send_invite(auth = auth, branch = 'z9hG4bKbad-%d' % (i + 1))
            responses, _d = recv_response(e.client_sock, 401)
            self.assertTrue(any(r.getSCode()[0] == 401 for r in responses),
                            'case %d did not challenge' % i)
        self.assertEqual(e.radius_stub.calls, [])
        self.assertIsNone(e.wait_outgoing_invite(timeout = 0.5))

    # -- 9. cross X/R substitution ---------------------------------------
    def test_cross_algorithm_substitution(self):
        e = self.env()
        ch = self._e4_challenge(e)
        # A valid X25519-HMAC Authorization in the R realm: the algorithm
        # is not in the realm's algos -> clean 403 (local: never RADIUS)
        # before any crypto; the response content is irrelevant.
        xs = os.urandom(32)
        XA = x25519_algs.derive_public_key(xs)
        hx = '0' * 64
        auth = SipAuthorization(username = 'alice',
                                uri = 'sip:dst@%s' % e.realm,
                                realm = e.realm, nonce = ch.nonce,
                                response = hx)
        auth.algorithm = 'X25519-HMAC-SHA256'
        auth.qop = 'auth'
        auth.nc = '00000001'
        auth.cnonce = 'r25519cnonce01'
        auth.otherparams.append(('client-pubkey', b64url(XA)))
        e.send_invite(auth = auth)
        responses, _d = recv_response(e.client_sock, 403)
        self.assertTrue(any(r.getSCode()[0] == 403 for r in responses),
                        'X auth in R realm did not 403')
        self.assertEqual(e.radius_stub.calls, [])
        # And an R prechallenge aimed at an X-only realm is answered with
        # that realm's own challenge (never RADIUS).
        ex = UASenv(mode = 'local')
        try:
            ex.e4_invite = lambda v, branch = None: ex.send_invite(
                auth = SipAuthorization(body = (
                    'Digest algorithm=%s,client-challenge="%s"') %
                    (R_ALGO, v)), branch = branch)
            ex.e4_invite(b64url(os.urandom(24)))
            responses, _d = recv_response(ex.client_sock, 401)
            chs = [h for r in responses
                   for h in r.getHFBodys('www-authenticate')]
            self.assertTrue(chs)
            self.assertEqual(chs[0].algorithm, ALGO,
                             'X realm must challenge with its own algo')
            self.assertEqual(ex.radius_stub.calls, [])
        finally:
            ex.cleanup()

    # -- 10. replay / decreased nc / forged nonce / expired nonce -------
    def test_replay_nc_nonce_failures(self):
        e = self.env()
        ch = self._e4_challenge(e)
        def auth_for(nc, secret = None):
            a = e.r_auth_header(ch, 'alice', nc = nc, secret = secret)
            return a
        # nc=00000001 accepted.
        e.send_invite(auth = auth_for('00000001'),
                      branch = 'z9hG4bKn1')
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        e.wait_outgoing_invite(timeout = 1.0)
        # Replay of the SAME nc under a new transaction -> 401.
        e.send_invite(auth = auth_for('00000001'), branch = 'z9hG4bKn2')
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses))
        # nc=2 accepted (increasing).
        e.send_invite(auth = auth_for('00000002'), branch = 'z9hG4bKn3')
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        e.wait_outgoing_invite(timeout = 1.0)
        # Decreased nc -> 401.
        e.send_invite(auth = auth_for('00000001'), branch = 'z9hG4bKn4')
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses))
        # Forged nonce (MAC does not verify) -> clean 401.
        e.send_invite(auth = auth_for('00000001', secret = e.client_secret),
                      branch = 'z9hG4bKn5')
        authf = e.r_auth_header(ch, 'alice', nc = '00000001')
        authf.nonce = '0' * 48
        e.send_invite(auth = authf, branch = 'z9hG4bKn6')
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses))
        # Expired nonce (unit level over the UAS path: the authenticator
        # built by the config, with a tiny-ttl codec).
        import time as _t
        from sippy.Security.Sip25519.nonce_ext import NonceCodec, \
            LiveNonceTable
        now = [1000]
        codec = NonceCodec(mac_key = b'e' * 32, clock = lambda: now[0],
                           ttl = 10)
        table = LiveNonceTable()
        rauth2 = Sip25519Authenticator(
            e.realm, e.server_secret, R.make_r25519_registry(),
            e.cfg['_sip25519_realms'][e.realm]['trust'], codec, table,
            ReplayState(), algorithm = R_ALGO, clock = lambda: now[0])
        hdr, tok = rauth2.build_challenge()
        good = R.make_uac_proof(e.client_secret, R_ALGO, 'alice',
                                e.realm, tok, '00000001',
                                'r25519cnonce01', 'auth', 'INVITE',
                                'sip:dst@%s' % e.realm, b'',
                                e.server_pubkey)
        req = lambda nonce: {
            'authorization': _mk_auth(e, nonce, good), 'method': 'INVITE',
            'request_uri': 'sip:dst@%s' % e.realm, 'body_octets': b'',
            'request_bytes': b'X' * 40, 'transaction_id': 't-exp',
        }
        r = rauth2.verify(req(tok))
        self.assertEqual(r.kind, 'accept')
        now[0] += 11   # expire the nonce
        # Distinct transaction identity: reusing (transaction_id,
        # request_bytes, fingerprint) would serve the retransmission
        # result cache (the correct behaviour for a retransmission
        # of an accepted request).  A fresh transaction must fall through
        # to full verification, where the expired nonce is rejected.
        r = rauth2.verify({**req(tok), 'request_bytes': b'Y' * 40,
                           'transaction_id': 't-exp2'})
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'expired-nonce')

    # -- 11. trust revocation: cached accept does not survive -----------
    def test_trust_revocation(self):
        e = self.env()
        ch = self._e4_challenge(e)
        auth = e.r_auth_header(ch, 'alice')
        e.send_invite(auth = auth, branch = 'z9hG4bKrev1')
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        e.wait_outgoing_invite(timeout = 1.0)
        rauth = e.rauth
        self.assertTrue(rauth.trust.remove_key(e.realm, e.client_pubkey))
        # Same retransmission-shaped request now fails cleanly (the
        # cached accept is dropped on the trust re-check).
        e.send_invite(auth = auth, branch = 'z9hG4bKrev2')
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses))


def _mk_auth(e, nonce, response):
    a = SipAuthorization(username = 'alice', uri = 'sip:dst@%s' % e.realm,
                         realm = e.realm, nonce = nonce,
                         response = response)
    a.algorithm = R_ALGO
    a.qop = 'auth'
    a.nc = '00000001'
    a.cnonce = 'r25519cnonce01'
    a.otherparams.append(('client-pubkey', b64url(e.client_pubkey)))
    return a


@skipUnlessRistretto
class TestR25519ConfigFile(unittest.TestCase):
    """File-based MyConfigParser.read -> CallMap path (no dict bypass)."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix = 'sip25519-st2r-cfg-')
        L = 2**252 + 27742317777372353535851937790883648493
        import random
        self.rng = random.Random(42)
        self.r_scalar = None

        def rs():
            while True:
                s = int.from_bytes(self.rng.randbytes(64), 'little') % L
                if s:
                    return s.to_bytes(32, 'little')
        self.r_scalar = rs()
        self.x_secret = os.urandom(32)
        self.r_pub = R.derive_public_key(self.r_scalar)
        self.x_pub = x25519_algs.derive_public_key(self.x_secret)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors = True)

    def _write(self, name, data, mode = 0o600):
        p = os.path.join(self.tmpdir, name)
        with open(p, 'wb') as f:
            f.write(data)
        os.chmod(p, mode)
        return p

    def _trustfile(self, pubkey, algo):
        return self._write('trust.key',
            ('keyid=%s algo=%s pubkey=%s identity=alice\n' % (
                hashlib.sha256(pubkey).hexdigest(), algo,
                b64url(pubkey))).encode())

    def _ini(self, algos, serverkey, keyfile, mode = 'local'):
        p = os.path.join(self.tmpdir, 'b2bua.ini')
        with open(p, 'w') as f:
            f.write('[global]\n')
            f.write('auth_enable = yes\n')
            f.write('sip_address = 127.0.0.1\n')
            f.write('sip_port = 5060\n')
            f.write('\n[sip25519]\n')
            f.write('realm = sip.example.com\n')
            f.write('mode = %s\n' % mode)
            f.write('algos = %s\n' % algos)
            f.write('keyfile = %s\n' % keyfile)
            f.write('serverkey = %s\n' % serverkey)
        os.chmod(p, 0o600)
        return p

    def _callmap(self, path):
        cfg = MyConfigParser()
        cfg.read(path)
        return CallMap(cfg)

    def test_file_config_r_realm(self):
        sk = self._write('r.key', self.r_scalar)
        kf = self._trustfile(self.r_pub, R_ALGO)
        path = self._ini(R_ALGO, sk, kf)
        callmap = self._callmap(path)
        realms = callmap.global_config['_sip25519_realms']
        self.assertIn('sip.example.com', realms)
        rcfg = realms['sip.example.com']
        self.assertEqual(rcfg['algos'], (R_ALGO,))
        self.assertEqual(len(rcfg['authenticators']), 1)
        self.assertEqual(rcfg['authenticators'][0].server_pubkey,
                         self.r_pub,
                         'R25519 public key is not the Ristretto '
                         'derivation of the provisioned scalar')
        # No global default-registry mutation.
        from sippy.Security.Sip25519.registry import _DEFAULT_REGISTRY
        self.assertFalse(
            _DEFAULT_REGISTRY.is_supported(R_ALGO),
            'R25519 must stay known-but-unimplemented in the default '
            'registry')

    def test_file_config_r_plus_x_rejected(self):
        sk = self._write('r.key', self.r_scalar)
        kf = self._trustfile(self.r_pub, R_ALGO)
        path = self._ini('%s, X25519-HKDF-SHA256' % R_ALGO, sk, kf)
        try:
            self._callmap(path)
            self.fail('R + X combination was not rejected')
        except Sip25519ConfigError as e:
            self.assertIn('cannot be combined', str(e))

    def test_file_config_noncanonical_scalar_rejected(self):
        L = 2**252 + 27742317777372353535851937790883648493
        bad = (L % (2**256)).to_bytes(32, 'little')
        sk = self._write('bad.key', bad)
        kf = self._trustfile(self.r_pub, R_ALGO)
        path = self._ini(R_ALGO, sk, kf)
        try:
            self._callmap(path)
            self.fail('non-canonical R scalar was not rejected')
        except Sip25519ConfigError as e:
            self.assertIn('canonical', str(e))

    def test_file_config_loose_permissions_rejected(self):
        sk = self._write('loose.key', self.r_scalar, mode = 0o644)
        kf = self._trustfile(self.r_pub, R_ALGO)
        path = self._ini(R_ALGO, sk, kf)
        try:
            self._callmap(path)
            self.fail('loose serverkey permissions were not rejected')
        except Sip25519ConfigError as e:
            self.assertIn('permissions', str(e))

    def test_file_config_both_x_preserved(self):
        sk = self._write('x.key', self.x_secret)
        kf = self._write('xkey.key',
            ('keyid=%s algo=X25519-HKDF-SHA256 pubkey=%s identity=alice\n' % (
                hashlib.sha256(self.x_pub).hexdigest(),
                b64url(self.x_pub))).encode())
        path = self._ini('X25519-HKDF-SHA256, X25519-HMAC-SHA256', sk, kf)
        callmap = self._callmap(path)
        rcfg = callmap.global_config['_sip25519_realms']['sip.example.com']
        self.assertEqual(rcfg['algos'],
                         ('X25519-HKDF-SHA256', 'X25519-HMAC-SHA256'))
        self.assertEqual(len(rcfg['authenticators']), 2)
        self.assertEqual(rcfg['authenticators'][0].server_pubkey,
                         self.x_pub,
                         'X default derivation changed')

    def test_no_config_classic_unchanged(self):
        p = os.path.join(self.tmpdir, 'classic.ini')
        with open(p, 'w') as f:
            f.write('[global]\nauth_enable = yes\n')
        cfg = MyConfigParser()
        cfg.read(p)
        callmap = CallMap(cfg)
        self.assertEqual(callmap.global_config['_sip25519_realms'], {})




# =========================================================================
# Strict E4 shape enforcement (draft 9.1 exact shape)
# =========================================================================

@skipUnlessRistretto
class TestE4ShapeRejections(unittest.TestCase):
    """The E4 admission enforces the EXACT allowed shape
    (algorithm + client-challenge only).  Any other R25519 solicitation
    (no nonce/response) is a clean 400 Bad Request with no RADIUS, no
    authentication, no forwarding and no failure-budget charge (no
    nonce is ever minted for it).  The exact positive shape remains
    accepted (positive control below; the full positive flow is covered
    by TestE4Prechallenge)."""

    def setUp(self):
        self.envs = []

    def tearDown(self):
        for e in self.envs:
            e.cleanup()

    def env(self, **kw):
        e = R25519env(**kw)
        self.envs.append(e)
        return e

    def _e4_wire(self, e, extra):
        parts = ['algorithm=%s' % R_ALGO]
        parts.extend(extra)
        parts.append('client-challenge="%s"' % b64url(os.urandom(24)))
        return SipAuthorization(body = 'Digest ' + ','.join(parts))

    def _assert_400_no_side_effects(self, e):
        responses, _d = recv_response(e.client_sock, 400)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses))
        self.assertFalse(any(r.getSCode()[0] == 401 for r in responses),
                         'malformed E4 solicitation must not be '
                         'challenged (normal auth path ran)')
        self.assertEqual(e.radius_stub.calls, [],
                         'malformed E4 solicitation must not reach RADIUS')
        self.assertIsNone(e.wait_outgoing_invite(timeout = 0.5),
                          'malformed E4 solicitation must not be forwarded')
        self.assertEqual(len(e.rauth.nonce_table), 0,
                         'malformed E4 solicitation must not charge the '
                         'failure budget (no nonce minted)')

    def test_forbidden_standard_fields_400(self):
        e = self.env()
        for field in ('username="alice"',
                      'uri="sip:dst@%s"' % e.realm,
                      'realm="%s"' % e.realm,
                      'qop=auth',
                      'nc=00000001',
                      'cnonce="x1"'):
            e.send_invite(auth = self._e4_wire(e, [field]))
            self._assert_400_no_side_effects(e)

    def test_foreign_and_duplicate_extension_400(self):
        e = self.env()
        spk = b64url(e.server_pubkey)
        for extra in (['server-pubkey=%s' % spk],
                      ['client-pubkey=%s' % b64url(e.client_pubkey)],
                      ['server-response=AAAA'],
                      ['foo=bar'],
                      # duplicate client-challenge (exposed as repeated
                      # otherparams entries by the parser)
                      ['client-challenge="%s"' % b64url(os.urandom(24))]):
            e.send_invite(auth = self._e4_wire(e, extra))
            self._assert_400_no_side_effects(e)

    def test_missing_client_challenge_400(self):
        e = self.env()
        e.send_invite(auth = SipAuthorization(
            body = 'Digest algorithm=%s' % R_ALGO))
        self._assert_400_no_side_effects(e)

    def test_exact_e4_still_accepted(self):
        e = self.env()
        cc = os.urandom(24)
        e._remembered_cc = cc
        e.e4_invite(b64url(cc))
        responses, _d = recv_response(e.client_sock, 401)
        ch = [h for r in responses for h in r.getHFBodys(
            'www-authenticate')][0]
        op = dict(ch.otherparams)
        self.assertIn('server-response', op)
        ok, reason = R.verify_server_proof(
            op['server-response'], R_ALGO, 'INVITE',
            'sip:dst@%s' % e.realm, e.realm, ch.nonce,
            ','.join(ch.qop), e.server_pubkey, cc)
        self.assertTrue(ok, reason)
        self.assertEqual(e.radius_stub.calls, [])
        self.assertIsNone(e.wait_outgoing_invite(timeout = 0.5))


# =========================================================================
# E4 framing gate
# =========================================================================

@skipUnlessRistretto
class TestE4FramingRejections(unittest.TestCase):
    """E4 must not mint a server proof on a request whose
    byte framing is invalid or ambiguous.  The accepted framing gate of
    the authenticated path (wire octets present; framing ok; no
    trailing bytes) is mirrored at the top of the E4 handler, before
    any nonce mint / proof / challenge: clean 400, no server-response,
    no nonce committed, no RADIUS, no forwarding, no failure-budget
    charge.  The well-formed E4 positive path is unchanged (covered by
    TestE4Prechallenge / TestE4ShapeRejections)."""

    def setUp(self):
        self.envs = []

    def tearDown(self):
        for e in self.envs:
            e.cleanup()

    def env(self, **kw):
        e = R25519env(**kw)
        self.envs.append(e)
        return e

    def _e4_wire(self):
        cc = b64url(os.urandom(24))
        return 'Digest algorithm=%s,client-challenge="%s"' % (
            R_ALGO, cc)

    def _assert_400_no_proof_no_side_effects(self, e):
        responses, _d = recv_response(e.client_sock, 400, deadline = 4.0)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses),
                        'invalid-framing E4 must be rejected 400')
        self.assertFalse(any(r.getSCode()[0] == 401 for r in responses),
                         'invalid-framing E4 must not be challenged')
        for r in responses:
            for h in (r.getHFBodys('www-authenticate') or []):
                self.assertNotIn('server-response', str(h),
                                 'invalid-framing E4 must not mint a '
                                 'server proof')
        self.assertEqual(e.radius_stub.calls, [],
                         'invalid-framing E4 must not reach RADIUS')
        self.assertIsNone(e.wait_outgoing_invite(timeout = 0.5),
                          'invalid-framing E4 must not be forwarded')
        self.assertEqual(len(e.rauth.nonce_table), 0,
                         'invalid-framing E4 must not mint a nonce '
                         '(no failure-budget charge)')

    def test_trailing_octets_400_no_proof(self):
        e = self.env()
        body = b'v=0\r\nm=audio 1 RTP/AVP 0\r\n'
        e.send_invite(auth = SipAuthorization(body = self._e4_wire()),
                      body = body, cl = len(body) - 4)
        self._assert_400_no_proof_no_side_effects(e)

    def test_body_without_content_length_400_no_proof(self):
        e = self.env()
        body = b'v=0\r\nm=audio 1 RTP/AVP 0\r\n'
        # Raw datagram: a body with NO Content-Length at all
        # (ambiguous framing; make_invite always renders a CL for a
        # non-empty body, so the message is built directly).
        msg = ('INVITE sip:dst@%s SIP/2.0\r\n'
               'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=e4f-b\r\n'
               'Max-Forwards: 70\r\n'
               'From: <sip:alice@127.0.0.1>;tag=ftag\r\n'
               'To: <sip:dst@127.0.0.1>\r\n'
               'Call-ID: e4f-b@127.0.0.1\r\n'
               'CSeq: 1 INVITE\r\n'
               'Contact: <sip:alice@127.0.0.1:%d>\r\n'
               'Authorization: %s\r\n'
               'Content-Type: application/sdp\r\n'
               '\r\n%s' % (e.realm, e.client_port, e.client_port,
                             self._e4_wire(), body.decode()))
        e.client_sock.sendto(msg.encode(), ('127.0.0.1', e.sip_port))
        self._assert_400_no_proof_no_side_effects(e)


# =========================================================================
# Released eddsa 0.9.0 wheel compatibility (no R APIs)
# =========================================================================

_PROJECT_ROOT = os.path.abspath(os.path.join(
    os.path.dirname(__file__), '..', '..', '..', '..', '..', '..'))
RELEASED_WHEEL = os.path.join(
    _PROJECT_ROOT, 'reviews', 'eddsa-fix', 'release-0.9.0', 'dist',
    'eddsa-0.9.0-cp314-cp314-linux_x86_64.whl')


class TestReleasedWheelCompatibility(unittest.TestCase):
    """A deployment with the RELEASED eddsa 0.9.0 wheel (which
    does not expose the Ristretto C APIs) must still run the no-config
    classic deployment and the X-only sip25519 deployments, and an
    explicit R25519 configuration must fail with a clean secret-free
    Sip25519ConfigError (not an import traceback).

    Proven in a subprocess: the released wheel is a zip and is
    extracted into a scratch directory (fully offline: no pip, no
    network, no cache) and placed FIRST on sys.path, where it shadows
    the wheel of the current interpreter; the rest of the
    test runtime remains available, and
    the assertion on eddsa.__file__ proves the released surface is
    what loaded.  The X path runs the full-stack UAS test
    (real UDP, real CallMap, challenge -> accept)."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix = 'sip25519-fix1p1-')

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors = True)

    def _run_released_env(self):
        import subprocess
        import zipfile
        target = os.path.join(self.tmpdir, 'eddsa-released')
        os.mkdir(target)
        with zipfile.ZipFile(RELEASED_WHEEL) as z:
            z.extractall(target)
        worktree = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script = r"""
import sys
sys.path.insert(0, r'__WORKTREE__')
sys.path.insert(0, r'__TARGET__')
import eddsa
assert eddsa.__file__.startswith(r'__TARGET__'), \
    'released wheel must shadow the M0 wheel: ' + eddsa.__file__
assert not hasattr(eddsa, 'ristretto255_verify'), \
    'environment must expose the RELEASED eddsa surface (no R APIs)'

# 1) no-config classic: importing b2bua must not load the Ristretto
#    module and no sip25519 realms exist.
import sippy.b2bua
assert 'sippy.Security.Sip25519.ristretto_schnorr' not in sys.modules, \
    'importing b2bua must not load the Ristretto module'
from sippy.MyConfigParser import MyConfigParser
from sippy.b2bua import CallMap
from sippy.Security.Sip25519.config import (
    sip25519_uas_realms, Sip25519ConfigError)
p0 = r'__TMP__' + r'/classic.ini'
open(p0, 'w').write('[global]\nauth_enable = yes\n')
cfg0 = MyConfigParser()
cfg0.read(p0)
callmap0 = CallMap(cfg0)
assert callmap0.global_config['_sip25519_realms'] == {}

# 2) X-only (both-X, the preserved form) full-stack path: real UDP,
#    real CallMap, challenge -> accept (the accepted ST2a test).
import importlib
t = importlib.import_module('tests.test_sip25519_uas')
case = t.TestUASIntegration('test_local_challenge_then_accept_username')
res = case()
assert res.wasSuccessful(), \
    'ST2a X accept failed in released env: %r' % (
        res.failures or res.errors)
assert 'sippy.Security.Sip25519.ristretto_schnorr' not in sys.modules, \
    'X-only CallMap/Authorization path must not load the Ristretto module'

# 3) explicit R25519 configuration: clean secret-free config error at
#    the config level AND at the real CallMap entry point.
import base64
import hashlib
import os as _os
def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')
pub = _os.urandom(32)
kf = r'__TMP__' + r'/r.key'
open(kf, 'w').write('keyid=%s algo=R25519-SCHNORR-SHA256 pubkey=%s '
                    'identity=alice\n'
                    % (hashlib.sha256(pub).hexdigest(), b64u(pub)))
skf = r'__TMP__' + r'/rscalar.key'
open(skf, 'wb').write(_os.urandom(32))
_os.chmod(skf, 0o600)
cfgR = MyConfigParser()
cfgR['auth_enable'] = True
cfgR['digest_auth'] = True
cfgR['acct_enable'] = False
cfgR['start_acct_enable'] = False
cfgR['keepalive_ans'] = 300
cfgR['keepalive_orig'] = 300
cfgR['_uaname'] = 'fix1p1'
cfgR['_pass_headers'] = ()
cfgR['_sip_address'] = '127.0.0.1'
cfgR['_sip_port'] = 0
cfgR['rtp_proxy_enabled'] = False
cfgR['rtp_proxy_mode'] = 'fake'
cfgR['rtp_proxy_listen'] = ''
cfgR['rtp_proxy_port'] = ''
cfgR['_sip_logger'] = None
cfgR['_radius_client'] = None
cfgR['_static_routes'] = {}
cfgR['_sip_tm'] = None
cfgR.add_section('sip25519')
cfgR.set('sip25519', 'realm', 'sip.example.com')
cfgR.set('sip25519', 'mode', 'local')
cfgR.set('sip25519', 'algos', 'R25519-SCHNORR-SHA256')
cfgR.set('sip25519', 'keyfile', kf)
cfgR.set('sip25519', 'serverkey', skf)
try:
    sip25519_uas_realms(cfgR)
    raise SystemExit('FAIL: R config must fail on the released wheel')
except Sip25519ConfigError as e:
    msg = str(e)
    assert 'Ristretto' in msg and 'eddsa' in msg, msg
    assert 'Traceback' not in msg and 'ImportError' not in msg, msg
try:
    CallMap(cfgR)
    raise SystemExit('FAIL: CallMap(R) must fail on the released wheel')
except Sip25519ConfigError as e2:
    assert 'Ristretto' in str(e2), str(e2)
assert 'sippy.Security.Sip25519.ristretto_schnorr' not in sys.modules, \
    'R config failure must not have loaded the Ristretto module'
print('RELEASED-WHEEL-OK')
"""
        script = (script.replace('__WORKTREE__', worktree)
                          .replace('__TARGET__', target)
                          .replace('__TMP__', self.tmpdir))
        sp = os.path.join(self.tmpdir, 'released_check.py')
        with open(sp, 'w') as f:
            f.write(script)
        env = dict(os.environ, TMPDIR = self.tmpdir,
                   PIP_NO_CACHE_DIR = '1')
        env.pop('PYTHONPATH', None)
        proc = subprocess.run(
            [sys.executable, '-B', sp],
            cwd = worktree,
            env = env,
            capture_output = True, text = True, timeout = 180)
        return proc

    def test_released_wheel_classic_x_only_and_r_config_error(self):
        if not os.path.exists(RELEASED_WHEEL):
            self.skipTest('released eddsa 0.9.0 wheel not present')
        proc = self._run_released_env()
        self.assertEqual(proc.returncode, 0,
                         'released-wheel environment failed:\n%s'
                         % (proc.stderr or proc.stdout))
        self.assertIn('RELEASED-WHEEL-OK', proc.stdout)
        self.assertNotIn('Traceback', proc.stderr,
                         'uncontrolled traceback in released-wheel env')


if __name__ == '__main__':
    unittest.main()
