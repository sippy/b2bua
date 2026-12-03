#
# Live opt-in X25519-HMAC-SHA256 integration tests.
#
# Real-UDP full stack (INVITE + production REGISTER) over the accepted
# shared fixtures with strategy-driven UAS verification, plus narrow
# contract/factory checks.  Reuses the accepted test-only independent
# section-8 reference (tests/test_sip25519_hmac.py) and the UAS/REGISTER
# fixtures (UASenv, RegisterServer, _ED2Runner) by import; the
# rtpsynth stub is scoped exactly as in test_sip25519_register_iotuas
# (only when the real library is absent, only around the production
# caller imports, restored after).
#
import base64
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'apps', 'iot'))

from sippy.MyConfigParser import MyConfigParser
from sippy.SipRequest import SipRequest

from sippy.Security.Sip25519 import x25519_algs, x25519_hmac_algs
from sippy.Security.Sip25519 import x25519_hmac_algs as H
from sippy.Security.Sip25519.config import (
    sip25519_uac_config, sip25519_uas_realms, Sip25519ConfigError)
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry, PeerPins
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.auth_flow import (
    Sip25519Authenticator, Sip25519UAC, ReplayState, TransactionResultCache,
    DowngradeAbortError)
from sippy.Security.Sip25519.registry import AuthStrategyRegistry

# The rtpsynth hardware stub is the REGISTER fixture's own scoped
# responsibility -- import the fixture FIRST (its module-level guard
# installs the stub only when the real library is absent, imports the
# production caller path, and removes the stub again).  This module must
# NOT install its own outer stub: a spec-carrying stub installed before
# the fixture's find_spec guard poisons the fixture's
# _RTPSYNTH_INSTALLED flag.
from tests.test_sip25519_uas import (
    UASenv, recv_response, free_port, REALM, ALGO)
from tests.test_sip25519_hmac import ref_base
from tests.test_sip25519_register_iotuas import (
    RegisterServer, iotuas_cfg, _RecordingLogger, _ED2Runner,
    E2E_REALM, make_clientkey, make_peerkeyfile)

# IoTUAS / pel_collect were already imported by the REGISTER fixture above (its
# scoped stub was active during that import and is removed afterwards); the
# modules are in sys.modules, so plain imports here need no stub at all.
from IoTUAS import IoTUAS
from pel_collect import load_sip25519_config

HMAC_ALGO = 'X25519-HMAC-SHA256'


def hmac_registry(algos=(HMAC_ALGO,)):
    """The same registry the config path builds for `algos`."""
    if algos == (HMAC_ALGO,):
        return H.make_hmac_registry()
    if algos == (ALGO,):
        return x25519_algs.make_registry()
    reg = AuthStrategyRegistry()
    for a in algos:
        if a == ALGO:
            reg.register(x25519_algs.strategy())
        else:
            reg.register(H.strategy())
    reg.freeze()
    return reg


def hmac_auth_header(env, challenge, username, body_octets=b'',
                     peer='st2a-peer', secret=None, algos=(HMAC_ALGO,)):
    """Client Authorization via the UAC (same shape as UASenv.auth_header,
    but for the configured algorithms)."""
    pins = PeerPins()
    pins.add_pin(peer, env.server_pubkey)
    uac = Sip25519UAC(hmac_registry(algos), pins,
                      secret or env.client_secret, username=username)
    uri = 'sip:dst@%s' % env.realm
    return uac.build_authorization_header(
        challenge, peer, env.realm, 'INVITE', uri, body_octets)


def wait_for(pred, timeout=8.0, interval=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(interval)
    return False


def write_hmac_file(tmpdir, client_secret, peer, server_pubkey,
                    username=None, algos=HMAC_ALGO):
    ck = make_clientkey(tmpdir, client_secret)
    pk = make_peerkeyfile(tmpdir, peer, server_pubkey)
    path = os.path.join(tmpdir, 'sip25519.ini')
    with open(path, 'w') as f:
        f.write('[sip25519]\n')
        f.write('clientkey = %s\n' % ck)
        f.write('peerkeyfile = %s\n' % pk)
        if username:
            f.write('username = %s\n' % username)
        if algos:
            f.write('algos = %s\n' % algos)
    os.chmod(path, 0o600)
    return path


class TestHmacInviteFullStack(unittest.TestCase):
    """Real UDP INVITE UAC->UAS with the HMAC strategy.

    UASenv starts its own ED2 event-loop thread (b2bua's main() runs
    ED2.loop() in production); the tests must NOT run a second concurrent
    loop (that is the "Timer.go() from wrong thread" source)."""

    def setUp(self):
        self.cleanups = []

    def tearDown(self):
        for c in self.cleanups:
            try:
                c()
            except Exception:
                pass

    def env(self, **kw):
        kw.setdefault('algos', HMAC_ALGO)
        e = UASenv(mode='local', **kw)
        self.cleanups.append(e.cleanup)
        return e

    # -- 1. username present, auth-int, non-ASCII exact wire body --------
    def test_invite_hmac_username_auth_int(self):
        e = self.env()
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        self.assertEqual(ch.algorithm, HMAC_ALGO)
        body = ('v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n'
                'm=audio 1 RTP/AVP 0\r\na=lang=Fran\u00e7ais \u00dcber\r\n')
        auth = hmac_auth_header(e, ch, 'alice', body_octets=body.encode('utf-8'))
        self.assertEqual(auth.algorithm, HMAC_ALGO)
        e.send_invite(auth=auth, body=body.encode('utf-8'))
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        out = e.wait_outgoing_invite()
        self.assertIsNotNone(out, 'call did not continue after HMAC accept')
        self.assertEqual(e.cc().username, 'alice')
        # The continued INVITE carried the EXACT wire body octets
        # (auth-int bound to them).
        hdrs, obody = out.split(b'\r\n\r\n', 1)
        self.assertEqual(obody, body.encode('utf-8'))

    # -- 2. username absent ---------------------------------------------
    def test_invite_hmac_username_absent(self):
        e = self.env(absent=True)
        e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        auth = hmac_auth_header(e, ch, None, secret=e.client2_secret)
        e.send_invite(auth=auth)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        self.assertIsNotNone(e.wait_outgoing_invite())
        self.assertEqual(e.cc().username, 'account1')
        self.assertNotIn('username', str(auth))

    # -- 3. qop=auth (empty body) ----------------------------------------
    def test_invite_hmac_auth(self):
        e = self.env()
        e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        auth = hmac_auth_header(e, ch, 'alice')   # no body -> qop=auth
        self.assertEqual(auth.qop, 'auth')
        e.send_invite(auth=auth)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        self.assertIsNotNone(e.wait_outgoing_invite())

    # -- 4. mixed realm: one challenge per configured algorithm ----------
    def test_mixed_both_token_challenge(self):
        e = self.env(algos='X25519-HKDF-SHA256 X25519-HMAC-SHA256')
        e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        chs = responses[0].getHFBodys('www-authenticate')
        self.assertEqual(len(chs), 2)
        # Deterministic order: the configured algorithm order.
        self.assertEqual(chs[0].algorithm, ALGO)
        self.assertEqual(chs[1].algorithm, HMAC_ALGO)
        # A UAC configured for BOTH answers the first it can (HKDF) and
        # the call completes.
        auth = e.auth_header(chs[0], 'alice')
        e.send_invite(auth=auth)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        self.assertIsNotNone(e.wait_outgoing_invite())

    def test_mixed_hmac_only_uac_picks_hmac_challenge(self):
        e = self.env(algos='X25519-HKDF-SHA256 X25519-HMAC-SHA256')
        e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        chs = responses[0].getHFBodys('www-authenticate')
        self.assertEqual([c.algorithm for c in chs], [ALGO, HMAC_ALGO])
        ch_hmac = [c for c in chs if c.algorithm == HMAC_ALGO][0]
        # A UAC with ONLY the HMAC strategy skips the HKDF challenge and
        # answers the HMAC one (no silent classic fallback, no error).
        # (is_sip25519 is the UA-adapter check; replicate it here via the
        # registry, exactly as Sip25519UACAdapter does.)
        reg = hmac_registry((HMAC_ALGO,))
        s = reg.get(HMAC_ALGO)
        self.assertTrue(
            s is not None and s.status == 'implemented' and
            s.name == ch_hmac.algorithm)
        s0 = reg.get(chs[0].algorithm)
        self.assertTrue(s0 is None or s0.status != 'implemented')
        auth = hmac_auth_header(e, ch_hmac, 'alice')
        e.send_invite(auth=auth)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        self.assertIsNotNone(e.wait_outgoing_invite())

    # -- 5. cross-algorithm substitution never authenticates -------------
    def _cross_wire(self, e, ch, formula, username='alice', qop='auth',
                    nc='00000001', body=b''):
        """Build an Authorization that CLAIMS the challenge's algorithm but
        computes the response with the OTHER formula (raw shared Z via the
        accepted primitive; the two formulas differ, so the result must
        mismatch the server's)."""
        spk_b64 = dict(ch.otherparams)['server-pubkey']
        spk = base64.urlsafe_b64decode(spk_b64 + '=' * (-len(spk_b64) % 4))
        cpk = ref_base(e.client_secret)
        z = x25519_algs.compute_z(e.client_secret, spk)
        cpk_b64 = base64.urlsafe_b64encode(cpk).rstrip(b'=').decode()
        if formula == 'hkdf':
            resp = x25519_algs.compute_response(
                z, ch.algorithm, username, ch.realm, 'INVITE',
                'sip:dst@%s' % e.realm, qop, ch.nonce, nc, '00000001',
                spk, cpk, body)
        else:
            resp = H.compute_response(
                z, ch.algorithm, username, ch.realm, 'INVITE',
                'sip:dst@%s' % e.realm, qop, ch.nonce, nc, '00000001',
                spk, cpk, body)
        from sippy.SipAuthorization import SipAuthorization
        wire = ('Digest realm="%s",nonce="%s",uri="sip:dst@%s",'
                'response="%s",algorithm=%s,qop=%s,nc=%s,'
                'cnonce="00000001",client-pubkey=%s') % (
                    ch.realm, ch.nonce, e.realm, resp, ch.algorithm, qop,
                    nc, cpk_b64)
        return SipAuthorization(wire)

    def test_cross_algorithm_fullstack_hmac_realm(self):
        # HMAC realm: an Authorization claiming HMAC but computed with the
        # HKDF formula must never authenticate (401 challenge, no call).
        e = self.env()
        e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        self.assertEqual(ch.algorithm, HMAC_ALGO)
        bad = self._cross_wire(e, ch, formula='hkdf')
        e.send_invite(auth=bad)
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses),
                        'HKDF-formula token under a HMAC realm must not '
                        'authenticate')
        self.assertIsNone(e.wait_outgoing_invite(timeout=1.0),
                          'cross-algorithm token must not continue the call')

    def test_cross_algorithm_fullstack_hkdf_realm(self):
        # HKDF realm: an Authorization claiming HKDF but computed with the
        # HMAC formula must never authenticate (401 challenge, no call).
        e = self.env(algos=ALGO)
        e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        self.assertEqual(ch.algorithm, ALGO)
        bad = self._cross_wire(e, ch, formula='hmac')
        e.send_invite(auth=bad)
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses),
                        'HMAC-formula token under an HKDF realm must not '
                        'authenticate')
        self.assertIsNone(e.wait_outgoing_invite(timeout=1.0),
                          'cross-algorithm token must not continue the call')


class TestHmacRegisterFullStack(unittest.TestCase):
    """Production IoTUAS REGISTER with the HMAC strategy (real UDP)."""

    def setUp(self):
        _ED2Runner.start()
        self.cleanups = []
        self.tmpdir = tempfile.mkdtemp(prefix='sip25519-m3st2-')
        self.cleanups.append(
            lambda: shutil.rmtree(self.tmpdir, ignore_errors=True))

    def tearDown(self):
        for c in self.cleanups:
            try:
                c()
            except Exception:
                pass
        _ED2Runner.stop()

    def _authn(self, server_secret, trust_entries):
        store = PublicTrustStore()
        for ident, key in trust_entries:
            store.add(TrustEntry(E2E_REALM, ident, key, HMAC_ALGO))
        return Sip25519Authenticator(
            E2E_REALM, server_secret, H.make_hmac_registry(), store,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=HMAC_ALGO)

    def test_register_hmac_401(self):
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        authn = self._authn(server_secret, [
            ('alice', ref_base(client_secret))])
        srv = RegisterServer(authn, mode='401')
        self.cleanups.append(srv.stop)
        cfgfile = write_hmac_file(self.tmpdir, client_secret, '127.0.0.1',
                                  ref_base(server_secret), 'alice')
        logger = _RecordingLogger()
        iua = IoTUAS(iotuas_cfg(srv.port, logger),
                     authname='alice', authpass='pw',
                     sip25519_config=load_sip25519_config(cfgfile))
        self.assertIsNotNone(iua.ragent.sip25519_uac)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'real REGISTER 401->200 did not complete')
        self.assertIn(b'Authorization:', srv.accepted)
        auth = SipRequest(srv.accepted.decode('utf-8')).getHFBody(
            'authorization')
        self.assertEqual(auth.algorithm, HMAC_ALGO)
        self.assertEqual(auth.username, 'alice')
        logtext = ''.join(logger.text)
        self.assertNotIn(client_secret.hex(), logtext)
        self.assertNotIn(client_secret.hex().upper(), logtext)

    def test_register_hmac_407(self):
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        authn = self._authn(server_secret, [
            ('alice', ref_base(client_secret))])
        srv = RegisterServer(authn, mode='407')
        self.cleanups.append(srv.stop)
        cfgfile = write_hmac_file(self.tmpdir, client_secret, '127.0.0.1',
                                  ref_base(server_secret), 'alice')
        iua = IoTUAS(iotuas_cfg(srv.port, _RecordingLogger()),
                     authname='alice', authpass='pw',
                     sip25519_config=load_sip25519_config(cfgfile))
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'real REGISTER 407->200 did not complete')
        self.assertIn(b'Proxy-Authorization:', srv.accepted)
        self.assertNotIn(b'\nAuthorization:', srv.accepted)
        auth = SipRequest(srv.accepted.decode('utf-8')).getHFBody(
            'proxy-authorization')
        self.assertEqual(auth.algorithm, HMAC_ALGO)

    def test_register_hmac_wrong_pin_no_downgrade(self):
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        authn = self._authn(server_secret, [
            ('alice', ref_base(client_secret))])
        srv = RegisterServer(authn, mode='401')
        self.cleanups.append(srv.stop)
        wrong_pub = ref_base(os.urandom(32))
        cfgfile = write_hmac_file(self.tmpdir, client_secret, '127.0.0.1',
                                  wrong_pub, 'alice')
        fails = []
        iua = IoTUAS(iotuas_cfg(srv.port, _RecordingLogger()),
                     authname='alice', authpass='pw',
                     sip25519_config=load_sip25519_config(cfgfile))
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        got = wait_for(lambda: len(fails) >= 1, 8.0)
        self.assertTrue(got, 'untrusted HMAC challenge key did not fail')
        time.sleep(0.5)
        self.assertEqual(srv.count, 1,
                         'a retry was sent for an untrusted challenge')
        self.assertIsNone(srv.accepted)
        iua.ragent.stopregister()


class TestHmacReplayNonce(unittest.TestCase):
    """HMAC authenticator: retransmission / replay / nc / nonce policy
    (deterministic, library-level)."""

    def setUp(self):
        self.realm = 'r.example'
        self.server_secret = os.urandom(32)
        self.client_secret = os.urandom(32)
        self.server_pubkey = ref_base(self.server_secret)
        self.client_pubkey = ref_base(self.client_secret)
        self.clock = [1000]
        self.store = PublicTrustStore()
        self.store.add(TrustEntry(self.realm, 'alice', self.client_pubkey,
                                  HMAC_ALGO))
        # The nonce codec shares the same fake clock as the authenticator
        # (issued_at is stamped from it) so expiry is deterministic here.
        self.codec = NonceCodec(clock=lambda: self.clock[0])
        self.authn = Sip25519Authenticator(
            self.realm, self.server_secret, H.make_hmac_registry(),
            self.store, self.codec, LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=HMAC_ALGO,
            clock=lambda: self.clock[0])
        self.body = b'v=0\r\n'

    def _challenge(self):
        return self.authn.build_challenge()[0]

    def _auth(self, ch, nc='00000001', qop='auth-int'):
        pins = PeerPins()
        pins.add_pin('peer', self.server_pubkey)
        uac = Sip25519UAC(H.make_hmac_registry(), pins, self.client_secret,
                          username='alice')
        p = uac.handle_challenge(ch, 'peer', self.realm, 'INVITE',
                                 'sip:u@%s' % self.realm, self.body,
                                 nc=nc)
        return dict(p, qop=qop)

    def _req(self, p, tx='t1', nc=None):
        p = dict(p)
        if nc:
            p['nc'] = nc
        return {
            'authorization': _FakeAuth(p),
            'method': 'INVITE',
            'request_uri': 'sip:u@%s' % self.realm,
            'body_octets': self.body,
            'request_bytes': b'REQ|' + tx.encode('ascii'),
            'transaction_id': tx,
        }

    def test_retransmission_then_replay(self):
        ch = self._challenge()
        p = self._auth(ch)
        r1 = self.authn.verify(self._req(p, tx='t1'))
        self.assertEqual(r1.kind, 'accept')
        # Byte-identical retransmission (same tx id + bytes): served from
        # the result cache, accepted once, no state re-commit.
        r2 = self.authn.verify(self._req(p, tx='t1'))
        self.assertEqual(r2.kind, 'accept')
        # Replay: a NEW request (new tx id) under the same nonce with the
        # same (high-water) nc is rejected and does not advance state.
        r3 = self.authn.verify(self._req(p, tx='t2'))
        self.assertEqual(r3.kind, 'challenge')
        self.assertEqual(r3.reason, 'nc-not-increasing')
        # Monotonic: a higher nc on the same nonce is accepted.  The
        # response is recomputed for the new nc (nc binds into the
        # transcript).
        p4 = self._auth(ch, nc='00000002')
        r4 = self.authn.verify(self._req(p4, tx='t3'))
        self.assertEqual(r4.kind, 'accept')
        # Decreased nc is rejected again.
        p5 = self._auth(ch, nc='00000001')
        r5 = self.authn.verify(self._req(p5, tx='t4'))
        self.assertEqual(r5.kind, 'challenge')
        self.assertEqual(r5.reason, 'nc-not-increasing')

    def test_expired_and_tampered_nonce(self):
        ch = self._challenge()
        p = self._auth(ch)
        # Expired nonce (clock advanced past the TTL) -> challenge.
        self.clock[0] += 10 ** 6
        r = self.authn.verify(self._req(p, tx='t1'))
        self.assertEqual(r.kind, 'challenge')
        self.assertEqual(r.reason, 'expired-nonce')
        # Tampered nonce (MAC broken) -> invalid-nonce challenge.
        ch2 = self._challenge()
        p2 = self._auth(ch2)
        p2['nonce'] = ('0' if ch2.nonce[0] != '0' else '1') + ch2.nonce[1:]
        r2 = self.authn.verify(self._req(p2, tx='t2'))
        self.assertEqual(r2.kind, 'challenge')
        self.assertEqual(r2.reason, 'invalid-nonce')

    def test_cross_algorithm_nonce_substitution(self):
        # A nonce issued by a HKDF authenticator cannot authenticate under
        # the HMAC authenticator (algorithm binding in the nonce record),
        # and an HKDF Authorization is rejected before crypto (algorithm
        # check).
        hkdf_store = PublicTrustStore()
        hkdf_store.add(TrustEntry(self.realm, 'alice', self.client_pubkey,
                                  ALGO))
        hkdf_authn = Sip25519Authenticator(
            self.realm, self.server_secret, x25519_algs.make_registry(),
            hkdf_store, NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=ALGO)
        ch_h = hkdf_authn.build_challenge()[0]
        pins = PeerPins()
        pins.add_pin('peer', self.server_pubkey)
        uac_h = Sip25519UAC(x25519_algs.make_registry(), pins,
                            self.client_secret, username='alice')
        p_h = uac_h.handle_challenge(ch_h, 'peer', self.realm, 'INVITE',
                                     'sip:u@%s' % self.realm, self.body)
        r = self.authn.verify({
            'authorization': _FakeAuth(dict(p_h, qop='auth-int')),
            'method': 'INVITE',
            'request_uri': 'sip:u@%s' % self.realm,
            'body_octets': self.body,
            'request_bytes': b'REQ|x1',
            'transaction_id': 'x1',
        })
        self.assertEqual(r.kind, 'reject')
        self.assertEqual(r.reason, 'unknown-algorithm')
        # The inverse: an HMAC Authorization under an HKDF authenticator.
        ch = self._challenge()
        p = self._auth(ch)
        r2 = hkdf_authn.verify({
            'authorization': _FakeAuth(p),
            'method': 'INVITE',
            'request_uri': 'sip:u@%s' % self.realm,
            'body_octets': self.body,
            'request_bytes': b'REQ|x2',
            'transaction_id': 'x2',
        })
        self.assertEqual(r2.kind, 'reject')
        self.assertEqual(r2.reason, 'unknown-algorithm')


class _FakeAuth(object):
    """Minimal parsed-Authorization stand-in carrying the Digest
    parameter values (the authenticator reads these attributes only)."""

    def __init__(self, p):
        self.algorithm = p['algorithm']
        self.realm = p['realm']
        self.nonce = p['nonce']
        self.nc = p['nc']
        self.cnonce = p['cnonce']
        self.qop = p['qop']
        self.response = p['response']
        self.uri = p['uri']
        self.username = p.get('username')
        from sippy.Security.Sip25519.digest_ext import b64url_encode_canonical
        self.otherparams = [('client-pubkey',
                             b64url_encode_canonical(p['client_pubkey']))]


class TestHmacContractAndFactory(unittest.TestCase):
    """Narrow unit checks: make_hmac_registry freeze edges, defensive
    algorithm checks, UAC config algos, CallMap per-algorithm
    authenticators."""

    # -- make_hmac_registry edges -------------------------
    def test_make_hmac_registry_edges(self):
        # (1) None -> fresh frozen registry with only the HMAC token.
        reg = H.make_hmac_registry()
        self.assertTrue(reg.frozen)
        self.assertEqual(reg.tokens(), (HMAC_ALGO,))
        # (2) extensible with an existing entry (HKDF) and NO HMAC ->
        #     returned FROZEN with both entries preserved.
        ext = AuthStrategyRegistry()
        ext.register(x25519_algs.strategy())
        reg2 = H.make_hmac_registry(ext)
        self.assertTrue(reg2.frozen)
        self.assertEqual(sorted(reg2.tokens()),
                         sorted([ALGO, HMAC_ALGO]))
        self.assertTrue(reg2.get(ALGO).implemented)
        self.assertTrue(reg2.get(HMAC_ALGO).implemented)
        # (3) extensible that ALREADY contains the HMAC token:
        #     the returned registry must be FROZEN with entries
        #     preserved (no duplicate registration).
        ext3 = AuthStrategyRegistry()
        ext3.register(x25519_algs.strategy())
        ext3.register(H.strategy())
        reg3 = H.make_hmac_registry(ext3)
        self.assertTrue(reg3.frozen, 'P3 edge: must return a frozen '
                         'registry')
        self.assertEqual(sorted(reg3.tokens()),
                         sorted([ALGO, HMAC_ALGO]))
        self.assertIs(reg3, ext3)
        # (4) frozen foreign registry without the token -> fresh frozen
        #     registry with the HMAC token (no foreign entries carried).
        frozen4 = AuthStrategyRegistry()
        frozen4.register(x25519_algs.strategy())
        frozen4.freeze()
        reg4 = H.make_hmac_registry(frozen4)
        self.assertTrue(reg4.frozen)
        self.assertEqual(reg4.tokens(), (HMAC_ALGO,))

    # -- defensive exact-algorithm checks (both strategies) --------------
    def test_defensive_algorithm_checks(self):
        def base(p):
            return dict(
                algorithm=p['algorithm'], realm='r',
                username='u', nonce='n', nc='00000001', cnonce='c',
                qop='auth', response=p['response'],
                client_pubkey=ref_base(os.urandom(32)),
                request_facts={'method': 'INVITE',
                               'digest_uri': 'sip:a@b', 'body_octets': b''},
                server_secret=os.urandom(32),
                server_pubkey=ref_base(os.urandom(32)))
        # HMAC strategy with a claimed HKDF algorithm -> mismatch.
        p_h = H.strategy().response_gen(
            {'algorithm': HMAC_ALGO, 'realm': 'r', 'nonce': 'n',
             'cnonce': 'c', 'qops': ('auth',), 'server_pubkey': ref_base(
                 os.urandom(32)), 'username': 'u'},
            os.urandom(32), 'INVITE', 'sip:a@b', 'auth', b'')
        ok, reason = H.strategy().verify(
            dict(base(p_h), algorithm=ALGO), None, None)
        self.assertFalse(ok)
        self.assertEqual(reason, 'algorithm-mismatch')
        # HKDF strategy with a claimed HMAC algorithm -> mismatch.
        p_k = x25519_algs.strategy().response_gen(
            {'algorithm': ALGO, 'realm': 'r', 'nonce': 'n',
             'cnonce': 'c', 'qops': ('auth',), 'server_pubkey': ref_base(
                 os.urandom(32)), 'username': 'u'},
            os.urandom(32), 'INVITE', 'sip:a@b', 'auth', b'')
        ok2, reason2 = x25519_algs.strategy().verify(
            dict(base(p_k), algorithm=HMAC_ALGO), None, None)
        self.assertFalse(ok2)
        self.assertEqual(reason2, 'algorithm-mismatch')

    # -- UAC config algos --------------------------------------------------
    def _cfgfile(self, tmp, extra=''):
        path = os.path.join(tmp, 'uac.ini')
        with open(path, 'w') as f:
            f.write('[sip25519]\n')
            f.write('clientkey = %s\n' % self._ck)
            if extra:
                f.write(extra)
        return path

    def test_uac_config_algos(self):
        tmp = tempfile.mkdtemp(prefix='sip25519-m3st2-cfg-')
        try:
            secret = os.urandom(32)
            self._ck = make_clientkey(tmp, secret)
            # Default (no algos): exactly the accepted HKDF default
            # registry (behavior unchanged).
            cfg = MyConfigParser()
            cfg.add_section('sip25519')
            cfg.set('sip25519', 'clientkey', self._ck)
            r0 = sip25519_uac_config(cfg)
            self.assertEqual(r0['algos'], ())
            self.assertTrue(r0['registry'].is_supported(ALGO))
            self.assertFalse(r0['registry'].is_known(HMAC_ALGO))
            # HMAC alone.
            cfg1 = MyConfigParser()
            cfg1.add_section('sip25519')
            cfg1.set('sip25519', 'clientkey', self._ck)
            cfg1.set('sip25519', 'algos', HMAC_ALGO)
            r1 = sip25519_uac_config(cfg1)
            self.assertEqual(r1['algos'], (HMAC_ALGO,))
            self.assertTrue(r1['registry'].is_supported(HMAC_ALGO))
            self.assertFalse(r1['registry'].is_known(ALGO))
            self.assertTrue(r1['registry'].frozen)
            # Both.
            cfg2 = MyConfigParser()
            cfg2.add_section('sip25519')
            cfg2.set('sip25519', 'clientkey', self._ck)
            cfg2.set('sip25519', 'algos', 'X25519-HKDF-SHA256 X25519-HMAC-SHA256')
            r2 = sip25519_uac_config(cfg2)
            self.assertTrue(r2['registry'].is_supported(ALGO))
            self.assertTrue(r2['registry'].is_supported(HMAC_ALGO))
            # Unknown token fails closed.
            cfg3 = MyConfigParser()
            cfg3.add_section('sip25519')
            cfg3.set('sip25519', 'clientkey', self._ck)
            cfg3.set('sip25519', 'algos', 'X25519-NOPE-SHA256')
            with self.assertRaises(Sip25519ConfigError):
                sip25519_uac_config(cfg3)
            # A config FILE carrying algos passes the shared parser
            # validation (MyConfigParser.read) end to end.
            path = self._cfgfile(tmp, 'algos = X25519-HMAC-SHA256\n')
            from pel_collect import load_sip25519_config
            pcfg = load_sip25519_config(path)
            self.assertEqual(
                sip25519_uac_config(pcfg)['algos'], (HMAC_ALGO,))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # -- CallMap: one authenticator per configured algorithm --------------
    def test_callmap_per_algorithm(self):
        from sippy.b2bua import CallMap
        from sippy.B2B.Route import B2BRoute
        from tests.test_sip25519_uas import _StubRadius, FakeLogger
        tmp = tempfile.mkdtemp(prefix='sip25519-m3st2-map-')
        try:
            secret = os.urandom(32)
            pub = ref_base(secret)
            sk = os.path.join(tmp, 'sk')
            with open(sk, 'wb') as f:
                f.write(secret)
            os.chmod(sk, 0o600)
            kf = os.path.join(tmp, 'kf')
            with open(kf, 'w') as f:
                f.write('keyid=%s algo=%s pubkey=%s identity=alice\n' % (
                    hashlib.sha256(pub).hexdigest(), HMAC_ALGO,
                    base64.urlsafe_b64encode(pub).rstrip(b'=').decode()))

            def mkcfg(algos):
                cfg = MyConfigParser()
                cfg['auth_enable'] = True
                cfg['digest_auth'] = True
                cfg['acct_enable'] = False
                cfg['start_acct_enable'] = False
                cfg['keepalive_ans'] = 300
                cfg['keepalive_orig'] = 300
                cfg['_uaname'] = 'm3st2'
                cfg['_pass_headers'] = ()
                cfg['_sip_address'] = '127.0.0.1'
                cfg['_sip_port'] = free_port()
                cfg['_sip_logger'] = FakeLogger()
                cfg['_radius_client'] = _StubRadius()
                cfg['_static_routes'] = {'': B2BRoute('d@127.0.0.1:5060')}
                cfg.add_section('sip25519')
                cfg.set('sip25519', 'realm', 'map.example')
                cfg.set('sip25519', 'mode', 'local')
                cfg.set('sip25519', 'keyfile', kf)
                cfg.set('sip25519', 'serverkey', sk)
                cfg.set('sip25519', 'algos', algos)
                return cfg

            # HMAC alone: exactly one authenticator, HMAC algorithm,
            # fresh MAC key separate from the server secret.
            cm = CallMap(mkcfg(HMAC_ALGO))
            rc = cm.global_config['_sip25519_realms']['map.example']
            self.assertEqual(len(rc['authenticators']), 1)
            a = rc['authenticators'][0]
            self.assertEqual(a.algorithm, HMAC_ALGO)
            self.assertEqual(len(rc['nonce_mac_keys']), 1)
            self.assertNotEqual(rc['nonce_mac_keys'][0], secret)
            self.assertTrue(rc['authenticators'][0].registry.frozen)
            # Both tokens: two authenticators, separate MAC keys,
            # separate nonce state.
            cm2 = CallMap(mkcfg('X25519-HKDF-SHA256 X25519-HMAC-SHA256'))
            rc2 = cm2.global_config['_sip25519_realms']['map.example']
            self.assertEqual(
                [x.algorithm for x in rc2['authenticators']],
                [ALGO, HMAC_ALGO])
            self.assertEqual(len(rc2['nonce_mac_keys']), 2)
            self.assertNotEqual(rc2['nonce_mac_keys'][0],
                                rc2['nonce_mac_keys'][1])
            for k in rc2['nonce_mac_keys']:
                self.assertNotEqual(k, secret)
            self.assertIsNot(rc2['authenticators'][0].nonce_table,
                             rc2['authenticators'][1].nonce_table)
            # No section: classic behavior (no sip25519 realms).
            cfgc = mkcfg(HMAC_ALGO)
            cfgc.remove_section('sip25519')
            cm3 = CallMap(cfgc)
            self.assertEqual(
                cm3.global_config.getdefault('_sip25519_realms', None), {})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestStep5DocSnippets(unittest.TestCase):
    """The runnable snippets in documentation/
    sip25519-step5.md must load through the ACTUAL file path
    (MyConfigParser.read -> helpers/CallMap) with 0600 keys.  The test
    extracts the real snippets from the file, replaces ONLY the
    /etc/sip25519/ paths with temp keys, and loads them -- no retyped
    examples."""

    DOC = os.path.join(os.path.dirname(__file__), '..',
                       'documentation', 'sip25519-step5.md')

    @classmethod
    def _snippets(cls):
        with open(cls.DOC, 'r') as f:
            text = f.read()
        return re.findall(r'```ini\n(.*?)\n```', text, re.S)

    def _write_keys(self, tmp, server_secret, client_secret):
        """Create the key files the snippets reference (0600 where
        required)."""
        spk = ref_base(server_secret)
        b64 = base64.urlsafe_b64encode(spk).rstrip(b'=').decode()
        keyid = hashlib.sha256(spk).hexdigest()
        kf = os.path.join(tmp, 'trust.key')
        with open(kf, 'w') as f:
            f.write('keyid=%s algo=%s pubkey=%s identity=alice\n' %
                    (keyid, HMAC_ALGO, b64))
        sk = os.path.join(tmp, 'server.key')
        with open(sk, 'wb') as f:
            f.write(server_secret)
        os.chmod(sk, 0o600)
        ck = os.path.join(tmp, 'client.key')
        with open(ck, 'wb') as f:
            f.write(client_secret)
        os.chmod(ck, 0o600)
        pk = os.path.join(tmp, 'peers.keys')
        with open(pk, 'w') as f:
            f.write('peer=127.0.0.1 keyid=%s algo=%s pubkey=%s\n' %
                    (keyid, HMAC_ALGO, b64))
        os.chmod(pk, 0o600)

    def _callmap(self, cfg):
        from sippy.b2bua import CallMap
        from sippy.B2B.Route import B2BRoute
        from tests.test_sip25519_uas import _StubRadius, FakeLogger
        cfg['auth_enable'] = True
        cfg['digest_auth'] = True
        cfg['acct_enable'] = False
        cfg['start_acct_enable'] = False
        cfg['keepalive_ans'] = 300
        cfg['keepalive_orig'] = 300
        cfg['_uaname'] = 'm3st2-doc'
        cfg['_pass_headers'] = ()
        cfg['_sip_address'] = '127.0.0.1'
        cfg['_sip_port'] = free_port()
        cfg['_sip_logger'] = FakeLogger()
        cfg['_radius_client'] = _StubRadius()
        cfg['_static_routes'] = {'': B2BRoute('d@127.0.0.1:5060')}
        return CallMap(cfg)

    def test_doc_snippets_runnable(self):
        snippets = self._snippets()
        self.assertGreaterEqual(len(snippets), 3,
                                'expected >=3 ini snippets in step5.md')
        tmp = tempfile.mkdtemp(prefix='sip25519-m3st2-doc-')
        try:
            server_secret = os.urandom(32)
            client_secret = os.urandom(32)
            self._write_keys(tmp, server_secret, client_secret)
            for i, snip in enumerate(snippets):
                # Path replacement ONLY; the rest is the real doc text.
                data = snip.replace('/etc/sip25519/', tmp + '/')
                path = os.path.join(tmp, 'doc-%d.ini' % i)
                with open(path, 'w') as f:
                    f.write(data)
                # MyConfigParser.read() must accept serverkey through the
                # shared option table for the [sip25519] master section.
                cfg = MyConfigParser()
                cfg.read(path)
                if 'clientkey' in data:
                    # UAC form.
                    r = sip25519_uac_config(cfg)
                    self.assertIsNotNone(r)
                    self.assertEqual(r['algos'], (HMAC_ALGO,))
                    self.assertTrue(r['registry'].is_supported(HMAC_ALGO))
                    self.assertFalse(r['registry'].is_known(ALGO))
                else:
                    # UAS form (master or per-realm): build the realm
                    # and run a full CallMap startup.
                    realms = sip25519_uas_realms(cfg)
                    self.assertIn('sip.example.com', realms)
                    self.assertEqual(list(realms['sip.example.com']['algos']),
                                     [ALGO, HMAC_ALGO])
                    cm = self._callmap(cfg)
                    rcfg = cm.global_config['_sip25519_realms'][
                        'sip.example.com']
                    self.assertEqual(
                        [a.algorithm for a in rcfg['authenticators']],
                        [ALGO, HMAC_ALGO])
                    for k in rcfg['nonce_mac_keys']:
                        self.assertNotEqual(k, server_secret)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_p3_4_import_order_not_poisoned(self):
        """Importing this module before the REGISTER fixture must not poison
        its _RTPSYNTH_INSTALLED flag or test_rtpsynth_stub_scoping check.
        Check in a subprocess with the same interpreter and cwd."""
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        code = (
            "import importlib.util, sys, unittest\n"
            "sys.path.insert(0, %r)\n"
            "sys.path.insert(0, %r)\n"
            "import tests.test_sip25519_hmac_integration  # noqa: F401\n"
            "import tests.test_sip25519_register_iotuas as f\n"
            "real = importlib.util.find_spec('rtpsynth') is not None\n"
            "assert f._RTPSYNTH_INSTALLED == real, 'fixture poisoned'\n"
            "suite = unittest.TestLoader().loadTestsFromName(\n"
            "    'test_rtpsynth_stub_scoping', f.TestRegisterWiring)\n"
            "r = unittest.TextTestRunner(verbosity=0).run(suite)\n"
            "sys.exit(0 if r.wasSuccessful() else 1)\n"
        ) % (root, root + '/apps/iot')
        p = subprocess.run([sys.executable, '-B', '-c', code],
                           cwd=root, capture_output=True, text=True,
                           timeout=180)
        self.assertEqual(p.returncode, 0,
                         'P3-4 import-order regression:\n'
                         'stdout: %s\nstderr: %s' % (p.stdout, p.stderr))


if __name__ == '__main__':
    unittest.main()
