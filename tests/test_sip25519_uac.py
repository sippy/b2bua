#
# UAC-side sip25519 wiring.
#
# Full-stack end-to-end: a real b2bua B2BUA (UAS pass-through on the
# incoming leg, sip25519 UAC on the outbound leg) authenticates a real
# INVITE leg to a real b2bua UAS (local sip25519 realm), driven
# over real UDP through real SipTransactionManagers and the real
# UA.processChallenge / genRequest / Sip25519UACAdapter code.
#
# Covers:
#   - INVITE with a username, authenticated by the UAC (sip25519),
#   - INVITE without a username (username-absent trust identity),
#   - qop=auth-int over a (non-ASCII) body: exact transmitted octets are
#     what is hashed (byte-count Content-Length),
#   - untrusted server key -> ABORT (no secret operation, no classic
#     downgrade, no retry),
#   - bounded per-call retries (no infinite retries),
#   - classic Digest UAC regression unchanged (one-retry bound, classic
#     genAuthHF),
#   - SipRegistrationAgent REGISTER retry through the same strategy
#     (bounded).
#
import os
import re
import socket
import tempfile
import threading
import time
import unittest
import hashlib
import base64

from sippy.Core.EventDispatcher import ED2
from sippy.MyConfigParser import MyConfigParser
from sippy.SipTransactionManager import SipTransactionManager
from sippy.SipResponse import SipResponse
from sippy.SipRequest import SipRequest
from sippy.B2B.Route import B2BRoute
from sippy.b2bua import CallMap
from sippy.UA import UA

from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519.config import (
    load_client_secret, load_server_secret, Sip25519ConfigError)
from sippy.Security.Sip25519.trust import PeerPins
from sippy.Security.Sip25519.auth_flow import (
    Sip25519UACAdapter, DowngradeAbortError, AuthFlowError)

from tests.test_sip25519_uas import (
    REALM, ALGO, FakeLogger, _StubRadius, free_port, make_keyfiles,
    make_invite, recv_response)

# The UAC leg's request-URI host is the route host (127.0.0.1); the remote
# UAS realm must equal it so the UAS realm lookup matches.
E2E_REALM = '127.0.0.1'


class _ED2Runner(object):
    """A single shared ED2 event-loop thread (ED2 is a global singleton;
    only one loop thread may run at a time)."""
    _thread = None

    @classmethod
    def start(cls):
        if cls._thread is None or not cls._thread.is_alive():
            cls._thread = threading.Thread(target=ED2.loop, name='ed2-st3',
                                           daemon=True)
            cls._thread.start()

    @classmethod
    def stop(cls):
        try:
            ED2.breakLoop()
        except Exception:
            pass
        if cls._thread is not None:
            cls._thread.join(2.0)
        cls._thread = None


def make_clientkey(tmpdir, client_secret):
    ck = os.path.join(tmpdir, 'client.key')
    with open(ck, 'wb') as f:
        f.write(client_secret)
    os.chmod(ck, 0o600)
    return ck


def make_peerkeyfile(tmpdir, peer, server_pubkey):
    pk = os.path.join(tmpdir, 'peers.keys')
    keyid = hashlib.sha256(server_pubkey).hexdigest()
    b64 = base64.urlsafe_b64encode(server_pubkey).rstrip(b'=').decode()
    with open(pk, 'w') as f:
        f.write('peer=%s keyid=%s algo=%s pubkey=%s\n' %
                (peer, keyid, ALGO, b64))
    os.chmod(pk, 0o600)
    return pk


class Env(object):
    """A b2bua instance (CallMap + TM + UDP) on a shared ED2 thread.

    mode: None (classic/UAS pass-through) or 'local' (sip25519 UAS realm).
    uac:  None or {'client_secret', 'server_pubkey', 'peer', 'username'}
          (sip25519 UAC credential for the outbound leg).
    route_target: '127.0.0.1:<port>' the outbound leg is sent to.
    observe_dst:  when True, bind a dst_sock on route_target's port to
          observe forwarded (accepted) calls.
    """
    def __init__(self, mode=None, realm=REALM, client_secret=None,
                 server_secret=None, uac=None, route_target=None,
                 observe_dst=True, absent=False, radius_stub=None):
        self.mode = mode
        self.realm = realm
        self.radius_stub = radius_stub if radius_stub is not None else _StubRadius()
        self.client_secret = client_secret or os.urandom(32)
        self.server_secret = server_secret or os.urandom(32)
        self.client_pubkey = x25519_algs.derive_public_key(self.client_secret)
        self.server_pubkey = x25519_algs.derive_public_key(self.server_secret)
        self.sip_port = free_port()
        self.observe_dst = observe_dst
        self.dst_port = free_port() if observe_dst else None
        # Default route target: the observation dst_port when observing
        # (the UAS forwards accepted calls there); explicit target wins.
        self.route_target = route_target or (
            '127.0.0.1:%d' % (self.dst_port if observe_dst else self.sip_port))
        self.tmpdir = tempfile.mkdtemp(prefix='sip25519-st3-')

        # Trust / server key (UAS side) only for a local realm.
        self.keyfile = self.serverkey = None
        if mode == 'local':
            entries = [('alice', self.client_pubkey)]
            self.client2_secret = self.client2_pubkey = None
            if absent:
                self.client2_secret = os.urandom(32)
                self.client2_pubkey = x25519_algs.derive_public_key(
                    self.client2_secret)
                entries.append(('account1', self.client2_pubkey))
            self.keyfile, self.serverkey = make_keyfiles(
                self.tmpdir, entries, self.server_secret, realm)

        # UAC credential files.
        self.clientkey = self.peerkeyfile = None
        self.uac_username = None
        if uac is not None:
            self.clientkey = make_clientkey(self.tmpdir, uac['client_secret'])
            self.peerkeyfile = make_peerkeyfile(
                self.tmpdir, uac['peer'], uac['server_pubkey'])
            self.uac_username = uac.get('username')

        # Caller socket + optional observation socket.
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(('127.0.0.1', 0))
        self.client_port = self.client_sock.getsockname()[1]
        self.dst_sock = None
        if observe_dst:
            self.dst_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.dst_sock.bind(('127.0.0.1', self.dst_port))
            self.dst_sock.settimeout(6.0)

        self.cfg = MyConfigParser()
        # UAS side: pass-through (no auth) unless a local realm is set.
        self.cfg['auth_enable'] = (mode == 'local')
        self.cfg['digest_auth'] = False
        self.cfg['acct_enable'] = False
        self.cfg['start_acct_enable'] = False
        self.cfg['keepalive_ans'] = 300
        self.cfg['keepalive_orig'] = 300
        self.cfg['_uaname'] = 'st3-test'
        self.cfg['_pass_headers'] = ()
        self.cfg['_sip_address'] = '127.0.0.1'
        self.cfg['_sip_port'] = self.sip_port
        self.cfg['_sip_logger'] = FakeLogger()
        self.cfg['_radius_client'] = self.radius_stub
        route = B2BRoute('dst@%s' % self.route_target)
        # Outbound leg in Normal (UAC) mode so UA.processChallenge runs
        # (pass-through proxy mode never answers challenges).
        route.pass_auth = False
        self.cfg['_static_routes'] = {'': route}

        if mode == 'local':
            self.cfg.add_section('sip25519')
            self.cfg.set('sip25519', 'realm', realm)
            self.cfg.set('sip25519', 'mode', 'local')
            self.cfg.set('sip25519', 'algos', ALGO)
            self.cfg.set('sip25519', 'keyfile', self.keyfile)
            self.cfg.set('sip25519', 'serverkey', self.serverkey)
        if uac is not None:
            if not self.cfg.has_section('sip25519'):
                self.cfg.add_section('sip25519')
            self.cfg.set('sip25519', 'clientkey', self.clientkey)
            self.cfg.set('sip25519', 'peerkeyfile', self.peerkeyfile)
            if self.uac_username:
                self.cfg.set('sip25519', 'username', self.uac_username)

        self.tm = SipTransactionManager(self.cfg)
        self.cfg['_sip_tm'] = self.tm
        self.callmap = CallMap(self.cfg)
        self.cfg['_cmap'] = self.callmap
        self.tm.req_cb = self.callmap.recvRequest
        # No ED2 thread here: a shared one (see _ED2Runner) is running.
        self._sent = 0

    # -- helpers ----------------------------------------------------------
    def send_invite(self, body=b'', branch=None, cseq=1, uri=None):
        self._sent += 1
        branch = branch or ('z9hG4bKst3-%d' % self._sent)
        uri = uri or ('sip:dst@%s' % REALM)
        msg = make_invite(uri, 'st3-call-%d@127.0.0.1' % self._sent,
                          branch, cseq, self.client_port, body=body)
        self.client_sock.sendto(msg, ('127.0.0.1', self.sip_port))
        return uri, branch

    def wait_outgoing_invite(self, timeout=6.0):
        if self.dst_sock is None:
            return None
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.dst_sock.settimeout(max(0.05, end - time.monotonic()))
            try:
                data, _a = self.dst_sock.recvfrom(65536)
            except socket.timeout:
                break
            if data.startswith(b'INVITE '):
                return data
        return None

    def cleanup(self):
        try:
            for cc in list(self.callmap.ccmap):
                try:
                    cc.disconnect()
                except Exception:
                    pass
            self.tm.l4r.shutdown()
        except Exception:
            pass
        for s in (self.client_sock, self.dst_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


class TestUACIntegration(unittest.TestCase):
    def setUp(self):
        self.envs = []
        _ED2Runner.start()

    def tearDown(self):
        for e in self.envs:
            e.cleanup()
        _ED2Runner.stop()

    def env(self, **kw):
        e = Env(**kw)
        self.envs.append(e)
        return e

    def _loop_envs(self, remote, b2b, absent=False):
        # The remote (sip25519 local UAS) forwards accepted calls to its
        # dst_sock.  The b2bua (UAS pass-through + sip25519 UAC) routes its
        # outbound leg to the remote's sip_port.
        return remote, b2b

    # -- 1. end-to-end: INVITE with username ------------------------------
    def test_e2e_invite_with_username(self):
        # The UAC's request-URI host is the route host (127.0.0.1); the
        # remote realm must match it for the UAS realm lookup.
        remote = self.env(mode='local', realm=E2E_REALM)
        b2b = self.env(mode=None, uac={
            'client_secret': remote.client_secret,
            'server_pubkey': remote.server_pubkey,
            'peer': '127.0.0.1',
            'username': 'alice',
        }, route_target='127.0.0.1:%d' % remote.sip_port,
           observe_dst=False)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        # The remote accepts the sip25519-authenticated leg and forwards
        # the call: the continued INVITE arrives on the remote's dst_sock.
        out = remote.wait_outgoing_invite()
        self.assertIsNotNone(out,
                             'remote did not accept the sip25519 UAC leg')
        self.assertIn(body, out)

    # -- 2. end-to-end: INVITE without username ---------------------------
    def test_e2e_invite_without_username(self):
        remote = self.env(mode='local', realm=E2E_REALM, absent=True)
        # Username-absent trust identity: the client2 key.
        b2b = self.env(mode=None, uac={
            'client_secret': remote.client2_secret,
            'server_pubkey': remote.server_pubkey,
            'peer': '127.0.0.1',
            'username': None,
        }, route_target='127.0.0.1:%d' % remote.sip_port,
           observe_dst=False)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        out = remote.wait_outgoing_invite()
        self.assertIsNotNone(out,
                             'remote did not accept the username-absent leg')

    # -- 3. end-to-end: auth-int over a non-ASCII body ---------------------
    def test_e2e_auth_int_non_ascii_body(self):
        remote = self.env(mode='local', realm=E2E_REALM)
        b2b = self.env(mode=None, uac={
            'client_secret': remote.client_secret,
            'server_pubkey': remote.server_pubkey,
            'peer': '127.0.0.1',
            'username': 'alice',
        }, route_target='127.0.0.1:%d' % remote.sip_port,
           observe_dst=False)
        # Valid-UTF-8 non-ASCII octets: e-acute / Hebrew alef.  The UAC
        # must hash the exact transmitted octets (byte-count CL) and the
        # forwarded INVITE body must carry those EXACT octets (byte
        # equality, not containment -- the old char-domain
        # parser appended a spurious CRLF per hop for non-ASCII bodies).
        body = 'v=0\r\n\xe9 \u05e9\r\nm=audio 1 RTP/AVP 0\r\n'
        body_bytes = body.encode('utf-8')
        b2b.send_invite(body=body_bytes)
        out = remote.wait_outgoing_invite()
        self.assertIsNotNone(out,
                             'auth-int over non-ASCII body failed')
        _hdrs, fwd_body = out.split(b'\r\n\r\n', 1)
        self.assertEqual(fwd_body, body_bytes,
                         'forwarded body octets are not byte-identical: '
                         'got %r' % fwd_body)

    # -- 3b. classic b2bua->b2bua non-ASCII body --------------
    def test_classic_non_ascii_body_exact(self):
        # Classic forwarding must preserve non-ASCII body octets.
        # Compare Content-Length to byte length, not character length,
        # to avoid appending a spurious CRLF or rejecting a valid body.
        b2b = self.env(mode=None, observe_dst=True)
        # Non-ASCII body: e-acute / Hebrew alef (multi-byte UTF-8).
        body = 'v=0\r\n\xe9 \u05e9\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        body_bytes = body.encode('utf-8')
        b2b.send_invite(body=body_bytes)
        out = b2b.wait_outgoing_invite()
        self.assertIsNotNone(out,
                             'classic non-ASCII leg was not forwarded')
        _hdrs, fwd_body = out.split(b'\r\n\r\n', 1)
        self.assertEqual(fwd_body, body_bytes,
                         'classic forwarded body not byte-identical: '
                         'got %r' % fwd_body)

    # -- 3c. unparseable body -> 400 ---------------------------
    def test_parse_error_returns_400(self):
        # Content-Length exceeding the body by >=7 octets has no
        # repairable CRLF tail. SipParseError must yield 400 Bad Request,
        # not a silent drop.
        b2b = self.env(mode=None, observe_dst=False)
        # body is 10 bytes; declared CL = 22 (diff = 12, unrepairable).
        body = b'v=0\r\no=x\r\n'
        msg = ('INVITE sip:dst@127.0.0.1 SIP/2.0\r\n'
               'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKst3-parse\r\n'
               'From: <sip:u@127.0.0.1>;tag=pt1\r\n'
               'To: <sip:dst@127.0.0.1>\r\n'
               'Call-ID: st3-parse@127.0.0.1\r\n'
               'CSeq: 1 INVITE\r\n'
               'Content-Type: application/sdp\r\n'
               'Content-Length: 22\r\n\r\n' % b2b.client_port) + body.decode('utf-8')
        b2b.client_sock.sendto(msg.encode('utf-8'),
                               ('127.0.0.1', b2b.sip_port))
        # Wait for the 400 on the client socket.
        got400 = False
        end = time.monotonic() + 6.0
        while time.monotonic() < end:
            b2b.client_sock.settimeout(max(0.05, end - time.monotonic()))
            try:
                data, _a = b2b.client_sock.recvfrom(65536)
            except socket.timeout:
                break
            if data.startswith(b'SIP/2.0 400 '):
                got400 = True
                break
        self.assertTrue(got400,
                        'parse-error request was not answered with 400 '
                        '(silent drop)')

    # -- 3d. CANCEL during challenge: no INVITE after CANCEL --
    def test_cancel_during_challenge_no_invite_after(self):
        # A 401 arriving AFTER the caller's CANCEL (UA in Cancelling / Dead
        # / Disconnected state) must NOT trigger a re-authentication INVITE
        # for a cancelled/dead call, and the stale reqs entry must be
        # released. Transaction membership alone must not permit retries
        # after the call has left a challenge-capable state.
        from sippy.MyConfigParser import MyConfigParser
        from sippy.UA import UA
        from sippy.Security.Sip25519 import x25519_algs
        from sippy.Security.Sip25519.trust import PeerPins
        from sippy.Security.Sip25519.auth_flow import Sip25519UACAdapter
        from sippy.SipURL import SipURL
        from sippy.SipTo import SipTo
        from sippy.SipFrom import SipFrom
        from sippy.SipContact import SipContact
        from sippy.SipAddress import SipAddress
        from sippy.SipResponse import SipResponse as SR
        cfg = MyConfigParser()
        cfg['_sip_tm'] = None
        cfg['_sip_logger'] = FakeLogger()
        cfg['_uaname'] = 'st3-cancel'
        cfg['_pass_headers'] = ()
        cfg['sip25519'] = {}
        cfg['_sip25519_realms'] = None
        ua = UA(cfg, nh_address=('127.0.0.1', 5060))
        registry = x25519_algs.make_registry()
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        pins = PeerPins()
        pins.add_pin('127.0.0.1', x25519_algs.derive_public_key(server_secret))
        ua.setSip25519(Sip25519UACAdapter(registry, pins, client_secret,
                                          '127.0.0.1', username='alice'))
        self.assertIsNotNone(ua.sip25519_uac)
        ua.rTarget = SipURL(url='sip:dst@127.0.0.1')
        ua.rUri = SipTo(address=SipAddress(url=SipURL(url='sip:dst@127.0.0.1')))
        ua.lUri = SipFrom(address=SipAddress(url=SipURL(url='sip:alice@127.0.0.1')))
        ua.lUri.genTag()
        ua.lContact = SipContact(address=SipAddress(url=SipURL(url='sip:alice@127.0.0.1:5060')))
        from sippy.SipCallId import SipCallId
        ua.cId = SipCallId()
        ua.lCSeq = 1
        ua.lSDP = 'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        ua.routes = []
        # A real TM (the Cancelling->Dead transition unregisters the
        # consumer on it).
        env = self.env(mode=None, observe_dst=False)
        ua.global_config = env.cfg
        env.tm.regConsumer(ua, str(ua.cId))
        # The original INVITE is pending.
        ua.reqs[1] = ua.genRequest('INVITE', ua.lSDP)
        # The caller has CANCELled: the UA is now Cancelling.
        ua.changeState((ua.UacStateCancelling,))
        sent = []
        def fake_nt(req, **kwa):
            sent.append(req)
            return None
        ua.newTransaction = fake_nt
        # Deliver the 401 that arrives AFTER the CANCEL.
        from sippy.Security.Sip25519.auth_flow import (
            Sip25519Authenticator, ReplayState, TransactionResultCache)
        from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
        from sippy.Security.Sip25519.trust import PublicTrustStore
        from sippy.SipHeader import SipHeader
        from sippy.SipProxyAuthenticate import SipProxyAuthenticate
        registry2 = x25519_algs.make_registry()
        authn = Sip25519Authenticator(E2E_REALM, server_secret, registry2,
            PublicTrustStore(), NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache())
        hdr, _ = authn.build_challenge()
        chal = ('SIP/2.0 401 Unauthorized\r\n'
                'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z1\r\n'
                'From: <sip:alice@127.0.0.1>;tag=t1\r\n'
                'To: <sip:dst@127.0.0.1>;tag=t2\r\n'
                'Call-ID: %s\r\nCSeq: 1 INVITE\r\n'
                'WWW-Authenticate: %s\r\n'
                'Content-Length: 0\r\n\r\n') % (str(ua.cId), str(hdr))
        resp = SR(chal)
        class _Tr(object):
            req_extra_headers = None
        # Must NOT send a re-authentication INVITE while Cancelling.
        ua.recvResponse(resp, _Tr())
        self.assertEqual(len(sent), 0,
                         'a re-authentication INVITE was sent after CANCEL')
        env.cleanup()

    # -- 4. untrusted server key -> abort ----------------------------------
    def test_untrusted_server_key_aborts(self):
        remote = self.env(mode='local', realm=E2E_REALM)
        # The b2bua pins the WRONG server pubkey -> trust check must fail.
        wrong_pub = os.urandom(32)
        b2b = self.env(mode=None, uac={
            'client_secret': remote.client_secret,
            'server_pubkey': wrong_pub,
            'peer': '127.0.0.1',
            'username': 'alice',
        }, route_target='127.0.0.1:%d' % remote.sip_port,
           observe_dst=False)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        time.sleep(1.0)
        out = remote.wait_outgoing_invite(timeout=1.5)
        self.assertIsNone(out,
                          'untrusted server key did not abort the UAC leg')

    # -- 5. bounded retries ------------------------------------------------
    def test_bounded_retries(self):
        # A raw UDP responder answers EVERY INVITE with a
        # 401 carrying a fresh sip25519 challenge (the UAC's client key
        # is untrusted, so every attempt fails verification).  The UAC
        # must stop after MAX_AUTH_RETRIES retries: the total number of
        # INVITEs actually sent equals 1 + MAX_AUTH_RETRIES.
        from sippy.Security.Sip25519.auth_flow import (
            Sip25519Authenticator, ReplayState, TransactionResultCache)
        from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
        from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry
        from sippy.SipHeader import SipHeader
        raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw.bind(('127.0.0.1', 0))
        raw_port = raw.getsockname()[1]
        server_secret = os.urandom(32)
        server_pubkey = x25519_algs.derive_public_key(server_secret)
        b2b = self.env(mode=None, uac={
            'client_secret': os.urandom(32),
            'server_pubkey': server_pubkey,
            'peer': '127.0.0.1',
            'username': 'alice',
        }, route_target='127.0.0.1:%d' % raw_port,
           observe_dst=False)
        registry = x25519_algs.make_registry()
        store = PublicTrustStore()
        authn = Sip25519Authenticator(E2E_REALM, server_secret, registry,
                                      store, NonceCodec(), LiveNonceTable(),
                                      ReplayState(),
                                      result_cache=TransactionResultCache())
        branches = set()
        stop = time.monotonic() + 4.0
        def responder():
            while time.monotonic() < stop:
                raw.settimeout(0.2)
                try:
                    d, a = raw.recvfrom(65536)
                except socket.timeout:
                    continue
                if not d.startswith(b'INVITE '):
                    continue
                m = re.search(rb'branch=([^\s;]+)', d)
                branches.add(m.group(1) if m else d[:80])
                req = SipRequest(d.decode('utf-8'))
                hdr, _tok = authn.build_challenge()
                resp = req.genResponse(401, 'Unauthorized')
                resp.appendHeader(SipHeader(name='www-authenticate',
                                             body=hdr))
                raw.sendto(str(resp).encode('utf-8'), a)
        t = threading.Thread(target=responder, daemon=True)
        t.start()
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        t.join()
        raw.close()
        # Each UAC retry is a new transaction with a new Via branch (the
        # TM ends the client transaction on the final 401, so no
        # retransmits are mixed into the count): exactly the initial
        # request plus MAX_AUTH_RETRIES retries.
        ua = b2b.callmap.ccmap[0].uaO
        self.assertIsNotNone(ua)
        self.assertEqual(len(branches), 1 + ua.MAX_AUTH_RETRIES)
        self.assertEqual(ua._sip25519_retries, ua.MAX_AUTH_RETRIES)

    # -- 5b. 407 -> Proxy-Authorization --------------------
    def test_407_proxy_authorization(self):
        # A raw UDP responder (no b2bua UAS) receives the UAC leg's
        # INVITE and replies 407 with a sip25519 Proxy-Authenticate.  The
        # UAC must retry with a Proxy-Authorization header (not
        # Authorization) -- the sip25519 path honours auth_hfname.
        raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw.bind(('127.0.0.1', 0))
        raw.settimeout(6.0)
        raw_port = raw.getsockname()[1]
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        server_pubkey = x25519_algs.derive_public_key(server_secret)
        b2b = self.env(mode=None, uac={
            'client_secret': client_secret,
            'server_pubkey': server_pubkey,
            'peer': '127.0.0.1',
            'username': 'alice',
        }, route_target='127.0.0.1:%d' % raw_port,
           observe_dst=False)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        # 1st INVITE (unauthenticated).
        d1, src = raw.recvfrom(65536)
        self.assertTrue(d1.startswith(b'INVITE '))
        # Build a 407 with a sip25519 Proxy-Authenticate (fresh nonce).
        registry = x25519_algs.make_registry()
        from sippy.Security.Sip25519.auth_flow import (
            Sip25519Authenticator, ReplayState, TransactionResultCache)
        from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
        from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry
        from sippy.SipHeader import SipHeader
        cpub = x25519_algs.derive_public_key(client_secret)
        store = PublicTrustStore()
        store.add(TrustEntry(E2E_REALM, 'alice', cpub, ALGO))
        authn = Sip25519Authenticator(E2E_REALM, server_secret, registry,
                                      store, NonceCodec(), LiveNonceTable(),
                                      ReplayState(),
                                      result_cache=TransactionResultCache())
        hdr, _tok = authn.build_challenge()
        # The challenge must be a Proxy-Authenticate (SipWWWAuthenticate
        # always emits 'WWW-Authenticate' on the wire regardless of the
        # header name).
        from sippy.SipProxyAuthenticate import SipProxyAuthenticate
        phdr = SipProxyAuthenticate(realm=hdr.realm, nonce=hdr.nonce,
                                    algorithm=hdr.algorithm)
        phdr.qop = list(hdr.qop)
        phdr.otherparams = list(hdr.otherparams)
        req1 = SipRequest(d1.decode('utf-8'))
        resp407 = req1.genResponse(407, 'Proxy Authentication Required')
        resp407.appendHeader(SipHeader(name='proxy-authenticate', body=phdr))
        raw.sendto(str(resp407).encode('utf-8'), src)
        # Drain until the retry INVITE arrives.
        d2 = None
        end = time.monotonic() + 6.0
        while time.monotonic() < end:
            raw.settimeout(max(0.05, end - time.monotonic()))
            try:
                d2, _a = raw.recvfrom(65536)
            except socket.timeout:
                break
            if d2.startswith(b'INVITE '):
                break
        self.assertIsNotNone(d2, 'no authenticated retry INVITE for 407')
        # The retry carries Proxy-Authorization, not a
        # standalone Authorization header.
        self.assertIn(b'Proxy-Authorization:', d2)
        self.assertIsNone(re.search(rb'^Authorization:', d2, re.M))
        # Full cryptographic check over the exact wire octets.
        req2 = SipRequest(d2.decode('utf-8'))
        authz = req2.getHFBody('proxy-authorization')
        self.assertEqual(authz.algorithm, ALGO)
        hdrs, body_octets = d2.split(b'\r\n\r\n', 1)
        m = re.search(rb'Content-Length: (\d+)', hdrs)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), len(body_octets))
        result = authn.verify({
            'authorization': authz,
            'method': 'INVITE',
            'request_uri': str(req2.getRURI()),
            'body_octets': body_octets,
            'request_bytes': d2,
            'transaction_id': '%s|%s|%s' % (
                req2.getHFBody('via').getBranch(),
                str(req2.getHFBody('call-id')),
                req2.getHFBody('cseq').getCSeqNum()),
        })
        self.assertEqual(result.kind, 'accept',
                         '407 retry must verify: %r' % result)
        raw.close()

    def test_proxy_conversion_x25519_absent_username(self):
        # The X25519 407 path
        # with NO username.  build_authorization_header returns a
        # CLEAN-WIRE (parsed=False) generic SipAuthorization for the
        # absent-username form; the 407 retry must still emit
        # Proxy-Authorization (not a standalone Authorization).
        # Driven through the real UA
        # genRequest path (b2bua + raw UDP responder), with full
        # cryptographic verification of the retry (no stubs).
        raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw.bind(('127.0.0.1', 0))
        raw.settimeout(6.0)
        raw_port = raw.getsockname()[1]
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        server_pubkey = x25519_algs.derive_public_key(server_secret)
        b2b = self.env(mode=None, uac={
            'client_secret': client_secret,
            'server_pubkey': server_pubkey,
            'peer': '127.0.0.1',
            'username': None,  # <-- absent username (clean-wire form)
        }, route_target='127.0.0.1:%d' % raw_port,
           observe_dst=False)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        d1, src = raw.recvfrom(65536)
        self.assertTrue(d1.startswith(b'INVITE '))
        registry = x25519_algs.make_registry()
        from sippy.Security.Sip25519.auth_flow import (
            Sip25519Authenticator, ReplayState, TransactionResultCache)
        from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
        from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry
        from sippy.SipHeader import SipHeader
        from sippy.SipProxyAuthenticate import SipProxyAuthenticate
        cpub = x25519_algs.derive_public_key(client_secret)
        store = PublicTrustStore()
        # Absent-username: the peer is identified by (realm, client-pubkey);
        # any named identity bound to the key works.
        store.add(TrustEntry(E2E_REALM, 'account1', cpub, ALGO))
        authn = Sip25519Authenticator(E2E_REALM, server_secret, registry,
                                      store, NonceCodec(), LiveNonceTable(),
                                      ReplayState(),
                                      result_cache=TransactionResultCache())
        hdr, _tok = authn.build_challenge()
        phdr = SipProxyAuthenticate(realm=hdr.realm, nonce=hdr.nonce,
                                    algorithm=hdr.algorithm)
        phdr.qop = list(hdr.qop)
        phdr.otherparams = list(hdr.otherparams)
        req1 = SipRequest(d1.decode('utf-8'))
        resp407 = req1.genResponse(407, 'Proxy Authentication Required')
        resp407.appendHeader(SipHeader(name='proxy-authenticate', body=phdr))
        raw.sendto(str(resp407).encode('utf-8'), src)
        d2 = None
        end = time.monotonic() + 6.0
        while time.monotonic() < end:
            raw.settimeout(max(0.05, end - time.monotonic()))
            try:
                d2, _a = raw.recvfrom(65536)
            except socket.timeout:
                break
            if d2.startswith(b'INVITE '):
                break
        self.assertIsNotNone(d2, 'no authenticated retry INVITE for 407')
        # The clean-wire absent-username header must be converted to
        # Proxy-Authorization on the wire (not a standalone Authorization).
        self.assertIn(b'Proxy-Authorization:', d2)
        self.assertIsNone(re.search(rb'^Authorization:', d2, re.M))
        # No spurious username token on the wire (draft 6 absent form).
        req2 = SipRequest(d2.decode('utf-8'))
        authz = req2.getHFBody('proxy-authorization')
        self.assertEqual(authz.algorithm, ALGO)
        self.assertIsNone(authz.username,
                          'absent-username form must carry no username: %r'
                          % (authz.username,))
        # Full cryptographic check over the exact wire octets.
        hdrs, body_octets = d2.split(b'\r\n\r\n', 1)
        m = re.search(rb'Content-Length: (\d+)', hdrs)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), len(body_octets))
        result = authn.verify({
            'authorization': authz,
            'method': 'INVITE',
            'request_uri': str(req2.getRURI()),
            'body_octets': body_octets,
            'request_bytes': d2,
            'transaction_id': '%s|%s|%s' % (
                req2.getHFBody('via').getBranch(),
                str(req2.getHFBody('call-id')),
                req2.getHFBody('cseq').getCSeqNum()),
        })
        self.assertEqual(result.kind, 'accept',
                         '407 retry (absent username) must verify: %r'
                         % result)
        raw.close()

    # -- 6. classic Digest UAC regression (unit) ---------------------------
    def test_classic_digest_uac_regression(self):
        cfg = MyConfigParser()
        cfg['_sip_tm'] = None
        cfg['_sip_logger'] = FakeLogger()
        cfg['_uaname'] = 'st3-classic'
        cfg['_pass_headers'] = ()
        ua = UA(cfg, username='u1', password='p1', nh_address=('127.0.0.1', 'udp'))
        # No sip25519 adapter -> classic path.
        self.assertIsNone(ua.sip25519_uac)
        # Minimal request context for genRequest.
        from sippy.SipURL import SipURL
        from sippy.SipTo import SipTo
        from sippy.SipFrom import SipFrom
        from sippy.SipContact import SipContact
        from sippy.SipAddress import SipAddress
        ua.rTarget = SipURL(url='sip:dst@127.0.0.1')
        ua.rUri = SipTo(address=SipAddress(url='sip:dst@127.0.0.1'))
        ua.lUri = SipFrom(address=SipAddress(url='sip:u1@127.0.0.1'))
        ua.lUri.genTag()
        ua.lContact = SipContact(address=SipAddress(url='sip:u1@127.0.0.1:5060'))
        ua.cId = 'st3-classic@127.0.0.1'
        ua.lCSeq = 1
        ua.lSDP = 'v=0\r\nm=audio 1 RTP/AVP 0\r\n'
        ua.routes = []
        # Build a classic (MD5) 401 challenge response.
        from sippy.SipResponse import SipResponse as SR
        chal = ('SIP/2.0 401 Unauthorized\r\n'
                'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z1\r\n'
                'From: <sip:u1@127.0.0.1>;tag=t1\r\n'
                'To: <sip:dst@127.0.0.1>;tag=t2\r\n'
                'Call-ID: %s\r\nCSeq: 1 INVITE\r\n'
                'WWW-Authenticate: Digest realm="127.0.0.1",nonce="n1",'
                'qop="auth",algorithm=MD5\r\n'
                'Content-Length: 0\r\n\r\n') % ua.cId
        resp = SR(chal)
        ua.reqs[1] = ua.genRequest('INVITE', ua.lSDP)
        # Capture the outgoing request instead of sending it.
        sent = []
        def fake_nt(req, **kwa):
            sent.append(req)
            class _T(object):
                pass
            return _T()
        ua.newTransaction = fake_nt
        ok = ua.processChallenge(resp, 1, 'www-authenticate',
                                 'authorization', None)
        self.assertTrue(ok)
        self.assertEqual(len(sent), 1)
        auth = sent[0].getHFBody('authorization')
        self.assertEqual(auth.algorithm, 'MD5')
        self.assertEqual(auth.username, 'u1')
        # Classic one-retry bound (unchanged): the retry consumes the
        # request (del self.reqs[cseq]), so a further 401 for the same
        # cseq cannot trigger another classic retry.
        self.assertNotIn(1, ua.reqs)

    # -- 6b. auth-int hash over the exact wire octets ----------
    def test_authint_hash_matches_wire_octets(self):
        # The transport serializes the body with
        # ``body.localStr(local_addr)``; a parsed SDP may rewrite
        # addresses (as SdpConnecton does in the rtp-proxy path) while
        # ``str(body)`` keeps the original.  The UAC must finalize the
        # body to the exact string that will be transmitted and hash
        # those octets: a full UAS verification over the wire bytes must
        # ACCEPT.
        from sippy.MsgBody import MsgBody
        from sippy.SipURL import SipURL
        from sippy.SipTo import SipTo
        from sippy.SipFrom import SipFrom
        from sippy.SipContact import SipContact
        from sippy.SipAddress import SipAddress
        from sippy.SipCallId import SipCallId
        from sippy.SipResponse import SipResponse as SR
        from sippy.Security.Sip25519.auth_flow import (
            Sip25519Authenticator, ReplayState, TransactionResultCache)
        from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
        from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry

        class _RewritingSdp(object):
            def __str__(self):
                return ('v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\n'
                        'm=audio 1 RTP/AVP 0\r\n')
            def localStr(self, local_addr=None):
                # The TM serializes with userv.getSIPaddr() =
                # ((host, port), transport).
                if local_addr is not None:
                    (host, _port), _t = local_addr
                else:
                    host = '203.0.113.7'
                return ('v=0\r\no=- 1 1 IN IP4 %s\r\nm=audio 1 RTP/AVP 0\r\n'
                        % host)
        body = MsgBody('v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\nm=audio 1 RTP/AVP 0\r\n')
        body.content = _RewritingSdp()
        body.parsed = True

        # A real TM so the wire-local-address resolution works (same
        # selection as SipTransactionManager.newTransaction).
        env = self.env(mode=None, observe_dst=False)
        registry = x25519_algs.make_registry()
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        pins = PeerPins()
        pins.add_pin('127.0.0.1', x25519_algs.derive_public_key(server_secret))
        adapter = Sip25519UACAdapter(registry, pins, client_secret,
                                     '127.0.0.1', username='alice')
        ua = UA(env.cfg, nh_address=('127.0.0.1', env.sip_port))
        ua.setSip25519(adapter)
        ua.rTarget = SipURL(url='sip:dst@127.0.0.1')
        ua.rUri = SipTo(address=SipAddress(url=SipURL(url='sip:dst@127.0.0.1')))
        ua.lUri = SipFrom(address=SipAddress(url=SipURL(url='sip:alice@127.0.0.1')))
        ua.lUri.genTag()
        ua.lContact = SipContact(address=SipAddress(url=SipURL(url='sip:alice@127.0.0.1:5060')))
        cId = SipCallId()
        ua.cId = cId
        ua.lCSeq = 1
        ua.lSDP = body
        ua.routes = []

        store = PublicTrustStore()
        store.add(TrustEntry(REALM, 'alice',
                             x25519_algs.derive_public_key(client_secret), ALGO))
        authn = Sip25519Authenticator(REALM, server_secret, registry, store,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache())
        hdr, _tok = authn.build_challenge()
        chal = ('SIP/2.0 401 Unauthorized\r\n'
                'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z1\r\n'
                'From: <sip:alice@127.0.0.1>;tag=t1\r\n'
                'To: <sip:dst@127.0.0.1>;tag=t2\r\n'
                'Call-ID: %s\r\nCSeq: 1 INVITE\r\n'
                'WWW-Authenticate: %s\r\n'
                'Content-Length: 0\r\n\r\n') % (ua.cId, str(hdr))
        resp = SR(chal)
        ua.reqs[1] = ua.genRequest('INVITE', ua.lSDP)
        sent = []
        def fake_nt(req, **kwa):
            sent.append(req)
            return None
        ua.newTransaction = fake_nt
        ok = ua.processChallenge(resp, 1, 'www-authenticate',
                                 'authorization', None)
        self.assertTrue(ok)
        self.assertEqual(len(sent), 1)
        req2 = sent[0]
        # Serialize exactly as the TM would (localStr with the local
        # address: ((host, port), transport)) and split headers / body.
        wire = req2.localStr((('127.0.0.1', env.sip_port), 'udp'), compact=False)
        wbytes = wire.encode('utf-8')
        hdrs, body_octets = wbytes.split(b'\r\n\r\n', 1)
        m = re.search(rb'Content-Length: (\d+)', hdrs)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), len(body_octets))
        # The body on the wire is the FINALIZED (rewritten) form, not
        # the original str() form.
        self.assertNotIn(b'203.0.113.7', body_octets)
        # Full UAS verification over the exact wire octets must ACCEPT:
        # the auth-int hash is over what was sent.
        authz = req2.getHFBody('authorization')
        self.assertEqual(authz.algorithm, ALGO)
        self.assertEqual(authz.qop, 'auth-int')
        result = authn.verify({
            'authorization': authz,
            'method': 'INVITE',
            'request_uri': str(ua.rTarget),
            'body_octets': body_octets,
            'request_bytes': wbytes,
            'transaction_id': '%s|%s|%s' % (
                req2.getHFBody('via').getBranch(),
                str(req2.getHFBody('call-id')),
                req2.getHFBody('cseq').getCSeqNum()),
        })
        self.assertEqual(result.kind, 'accept',
                         'auth-int over wire octets must verify: %r' % result)

    # -- 7. REGISTER retry through the same strategy (unit) ---------------
    def test_register_sip25519_bounded(self):
        from sippy.SipRegistrationAgent import SipRegistrationAgent
        from sippy.SipURL import SipURL
        # Build a REGISTER request + a sip25519 challenge response.
        aor = SipURL(url='sip:alice@127.0.0.1')
        agent = SipRegistrationAgent(
            MyConfigParser(), aor, 'sip:alice@127.0.0.1:5060',
            user=None, passw=None)
        # A challenge the adapter can answer (server key pinned).
        registry = x25519_algs.make_registry()
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        pins = PeerPins()
        pins.add_pin('127.0.0.1', x25519_algs.derive_public_key(server_secret))
        agent.sip25519_uac = Sip25519UACAdapter(
            registry, pins, client_secret, '127.0.0.1', username='alice')
        # Build a real challenge header via a Sip25519Authenticator.
        from sippy.Security.Sip25519.auth_flow import Sip25519Authenticator
        from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
        from sippy.Security.Sip25519.auth_flow import ReplayState, TransactionResultCache
        from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry
        store = PublicTrustStore()
        cpub = x25519_algs.derive_public_key(client_secret)
        store.add(TrustEntry(REALM, 'alice', cpub, ALGO))
        authn = Sip25519Authenticator(REALM, server_secret, registry, store,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache())
        hdr, _tok = authn.build_challenge()
        # Wrap it in a 401 REGISTER response.
        from sippy.SipResponse import SipResponse as SR
        chal = ('SIP/2.0 401 Unauthorized\r\n'
                'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z1\r\n'
                'From: <sip:alice@127.0.0.1>;tag=t1\r\n'
                'To: <sip:alice@127.0.0.1>;tag=t2\r\n'
                'Call-ID: reg@127.0.0.1\r\nCSeq: 1 REGISTER\r\n'
                'WWW-Authenticate: %s\r\n'
                'Content-Length: 0\r\n\r\n') % str(hdr)
        resp = SR(chal)
        sent = []
        agent.doregister = lambda: sent.append(1)
        agent.gotreply(resp)
        # The REGISTER was re-sent with a sip25519 Authorization (the
        # strategy was used) and the attempt was counted (bounded).
        self.assertEqual(len(sent), 1)
        self.assertEqual(agent.atries, 1)
        self.assertEqual(agent.rmsg.countHFs('authorization'), 1)
        ahf = agent.rmsg.getHFBody('authorization')
        self.assertEqual(ahf.algorithm, ALGO)


    # -- 7b. REGISTER: no sip25519 challenge -> fail, no downgrade
    def test_register_no_sip25519_challenge_no_downgrade(self):
        # When the route has a sip25519 credential and the server
        # challenges with ONLY a classic (MD5) challenge, the agent must
        # fail via rfail_cb -- it must NOT fall through to the classic
        # user/passw retry (a downgrade on a sip25519 route).
        from sippy.SipRegistrationAgent import SipRegistrationAgent
        from sippy.SipURL import SipURL
        from sippy.SipResponse import SipResponse as SR
        aor = SipURL(url='sip:alice@127.0.0.1')
        fails = []
        agent = SipRegistrationAgent(
            MyConfigParser(), aor, 'sip:alice@127.0.0.1:5060',
            user='alice', passw='pw',
            rfail_cb=lambda sl, arg: fails.append(sl))
        registry = x25519_algs.make_registry()
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        pins = PeerPins()
        pins.add_pin('127.0.0.1', x25519_algs.derive_public_key(server_secret))
        agent.sip25519_uac = Sip25519UACAdapter(
            registry, pins, client_secret, '127.0.0.1', username='alice')
        # A 401 advertising only a classic MD5 challenge.
        chal = ('SIP/2.0 401 Unauthorized\r\n'
                'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z1\r\n'
                'From: <sip:alice@127.0.0.1>;tag=t1\r\n'
                'To: <sip:alice@127.0.0.1>;tag=t2\r\n'
                'Call-ID: reg@127.0.0.1\r\nCSeq: 1 REGISTER\r\n'
                'WWW-Authenticate: Digest realm="127.0.0.1",nonce="n1",'
                'qop="auth",algorithm=MD5\r\n'
                'Content-Length: 0\r\n\r\n')
        resp = SR(chal)
        sent = []
        agent.doregister = lambda: sent.append(1)
        agent.gotreply(resp)
        # Failed via rfail_cb; no re-sent REGISTER, no classic
        # Authorization on the request.
        self.assertEqual(len(fails), 1)
        self.assertEqual(len(sent), 0)
        self.assertEqual(agent.rmsg.countHFs('authorization'), 0)

    # -- 7c. REGISTER: untrusted server key -> fail, no downgrade
    def test_register_untrusted_key_no_downgrade(self):
        # A 401 with a sip25519 challenge whose server key is not pinned
        # for the peer: the adapter aborts (DowngradeAbortError); the
        # agent must fail via rfail_cb, never downgrade to classic.
        from sippy.SipRegistrationAgent import SipRegistrationAgent
        from sippy.SipURL import SipURL
        from sippy.SipResponse import SipResponse as SR
        from sippy.Security.Sip25519.auth_flow import (
            Sip25519Authenticator, ReplayState, TransactionResultCache)
        from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
        from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry
        aor = SipURL(url='sip:alice@127.0.0.1')
        fails = []
        agent = SipRegistrationAgent(
            MyConfigParser(), aor, 'sip:alice@127.0.0.1:5060',
            user='alice', passw='pw',
            rfail_cb=lambda sl, arg: fails.append(sl))
        registry = x25519_algs.make_registry()
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        # Pin a DIFFERENT key for the peer: the challenge key is
        # untrusted.
        pins = PeerPins()
        pins.add_pin('127.0.0.1',
                     x25519_algs.derive_public_key(os.urandom(32)))
        agent.sip25519_uac = Sip25519UACAdapter(
            registry, pins, client_secret, '127.0.0.1', username='alice')
        store = PublicTrustStore()
        store.add(TrustEntry(REALM, 'alice',
                             x25519_algs.derive_public_key(client_secret), ALGO))
        authn = Sip25519Authenticator(REALM, server_secret, registry, store,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache())
        hdr, _tok = authn.build_challenge()
        chal = ('SIP/2.0 401 Unauthorized\r\n'
                'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z1\r\n'
                'From: <sip:alice@127.0.0.1>;tag=t1\r\n'
                'To: <sip:alice@127.0.0.1>;tag=t2\r\n'
                'Call-ID: reg@127.0.0.1\r\nCSeq: 1 REGISTER\r\n'
                'WWW-Authenticate: %s\r\n'
                'Content-Length: 0\r\n\r\n') % str(hdr)
        resp = SR(chal)
        sent = []
        agent.doregister = lambda: sent.append(1)
        agent.gotreply(resp)
        self.assertEqual(len(fails), 1)
        self.assertEqual(len(sent), 0)
        self.assertEqual(agent.rmsg.countHFs('authorization'), 0)


if __name__ == '__main__':
    unittest.main()
