#
# R25519-SCHNORR-SHA256 UAC E4 state machine -- REAL UDP.
#
#   INVITE leg:  full b2bua UAC (sippy/UA.py processChallenge /
#               _processR25519Challenge) -> accepted R25519 b2bua UAS
#               (sippy/b2bua.py _sip25519_e4 + full verify).  The UAC
#               proactively sends the initial INVITE with the E4
#               prechallenge Authorization (algorithm + client-challenge
#               ONLY), REMEMBERS the client-challenge bytes, verifies the
#               server proof against them BEFORE any client secret
#               operation, then answers with the full proof; the UAS
#               ACCEPTs and forwards the call.
#   REGISTER leg: production IoTUAS init path (IoTUAS.__init__ ->
#               SipRegistrationAgent -> real UDP) -> an R responder that
#               200s ONLY after the full R25519 verifier ACCEPTs.
#
# Covers (acceptance):
#   - proactive E4 prechallenge: exact initial wire params (algorithm +
#     client-challenge only; NO realm/uri/username/nonce/response/qop)
#   - remembered client-challenge binding (client-challenge NEVER echoed)
#   - server proof verified before any client secret operation (spy on
#     the actual secret entry points in the real UAC path)
#   - INVITE 401 E2E success (call forwarded)
#   - REGISTER 401 E2E success through the production IoTUAS init path
#   - REGISTER 407 -> Proxy-Authorization
#   - require_server_proof: missing proof ABORTS, no secret op
#   - wrong server pin ABORTS (zero client proof ops, no classic fallback,
#     no retry)
#   - unbound server proof ABORTS (proof bound to a different
#     client-challenge than the UAC sent; zero client proof ops)
#   - continuous 401 bounded to the finite R25519 transaction count, then
#     ABORT (no unbounded challenge cycling)
#   - 407->401 COMPOUND (proxy + server) E2E on BOTH legs (real UDP,
#     exact transaction count; the final request carries BOTH full
#     credentials with the surviving scope re-presented at incremented
#     nc, per RFC 3261 / the accepted UAS replay policy)
#   - flaky rechallenge recovery: a single transient full-auth failure
#     (the UAS _fail shape: 401 fresh nonce, no proof) does
#     not kill the leg -- require_server_proof=true recovers via the
#     bounded fresh-E4 prechallenge round-trip; =false re-answers
#     directly with a fresh credential
#   - invalid/misbound server proof ABORTS with ZERO client secret ops
#     (all five secret entry points spied): corrupt proof, wrong
#     remembered challenge, method/URI/qop-list/realm misbound
#   - qop=auth-int over a NON-ASCII exact-forwarded body ACCEPTed, and
#     BOTH username forms on the wire (present / properly absent)
#   - the documented [sip25519] UAC snippet loads through the actual
#     file path (MyConfigParser.read -> sip25519_uac_config); invalid
#     require_server_proof fails closed, missing defaults to False
#   - file-based MyConfigParser.read + R+X rejection + zero-scalar
#     clientkey rejection (secret-free errors)
#   - X25519/classic regression (existing suites run separately)
#
import base64
import hashlib
import os
import random
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from tests.sip25519_test_support import (
    skipUnlessRistretto, require_ristretto)

require_ristretto()

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..'))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
if os.path.join(REPO, 'apps', 'iot') not in sys.path:
    sys.path.insert(0, os.path.join(REPO, 'apps', 'iot'))

import importlib.util
_RTPSYNTH_INSTALLED = importlib.util.find_spec('rtpsynth') is not None
if not _RTPSYNTH_INSTALLED:
    _pkg = types.ModuleType('rtpsynth')
    _mod = types.ModuleType('rtpsynth.RtpSynth')
    class _RtpSynth(object):
        def __init__(self, *a, **k):
            pass
    _mod.RtpSynth = _RtpSynth
    _pkg.RtpSynth = _mod
    sys.modules['rtpsynth'] = _pkg
    sys.modules['rtpsynth.RtpSynth'] = _mod

from sippy.Core.EventDispatcher import ED2
from sippy.MyConfigParser import MyConfigParser
from sippy.SipTransactionManager import SipTransactionManager
from sippy.b2bua import CallMap, B2BRoute
from sippy.SipRequest import SipRequest
from sippy.SipProxyAuthenticate import SipProxyAuthenticate
from sippy.SipExpires import SipExpires
from sippy.SipHeader import SipHeader
from sippy.MsgBody import MsgBody
from sippy.CCEvents import CCEventUpdate
from sippy.Security.Sip25519.config import (
    sip25519_uac_config, Sip25519ConfigError)
from sippy.Security.Sip25519.auth_flow import (
    Sip25519UACAdapter, DowngradeAbortError, AuthFlowError)
from sippy.Security.Sip25519 import ristretto_schnorr as R
from sippy.Security.Sip25519.ristretto_schnorr import R25519Error
from sippy.Security.Sip25519.trust import (
    PublicTrustStore, TrustEntry, PeerPins, keyid_of)
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.auth_flow import (
    ReplayState, TransactionResultCache, Sip25519Authenticator)

from tests.test_sip25519_uas import (
    make_invite, recv_response, free_port, FakeLogger, _StubRadius)
from tests.test_sip25519_uac import _ED2Runner

try:
    from IoTUAS import IoTUAS
    from pel_collect import load_sip25519_config
finally:
    if not _RTPSYNTH_INSTALLED:
        sys.modules.pop('rtpsynth', None)
        sys.modules.pop('rtpsynth.RtpSynth', None)

R_ALGO = R.ALGORITHM
REALM = '127.0.0.1'
L = 2**252 + 27742317777372353535851937790883648493


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def r_scalar(rng):
    """A canonical nonzero little-endian Ristretto scalar (32 octets)."""
    while True:
        s = int.from_bytes(rng.randbytes(64), 'little') % L
        if s:
            return s.to_bytes(32, 'little')


class _ED2RunnerShared(object):
    """Shared ED2 loop (reuses the module helper's singleton)."""
    @staticmethod
    def start():
        _ED2Runner.start()
    @staticmethod
    def stop():
        _ED2Runner.stop()


def make_r_keyfiles(tmpdir, entries, server_secret, realm=REALM):
    """R25519 trust keyfile (public) + serverkey (0600 private scalar).
    entries: list of (identity, pubkey) pairs."""
    kf = os.path.join(tmpdir, 'rtrust.key')
    with open(kf, 'w') as f:
        for identity, pubkey in entries:
            f.write('keyid=%s algo=%s pubkey=%s identity=%s\n' % (
                keyid_of(pubkey), R_ALGO, b64url(pubkey), identity))
    sk = os.path.join(tmpdir, 'rserver.key')
    with open(sk, 'wb') as f:
        f.write(server_secret)
    os.chmod(sk, 0o600)
    return kf, sk


def make_r_clientkey(tmpdir, client_secret):
    ck = os.path.join(tmpdir, 'rclient.key')
    with open(ck, 'wb') as f:
        f.write(client_secret)
    os.chmod(ck, 0o600)
    return ck


def make_r_peerkeyfile(tmpdir, peer, pubkeys):
    """Peer pin file: one line per pinned pubkey for ``peer``.
    ``pubkeys`` is a sequence of pinned public keys."""
    pk = os.path.join(tmpdir, 'rpeers.keys')
    with open(pk, 'w') as f:
        for pub in pubkeys:
            f.write('peer=%s keyid=%s pubkey=%s\n' % (
                peer, keyid_of(pub), b64url(pub)))
    os.chmod(pk, 0o600)
    return pk


class _RecordingLogger(object):
    def __init__(self):
        self.text = []
    def write(self, *a, **k):
        for x in a:
            if isinstance(x, str):
                self.text.append(x)
            elif isinstance(x, bytes):
                self.text.append(x.decode('utf-8', 'replace'))


def wait_for(pred, timeout=8.0, interval=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(interval)
    return False


def _spy_all_r_secret_ops():
    """Track SIP signing and its secret-bearing py-eddsa calls."""
    calls = []
    ops = ('derive_public_key', 'make_uac_proof',
           'schnorr_public_key', 'schnorr_prove')
    origs = {}
    for op in ops:
        orig = getattr(R, op)

        def spy(*a, _op=op, _orig=orig, **k):
            calls.append(_op)
            return _orig(*a, **k)
        setattr(R, op, spy)
        origs[op] = orig

    def restore():
        for op, orig in origs.items():
            setattr(R, op, orig)
    return calls, restore


# ---------------------------------------------------------------------------
# R25519 b2bua UAS (the "remote": issues the E4 challenge, ACCEPTs, and
# forwards the accepted call to its dst socket).
# ---------------------------------------------------------------------------
class RRemote(object):
    def __init__(self, realm=REALM, client2_secret=None, client2_pubkey=None):
        rng = random.Random()
        self.client_secret = r_scalar(rng)
        self.server_secret = r_scalar(rng)
        self.client_pubkey = R.derive_public_key(self.client_secret)
        self.server_pubkey = R.derive_public_key(self.server_secret)
        self.sip_port = free_port()
        self.dst_port = free_port()
        self.tmpdir = tempfile.mkdtemp(prefix='st3-r-remote-')
        entries = [('alice', self.client_pubkey)]
        if client2_secret is not None and client2_pubkey is not None:
            entries.append(('account2', client2_pubkey))
        self.keyfile, self.serverkey = make_r_keyfiles(
            self.tmpdir, entries, self.server_secret, realm)
        self.realm = realm
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(('127.0.0.1', 0))
        self.client_port = self.client_sock.getsockname()[1]
        self.dst_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dst_sock.bind(('127.0.0.1', self.dst_port))
        self.dst_sock.settimeout(6.0)

        self.cfg = MyConfigParser()
        self.cfg['auth_enable'] = True
        self.cfg['digest_auth'] = True
        self.cfg['acct_enable'] = False
        self.cfg['start_acct_enable'] = False
        self.cfg['keepalive_ans'] = 300
        self.cfg['keepalive_orig'] = 300
        self.cfg['_uaname'] = 'st3-r-remote'
        self.cfg['_pass_headers'] = ()
        self.cfg['_sip_address'] = '127.0.0.1'
        self.cfg['_sip_port'] = self.sip_port
        self.cfg['_sip_logger'] = FakeLogger()
        self.cfg['_radius_client'] = _StubRadius()
        self.cfg['_static_routes'] = {
            '': B2BRoute('dst@127.0.0.1:%d' % self.dst_port)}
        self.cfg.add_section('sip25519')
        self.cfg.set('sip25519', 'realm', realm)
        self.cfg.set('sip25519', 'mode', 'local')
        self.cfg.set('sip25519', 'algos', R_ALGO)
        self.cfg.set('sip25519', 'keyfile', self.keyfile)
        self.cfg.set('sip25519', 'serverkey', self.serverkey)
        self.tm = SipTransactionManager(self.cfg)
        self.cfg['_sip_tm'] = self.tm
        self.callmap = CallMap(self.cfg)
        self.cfg['_cmap'] = self.callmap
        self.tm.req_cb = self.callmap.recvRequest
        self._sent = 0

    def send_invite(self, auth=None, body=b'', branch=None, cseq=1, uri=None):
        self._sent += 1
        branch = branch or ('z9hG4bKst3r-%d' % self._sent)
        uri = uri or ('sip:dst@%s' % self.realm)
        msg = make_invite(uri, 'st3r-call-%d@127.0.0.1' % self._sent,
                          branch, cseq, self.client_port, auth=auth,
                          body=body)
        self.client_sock.sendto(msg, ('127.0.0.1', self.sip_port))
        return uri, branch

    def wait_outgoing_invite(self, timeout=6.0):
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
        except Exception:
            pass
        for s in (self.client_sock, self.dst_sock):
            try:
                s.close()
            except Exception:
                pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# R25519 b2bua UAC (the "b2b": pass-through UAS + R25519 UAC credential;
# the outbound INVITE leg runs the real UA.py E4 state machine).
# ---------------------------------------------------------------------------
class RB2b(object):
    def __init__(self, target_sip_port, client_secret, server_pubkey,
                 username=None, require_server_proof=True,
                 extra_peer_pubkeys=(), outbound_proxy=None):
        self.sip_port = free_port()
        self.tmpdir = tempfile.mkdtemp(prefix='st3-r-b2b-')
        self.clientkey = make_r_clientkey(self.tmpdir, client_secret)
        # ``server_pubkey`` + ``extra_peer_pubkeys`` are all pinned under
        # the SAME next-hop peer (127.0.0.1): a compound (proxy +
        # server) deployment has two challengers on one next hop.
        self.peerkeyfile = make_r_peerkeyfile(
            self.tmpdir, '127.0.0.1',
            (server_pubkey,) + tuple(extra_peer_pubkeys))
        self.username = username
        self.require_server_proof = require_server_proof
        self.outbound_proxy = outbound_proxy

        self.cfg = MyConfigParser()
        self.cfg['auth_enable'] = False
        self.cfg['digest_auth'] = False
        self.cfg['acct_enable'] = False
        self.cfg['start_acct_enable'] = False
        self.cfg['keepalive_ans'] = 300
        self.cfg['keepalive_orig'] = 300
        self.cfg['_uaname'] = 'st3-r-b2b'
        self.cfg['_pass_headers'] = ()
        self.cfg['_sip_address'] = '127.0.0.1'
        self.cfg['_sip_port'] = self.sip_port
        self.cfg['_sip_logger'] = FakeLogger()
        self.cfg['_radius_client'] = _StubRadius()
        rstr = 'dst@127.0.0.1:%d' % target_sip_port
        if outbound_proxy is not None:
            # The route's outbound-proxy parameter (the ``op=``
            # route param) makes b2bua set uaO.outbound_proxy, so the
            # O-leg prechallenge goes out as Proxy-Authorization.
            rstr += ';op=%s:%d' % outbound_proxy
        route = B2BRoute(rstr)
        route.pass_auth = False
        self.cfg['_static_routes'] = {'': route}
        self.cfg.add_section('sip25519')
        self.cfg.set('sip25519', 'clientkey', self.clientkey)
        self.cfg.set('sip25519', 'peerkeyfile', self.peerkeyfile)
        self.cfg.set('sip25519', 'algos', R_ALGO)
        if username:
            self.cfg.set('sip25519', 'username', username)
        self.cfg.set('sip25519', 'require_server_proof',
                     'true' if require_server_proof else 'false')
        self.tm = SipTransactionManager(self.cfg)
        self.cfg['_sip_tm'] = self.tm
        self.callmap = CallMap(self.cfg)
        self.cfg['_cmap'] = self.callmap
        self.tm.req_cb = self.callmap.recvRequest
        self._sent = 0
        # Caller socket for driving the inbound INVITE toward this b2b.
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(('127.0.0.1', 0))
        self.client_port = self.client_sock.getsockname()[1]

    def send_invite(self, body=b'', branch=None, cseq=1, uri=None):
        self._sent += 1
        branch = branch or ('z9hG4bKst3rb-%d' % self._sent)
        uri = uri or ('sip:dst@%s' % REALM)
        msg = make_invite(uri, 'st3rb-call-%d@127.0.0.1' % self._sent,
                          branch, cseq, self.client_port, body=body)
        self.client_sock.sendto(msg, ('127.0.0.1', self.sip_port))
        return uri, branch

    def _a_leg(self, n):
        """(call_id, branch, cseq, from_tag) of the n-th A-leg INVITE."""
        return ('st3rb-call-%d@127.0.0.1' % n, 'z9hG4bKst3rb-%d' % n,
                n, 'ftag1')

    def send_cancel(self, n=1):
        """Send a CANCEL on the A-leg (the caller cancels), matching the
        n-th INVITE's branch.  Drives the real b2bua disconnect cascade
        (A-leg CANCEL -> O-leg CANCEL) on the ED2 thread."""
        call_id, branch, cseq, ftag = self._a_leg(n)
        msg = (
            'CANCEL sip:dst@%s SIP/2.0\r\n'
            'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s\r\n'
            'Max-Forwards: 70\r\n'
            'From: <sip:alice@127.0.0.1>;tag=%s\r\n'
            'To: <sip:dst@%s>\r\n'
            'Call-ID: %s\r\n'
            'CSeq: %d CANCEL\r\n'
            '\r\n' % (REALM, self.client_port, branch, ftag, REALM,
                      call_id, cseq))
        self.client_sock.sendto(msg.encode('utf-8'),
                                ('127.0.0.1', self.sip_port))

    def send_ack(self, to_tag, n=1):
        """Confirm the initial A-leg 2xx before sending in-dialog requests."""
        call_id, _branch, cseq, ftag = self._a_leg(n)
        msg = (
            'ACK sip:dst@%s SIP/2.0\r\n'
            'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKst3rb-%d-ack\r\n'
            'Max-Forwards: 70\r\n'
            'From: <sip:alice@127.0.0.1>;tag=%s\r\n'
            'To: <sip:dst@%s>;tag=%s\r\n'
            'Call-ID: %s\r\n'
            'CSeq: %d ACK\r\n'
            'Content-Length: 0\r\n\r\n' % (
                REALM, self.client_port, n, ftag, REALM, to_tag,
                call_id, cseq))
        self.client_sock.sendto(msg.encode('utf-8'),
                                ('127.0.0.1', self.sip_port))

    def send_reinvite(self, n=1, to_tag=None, body=b'', cseq=None):
        """Send a re-INVITE on the A-leg (hold/resume/re-SDP) matching the
        n-th INVITE's Call-ID.  ``to_tag`` is the To tag from the A-leg
        200 (required to address the established dialog)."""
        call_id, branch, _cseq, ftag = self._a_leg(n)
        cseq = cseq if cseq is not None else _cseq + 1
        to = '<sip:dst@%s>' % REALM
        if to_tag is not None:
            to = '%s;tag=%s' % (to, to_tag)
        new_branch = 'z9hG4bKst3rb-%d-re%d' % (n, cseq)
        hdrs = [
            'INVITE sip:dst@%s SIP/2.0' % REALM,
            'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s' % (self.client_port,
                                                          new_branch),
            'Max-Forwards: 70',
            'From: <sip:alice@127.0.0.1>;tag=%s' % ftag,
            'To: %s' % to,
            'Call-ID: %s' % call_id,
            'CSeq: %d INVITE' % cseq,
            'Contact: <sip:alice@127.0.0.1:%d>' % self.client_port,
        ]
        if body != b'':
            hdrs.append('Content-Type: application/sdp')
            hdrs.append('Content-Length: %d' % len(body))
        msg = '\r\n'.join(hdrs) + '\r\n\r\n'
        self.client_sock.sendto(msg.encode('utf-8') + body,
                                ('127.0.0.1', self.sip_port))
        return new_branch

    def read_to_tag(self, timeout=5.0):
        """Read the client_sock until the A-leg 200 arrives; return its To
        tag (needed to address the established dialog on a re-INVITE)."""
        end = time.monotonic() + timeout
        self.client_sock.settimeout(max(0.05, end - time.monotonic()))
        tag = None
        while time.monotonic() < end:
            try:
                data, _a = self.client_sock.recvfrom(65536)
            except socket.timeout:
                break
            text = data.decode('utf-8', 'backslashreplace')
            if text.startswith('SIP/2.0 200'):
                for line in text.split('\r\n'):
                    if line.lower().startswith('to:'):
                        m = re.search(r'tag=([^;>\s]+)', line)
                        if m:
                            tag = m.group(1)
                break
        self.client_sock.settimeout(None)
        return tag

    @property
    def uaO(self):
        """The originate UA (the E4 UAC state machine) for the outbound
        leg, once a call has been originated (or None)."""
        for cc in list(self.callmap.ccmap):
            if cc.uaO is not None:
                return cc.uaO
        return None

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
            self.tm.l4r.shutdown()
        except Exception:
            pass
        try:
            self.client_sock.close()
        except Exception:
            pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# R25519 REGISTER responder (real UDP): 200 ONLY after the full R25519
# verifier ACCEPTs the exact wire octets.
# ---------------------------------------------------------------------------
class RRegisterServer(object):
    def __init__(self, realm, server_secret, client_pubkey, identity,
                 mode='401', always_challenge=False, require_proof=True,
                 unbound_cc=None, hold_challenge=False, expires=300):
        self.realm = realm
        self.expires = expires
        store = PublicTrustStore()
        store.add(TrustEntry(realm, identity, client_pubkey, R_ALGO))
        self.authn = Sip25519Authenticator(
            realm, server_secret, R.make_r25519_registry(), store,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=R_ALGO)
        self.mode = mode
        self.always_challenge = always_challenge
        self.require_proof = require_proof
        # When set, the server proof is bound to THIS fixed client-challenge
        # instead of the one carried by the request -- producing an
        # UNBOUND proof (the UAC's remembered client-challenge will not
        # match).  Used by the unbound-proof abort test.
        self.unbound_cc = unbound_cc
        # When True, the first minted challenge is HELD (built but
        # not sent) so a test can install its spies AFTER the server's
        # proof minting (the server fixture is precomputed before the
        # client auth window) and then release() it into the client window.
        self.hold_challenge = hold_challenge
        self.held_resp = None
        self.held_addr = None
        self.challenge_held = False
        self.skt = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.skt.bind(('127.0.0.1', 0))
        self.port = self.skt.getsockname()[1]
        self.count = 0
        self.prechallenge_count = 0
        self.accepted = None
        self.accepted_hf = None
        # Track every accept (multiple registration cycles) and the
        # client-challenge bytes of every E4 prechallenge (to verify a
        # fresh cc per cycle).
        self.accepted_count = 0
        self.prechallenge_ccs = []
        self._running = True
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def release_challenge(self):
        """Send the held challenge into the (spied) client auth
        window.  No-op when nothing is held."""
        if self.held_resp is not None and self.held_addr is not None:
            self.skt.sendto(self.held_resp, self.held_addr)
            self.held_resp = None
            self.held_addr = None

    def _is_prechallenge(self, auth):
        if auth.algorithm != R_ALGO:
            return False
        if auth.nonce is not None:
            return False
        if auth.response is not None:
            return False
        op = {}
        for name, value in (auth.otherparams or []):
            op[str(name).lower()] = value
        return 'client-challenge' in op

    @staticmethod
    def _prechallenge_cc(auth):
        """The decoded client-challenge bytes from a prechallenge
        Authorization (the ONLY binding input the server proof is bound
        to); None when absent."""
        for name, value in (auth.otherparams or []):
            if str(name).lower() == 'client-challenge':
                v = value.strip('"')
                try:
                    return base64.urlsafe_b64decode(
                        v + '=' * (-len(v) % 4))
                except Exception:
                    return None
        return None

    def _loop(self):
        while self._running:
            self.skt.settimeout(0.2)
            try:
                data, addr = self.skt.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                if not self._running:
                    return
                raise
            if not data.startswith(b'REGISTER '):
                continue
            self.count += 1
            req = SipRequest(data.decode('utf-8'))
            pa = (req.getHFBody('proxy-authorization')
                  if req.countHFs('proxy-authorization') > 0 else None)
            au = (req.getHFBody('authorization')
                  if req.countHFs('authorization') > 0 else None)
            # Prefer a FULL (non-prechallenge) credential over a
            # prechallenge: a prechallenge Authorization (client-challenge)
            # carried alongside a full Proxy-Authorization is for the
            # (server) next hop, not this endpoint -- a well-behaved
            # endpoint ignores it and verifies the full credential.
            def _is_full(h):
                return (h is not None
                        and h.nonce is not None
                        and h.response is not None)
            if pa is not None and _is_full(pa):
                hf = 'proxy-authorization'
                auth = pa
            elif au is not None and _is_full(au):
                hf = 'authorization'
                auth = au
            elif au is not None:
                hf = 'authorization'
                auth = au
            elif pa is not None:
                hf = 'proxy-authorization'
                auth = pa
            else:
                auth = None
            if auth is None or self.always_challenge:
                # No prechallenge yet (bare REGISTER): challenge.  A
                # server that requires the proof attaches one bound to
                # the request line even for the unsigned form (the UAC
                # then performs the discovery prechallenge round).
                self._send_challenge(req, addr, auth, attach_proof=True)
                continue
            if self._is_prechallenge(auth):
                # E4 prechallenge solicitation: answer with the R25519
                # challenge.  When the server requires the proof, bind a
                # server-proof to the actual request line + the
                # client-challenge; otherwise (require_proof=False) the
                # challenge carries NO server-response (the Q8
                # missing-proof abort test).
                self.prechallenge_count += 1
                self.prechallenge_ccs.append(self._prechallenge_cc(auth))
                self._send_challenge(
                    req, addr, auth,
                    attach_proof=self.require_proof)
                continue
            # Full authorization: verify over the exact wire octets.
            hdrs, body = data.split(b'\r\n\r\n', 1)
            result = self.authn.verify({
                'authorization': auth,
                'method': 'REGISTER',
                'request_uri': str(req.getRURI()),
                'body_octets': body,
                'request_bytes': data,
                'transaction_id': '%s|%s|%s' % (
                    req.getHFBody('via').getBranch(),
                    str(req.getHFBody('call-id')),
                    req.getHFBody('cseq').getCSeqNum()),
            })
            if result.kind == 'accept':
                resp = req.genResponse(200, 'OK')
                resp.appendHeader(SipHeader(
                    name='expires',
                    body=SipExpires(body=str(self.expires))))
                self.skt.sendto(str(resp).encode('utf-8'), addr)
                self.accepted = data
                self.accepted_hf = hf
                self.accepted_count += 1
                # Do NOT self-stop here -- a registration agent
                # renews (a new E4 cycle per expires), so the server must
                # keep running to accept multiple cycles.  Shutdown is the
                # test's responsibility (stop() in the cleanups).
            else:
                self.skt.sendto(
                    str(req.genResponse(403, 'Auth Failed')).encode('utf-8'),
                    addr)

    def _send_challenge(self, req, addr, auth, attach_proof):
        # When the proof is required, bind it to the prechallenge's
        # client-challenge (the only binding input; never echoed).  When
        # absent (require_proof=False or no prechallenge), the challenge
        # carries no server-response.
        cc = None
        if attach_proof and auth is not None and self._is_prechallenge(auth):
            if self.unbound_cc is not None:
                cc = self.unbound_cc
            else:
                cc = self._prechallenge_cc(auth)
        hdr, _tok = self.authn.build_challenge(
            'REGISTER', str(req.getRURI()), cc)
        if self.mode == '407':
            resp = req.genResponse(407, 'Proxy Authentication Required')
            phdr = SipProxyAuthenticate(realm=hdr.realm, nonce=hdr.nonce,
                                        algorithm=hdr.algorithm)
            phdr.qop = list(hdr.qop)
            phdr.otherparams = list(hdr.otherparams)
            resp.appendHeader(SipHeader(name='proxy-authenticate',
                                        body=phdr))
        else:
            resp = req.genResponse(401, 'Unauthorized')
            resp.appendHeader(SipHeader(name='www-authenticate', body=hdr))
        raw = str(resp).encode('utf-8')
        if self.hold_challenge and self.held_resp is None:
            # Precompute the server fixture (proof minted) but do
            # not send it yet; release_challenge() sends it into the
            # spied client auth window.
            self.held_resp = raw
            self.held_addr = addr
            self.challenge_held = True
            return
        self.skt.sendto(raw, addr)

    def stop(self):
        self._running = False
        self._t.join(2.0)
        try:
            self.skt.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# One UDP endpoint that is BOTH the proxy (407 /
# Proxy-Authenticate) and the server (401 / WWW-Authenticate) as seen by
# the UAC.  It 200s ONLY when a valid Proxy-Authorization AND a valid
# Authorization are both present and ACCEPTed by their respective full
# R25519 verifiers (real verification over the exact wire octets, per-
# scope nonces -- no test-only bypass).
# ---------------------------------------------------------------------------
class RDualResponder(object):
    """Compound (proxy + server) R25519 challenger.

    ``flaky``: the FIRST full server-auth attempt is re-challenged
    (401, fresh nonce, no server proof, as in the UAS ``_fail`` path);
    subsequent valid attempts are accepted.
    ``serveronly``: the proxy scope is pre-satisfied (the endpoint 401s
    only) -- used by the flaky scenarios.

    ``count``: requests received; ``codes``: the response code sequence
    (``'407'`` / ``'401'`` / ``'401-flaky'`` / ``'200'``); ``accepted``:
    the exact bytes of the final (200'd) request.
    """

    def __init__(self, method, client_pubkey, identity, proxy_secret,
                 server_secret, flaky=False, serveronly=False):
        self.method = method
        self.flaky = flaky
        self.serveronly = serveronly
        self.proxy_pubkey = R.derive_public_key(proxy_secret)
        self.server_pubkey = R.derive_public_key(server_secret)
        ps = PublicTrustStore()
        ps.add(TrustEntry('proxy-realm', identity, client_pubkey, R_ALGO))
        ss = PublicTrustStore()
        ss.add(TrustEntry(REALM, identity, client_pubkey, R_ALGO))
        self.proxy_authn = Sip25519Authenticator(
            'proxy-realm', proxy_secret, R.make_r25519_registry(), ps,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=R_ALGO)
        self.server_authn = Sip25519Authenticator(
            REALM, server_secret, R.make_r25519_registry(), ss,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=R_ALGO)
        self.skt = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.skt.bind(('127.0.0.1', 0))
        self.port = self.skt.getsockname()[1]
        self.count = 0
        self.prechallenge_count = 0
        self.codes = []
        self.full_tries = 0
        self.accepted = None
        # Every received request, raw bytes (for wire-level
        # assertions on the FIRST request, e.g. the outbound_proxy
        # prechallenge header name).
        self.requests = []
        self._running = True
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    @staticmethod
    def _is_full(h):
        return (h is not None
                and h.algorithm == R_ALGO
                and h.nonce is not None
                and h.response is not None)

    @staticmethod
    def _is_pre(h):
        if h is None or h.algorithm != R_ALGO:
            return False
        if h.nonce is not None:
            return False
        if h.response is not None:
            return False
        return any(str(n).lower() == 'client-challenge'
                   for n, _v in (h.otherparams or []))

    @staticmethod
    def _cc_bytes(h):
        for name, value in (h.otherparams or []):
            if str(name).lower() == 'client-challenge':
                v = value.strip('"')
                try:
                    return base64.urlsafe_b64decode(
                        v + '=' * (-len(v) % 4))
                except Exception:
                    return None
        return None

    def _verify_full(self, authn, req, data, body, auth):
        return authn.verify({
            'authorization': auth,
            'method': self.method,
            'request_uri': str(req.getRURI()),
            'body_octets': body,
            'request_bytes': data,
            'transaction_id': '%s|%s|%s' % (
                req.getHFBody('via').getBranch(),
                str(req.getHFBody('call-id')),
                req.getHFBody('cseq').getCSeqNum()),
        })

    def _challenge(self, req, addr, code, authn, cc):
        hdr, _tok = authn.build_challenge(self.method, str(req.getRURI()),
                                          cc)
        if code == 407:
            resp = req.genResponse(407, 'Proxy Authentication Required')
            ph = SipProxyAuthenticate(realm=hdr.realm, nonce=hdr.nonce,
                                      algorithm=hdr.algorithm)
            ph.qop = list(hdr.qop)
            ph.otherparams = list(hdr.otherparams)
            resp.appendHeader(SipHeader(name='proxy-authenticate',
                                        body=ph))
        else:
            resp = req.genResponse(401, 'Unauthorized')
            resp.appendHeader(SipHeader(name='www-authenticate', body=hdr))
        self.skt.sendto(str(resp).encode('utf-8'), addr)

    def _loop(self):
        while self._running:
            self.skt.settimeout(0.2)
            try:
                data, addr = self.skt.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                if not self._running:
                    return
                raise
            if not data.startswith(self.method.encode('ascii') + b' '):
                continue
            self.count += 1
            self.requests.append(data)
            req = SipRequest(data.decode('utf-8'))
            body = (data.split(b'\r\n\r\n', 1)[1]
                    if b'\r\n\r\n' in data else b'')
            pa = (req.getHFBody('proxy-authorization')
                  if req.countHFs('proxy-authorization') > 0 else None)
            au = (req.getHFBody('authorization')
                  if req.countHFs('authorization') > 0 else None)
            if (pa is not None and self._is_pre(pa)) or \
               (au is not None and self._is_pre(au)):
                self.prechallenge_count += 1
            proxy_ok = server_ok = False
            if self._is_full(pa):
                proxy_ok = (self._verify_full(
                    self.proxy_authn, req, data, body, pa).kind == 'accept')
            if self._is_full(au):
                self.full_tries += 1
                if self.flaky and self.full_tries == 1:
                    # The UAS _fail rechallenge shape:
                    # fresh nonce, NO server proof.
                    self._challenge(req, addr, 401, self.server_authn,
                                    None)
                    self.codes.append('401-flaky')
                    continue
                server_ok = (self._verify_full(
                    self.server_authn, req, data, body, au).kind == 'accept')
            cc = None
            for h in (pa, au):
                if self._is_pre(h):
                    cc = self._cc_bytes(h)
            if self.serveronly:
                proxy_ok = True
            if not proxy_ok:
                self._challenge(req, addr, 407, self.proxy_authn, cc)
                self.codes.append('407')
            elif not server_ok:
                self._challenge(req, addr, 401, self.server_authn, cc)
                self.codes.append('401')
            else:
                resp = req.genResponse(200, 'OK')
                if self.method == 'REGISTER':
                    resp.appendHeader(SipHeader(
                        name='expires', body=SipExpires(body='300')))
                self.skt.sendto(str(resp).encode('utf-8'), addr)
                self.accepted = data
                self.codes.append('200')
                self._running = False

    def stop(self):
        self._running = False
        self._t.join(2.0)
        try:
            self.skt.close()
        except OSError:
            pass


class RControlledUAS(object):
    """Controllable R25519 INVITE UAS for the lifecycle slice.

    Records every request (INVITE/CANCEL/ACK/BYE) with (branch, cseqnum)
    and gives the test EXPLICIT control over challenge timing and
    multiplicity so the UAC (RB2b) E4 state machine can be exercised on
    the real gen path:
      - hold_first=True: withhold the first 401 until release_challenge()
      - duplicate_401=True: emit the first 401 TWICE back-to-back (same
        branch + CSeq -- a retransmitted duplicate challenge)
    Full-auth INVITEs are verified by the real R25519 verifier and 200'd
    on accept.  ``full_count`` is the number of full-auth INVITEs seen.
    """

    def __init__(self, client_pubkey, identity, server_secret, realm=REALM):
        self.realm = realm
        store = PublicTrustStore()
        store.add(TrustEntry(realm, identity, client_pubkey, R_ALGO))
        self.authn = Sip25519Authenticator(
            realm, server_secret, R.make_r25519_registry(), store,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=R_ALGO)
        self.skt = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.skt.bind(('127.0.0.1', 0))
        self.port = self.skt.getsockname()[1]
        self.invites = []        # (branch, cseqnum, is_pre, is_full)
        self.cancel_count = 0
        self.ack_count = 0
        self.bye_count = 0
        self.full_count = 0
        self.accepted = None
        self.accepted_count = 0
        # control
        self.hold_first = False
        self.duplicate_401 = False
        self._held = None        # (req, addr, cc) of the withheld 401
        self._200_count = 0
        self._running = True
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    @staticmethod
    def _is_full(h):
        return (h is not None
                and h.algorithm == R_ALGO
                and h.nonce is not None
                and h.response is not None)

    @staticmethod
    def _is_pre(h):
        if h is None or h.algorithm != R_ALGO:
            return False
        if h.nonce is not None:
            return False
        if h.response is not None:
            return False
        return any(str(n).lower() == 'client-challenge'
                   for n, _v in (h.otherparams or []))

    @staticmethod
    def _cc_bytes(h):
        for name, value in (h.otherparams or []):
            if str(name).lower() == 'client-challenge':
                v = value.strip('"')
                try:
                    return base64.urlsafe_b64decode(
                        v + '=' * (-len(v) % 4))
                except Exception:
                    return None
        return None

    def _send_401(self, req, addr, cc):
        hdr, _tok = self.authn.build_challenge('INVITE', str(req.getRURI()), cc)
        resp = req.genResponse(401, 'Unauthorized')
        resp.appendHeader(SipHeader(name='www-authenticate', body=hdr))
        raw = str(resp).encode('utf-8')
        self.skt.sendto(raw, addr)
        return raw

    def _resp_200(self, req):
        # A UAS 200 OK must carry a To tag (generated by the UAS); a
        # tag-less 200 makes the UAC disconnect the leg.
        resp = req.genResponse(200, 'OK')
        resp.getHFBody('to').setTag('st3ctrl-%d' % self._200_count)
        self._200_count += 1
        return resp

    def _loop(self):
        while self._running:
            self.skt.settimeout(0.1)
            try:
                data, addr = self.skt.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                if not self._running:
                    return
                raise
            text = data.decode('utf-8', 'backslashreplace')
            m = re.match(r'^(\S+) ', text)
            method = m.group(1) if m else ''
            if method == 'CANCEL':
                self.cancel_count += 1
                req = SipRequest(text)
                self.skt.sendto(str(self._resp_200(req)).encode('utf-8'), addr)
                continue
            if method == 'ACK':
                self.ack_count += 1
                continue
            if method == 'BYE':
                self.bye_count += 1
                req = SipRequest(text)
                self.skt.sendto(str(self._resp_200(req)).encode('utf-8'), addr)
                continue
            if method != 'INVITE':
                continue
            req = SipRequest(text)
            branch = req.getHFBody('via').getBranch()
            cseqnum = req.getHFBody('cseq').getCSeqNum()
            body = (data.split(b'\r\n\r\n', 1)[1] if b'\r\n\r\n' in data else b'')
            au = (req.getHFBody('authorization')
                  if req.countHFs('authorization') > 0 else None)
            is_pre = self._is_pre(au)
            is_full = self._is_full(au)
            self.invites.append((branch, cseqnum, is_pre, is_full))
            if is_full:
                self.full_count += 1
                result = self.authn.verify({
                    'authorization': au, 'method': 'INVITE',
                    'request_uri': str(req.getRURI()),
                    'body_octets': body, 'request_bytes': data,
                    'transaction_id': '%s|%s|%s' % (
                        branch, str(req.getHFBody('call-id')), cseqnum),
                })
                if result.kind == 'accept':
                    self.accepted = data
                    self.accepted_count += 1
                    self.skt.sendto(
                        str(self._resp_200(req)).encode('utf-8'), addr)
                    continue
                # full auth rejected: 401 (bounded rechallenge).
                self._send_401(req, addr, None)
                continue
            # prechallenge / bare INVITE: challenge (401), possibly held
            # or duplicated.
            cc = self._cc_bytes(au) if is_pre else None
            if self.hold_first and self._held is None:
                self._held = (req, addr, cc)
                continue
            self._send_401(req, addr, cc)
            if self.duplicate_401:
                # A retransmitted duplicate: same branch + CSeq, same
                # challenge bytes.
                self._send_401(req, addr, cc)

    def release_challenge(self):
        if self._held is not None:
            req, addr, cc = self._held
            self._held = None
            self._send_401(req, addr, cc)

    def stop(self):
        self._running = False
        self._t.join(2.0)
        try:
            self.skt.close()
        except OSError:
            pass


def _find_hf(data, name):
    for line in data.split(b'\r\n'):
        if line.startswith(name):
            return line
    return None


def _safe_close(sock):
    try:
        sock.close()
    except Exception:
        pass


class _Base(unittest.TestCase):
    def setUp(self):
        _ED2RunnerShared.start()
        self.cleanups = []
        self.envs = []
    def tearDown(self):
        for e in self.envs:
            try:
                e.cleanup()
            except Exception:
                pass
        for c in self.cleanups:
            try:
                c()
            except Exception:
                pass
        _ED2RunnerShared.stop()


# ===========================================================================
# INVITE leg: full b2bua UAC -> accepted R25519 b2bua UAS (real UDP).
# ===========================================================================
@skipUnlessRistretto
class TestInviteE4(_Base):
    def test_invite_401_e2e_success(self):
        # UAC proactively sends the prechallenge; the R UAS challenges
        # with a bound server proof; the UAC verifies it before any
        # client secret operation and answers; the UAS ACCEPTs and
        # forwards the call to its dst socket.
        remote = RRemote()
        self.envs.append(remote)
        b2b = RB2b(remote.sip_port, remote.client_secret,
                   remote.server_pubkey, username='alice',
                   require_server_proof=True)
        self.envs.append(b2b)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        out = remote.wait_outgoing_invite(timeout=8.0)
        self.assertIsNotNone(
            out, 'the R UAC E4 leg was not accepted and forwarded')
        # The forwarded INVITE carries the real R25519 Authorization
        # (client-pubkey + base64url 64-octet response).
        req = SipRequest(out.decode('utf-8'))
        self.assertEqual(req.countHFs('authorization'), 1)
        auth = req.getHFBody('authorization')
        self.assertEqual(auth.algorithm, R_ALGO)
        self.assertEqual(auth.username, 'alice')
        op = {}
        for name, value in (auth.otherparams or []):
            op[str(name).lower()] = value
        self.assertIn('client-pubkey', op)
        resp = auth.response
        raw = base64.urlsafe_b64decode(resp + '=' * (-len(resp) % 4))
        self.assertEqual(len(raw), 64, 'R25519 response must be 64 octets')
        # The exact body octets survived the leg.
        self.assertIn(body, out)

    def test_prechallenge_wire_shape(self):
        # The FIRST INVITE from the R UAC carries ONLY algorithm +
        # client-challenge (no realm/uri/username/nonce/response/qop).
        # Capture it by pointing the b2b UAC at a bare capture socket
        # (no auth UAS) so the prechallenge is observed on the wire.
        cap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cap.bind(('127.0.0.1', 0))
        cap_port = cap.getsockname()[1]
        cap.settimeout(4.0)
        self.cleanups.append(lambda: _safe_close(cap))
        rng = random.Random()
        client_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(r_scalar(rng))
        b2b = RB2b(cap_port, client_secret, server_pubkey, username='alice',
                   require_server_proof=True)
        self.envs.append(b2b)
        b2b.send_invite(body=b'v=0\r\n')
        data = None
        try:
            data, _a = cap.recvfrom(65536)
        except socket.timeout:
            pass
        self.assertIsNotNone(data, 'no INVITE observed')
        # Parse the Authorization from the first INVITE.
        req = SipRequest(data.decode('utf-8'))
        self.assertEqual(req.countHFs('authorization'), 1)
        auth = req.getHFBody('authorization')
        self.assertEqual(auth.algorithm, R_ALGO)
        # Exactly one extension parameter: client-challenge.
        ext_names = [str(n).lower() for n, _v in (auth.otherparams or [])]
        self.assertEqual(ext_names, ['client-challenge'],
                         'prechallenge must carry ONLY client-challenge: %r'
                         % ext_names)
        # No standard auth fields.
        for f in ('realm', 'uri', 'username', 'nonce', 'response',
                  'qop', 'cnonce', 'nc'):
            self.assertIsNone(getattr(auth, f),
                              'prechallenge must not carry %s' % f)
        # client-challenge is 16..64 unpadded b64url octets.
        cc = auth.otherparams[0][1].strip('"')
        raw = base64.urlsafe_b64decode(cc + '=' * (-len(cc) % 4))
        self.assertTrue(16 <= len(raw) <= 64,
                        'client-challenge length %d out of 16..64' % len(raw))
        # The UAC REMEMBERED these exact bytes (the only binding input).
        ua = b2b.uaO
        self.assertIsNotNone(ua, 'no originate UA found')
        cseq = req.getHFBody('cseq').getCSeqNum()
        remembered = ua.sip25519_uac.get_challenge(cseq)
        self.assertIsNotNone(remembered,
                             'UAC did not remember the prechallenge bytes')
        self.assertEqual(bytes(remembered), raw,
                         'remembered client-challenge != wire bytes')

    def test_invite_407_then_401_compound(self):
        # A proxy (407) AND a server (401) both demand
        # R25519 authentication on the same leg: the UAC must complete
        # the compound flow -- proxy credential first, then the server
        # challenge answered while RE-PRESENTING the proxy credential
        # (nc incremented per the UAS replay policy), so the final
        # request carries BOTH full credentials (RFC 3261).  Real UDP,
        # exact transaction count.
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        proxy_secret = r_scalar(rng)
        proxy_pubkey = R.derive_public_key(proxy_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RDualResponder('INVITE', client_pubkey, 'alice',
                             proxy_secret, server_secret)
        self.cleanups.append(srv.stop)
        b2b = RB2b(srv.port, client_secret, proxy_pubkey, username='alice',
                   require_server_proof=True,
                   extra_peer_pubkeys=(server_pubkey,))
        self.envs.append(b2b)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'INVITE 407->401 compound flow did not 200')
        # Exact transaction count: (1) prechallenge, (2) full
        # Proxy-Authorization, (3) full Proxy-Authorization (nc++) +
        # full Authorization.
        self.assertEqual(srv.count, 3,
                         'expected exactly 3 INVITEs, got %d (%r)'
                         % (srv.count, srv.codes))
        self.assertEqual(srv.codes, ['407', '401', '200'],
                         'unexpected challenge sequence: %r' % srv.codes)
        # The final (accepted) request carries BOTH full credentials.
        req = SipRequest(srv.accepted.decode('utf-8'))
        for hname in ('proxy-authorization', 'authorization'):
            self.assertEqual(req.countHFs(hname), 1, 'no %s' % hname)
            h = req.getHFBody(hname)
            self.assertEqual(h.algorithm, R_ALGO)
            self.assertIsNotNone(h.nonce, 'no nonce on %s' % hname)
            self.assertIsNotNone(h.response, 'no response on %s' % hname)
        # The leg stayed within the bounded transaction budget.
        from sippy.Security.Sip25519.auth_flow import R25519_MAX_TX
        ua = b2b.uaO
        self.assertIsNotNone(ua, 'no originate UA found')
        self.assertLessEqual(ua._r25519['tx'], R25519_MAX_TX,
                             'transaction budget exceeded: %d'
                             % ua._r25519['tx'])

    def test_invite_407_then_401_compound_absent_username(self):
        # The SAME compound proxy(407)+server(401)
        # flow as test_invite_407_then_401_compound, but with NO username
        # (the clean-wire / absent-username credential form).  The
        # re-presented surviving Proxy-Authorization was previously
        # emitted under its generic canonical name ('Authorization')
        # because the cself-wrap was gated on a parsed ``nonce`` attribute
        # that a clean-wire (parsed=False) header does not expose; the
        # proxy therefore never received its Proxy-Authorization and
        # re-challenged (5 transactions instead of 3).  as_proxy_auth now
        # re-wraps the clean-wire header from its exact wire bytes.
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        proxy_secret = r_scalar(rng)
        proxy_pubkey = R.derive_public_key(proxy_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RDualResponder('INVITE', client_pubkey, 'alice',
                             proxy_secret, server_secret)
        self.cleanups.append(srv.stop)
        b2b = RB2b(srv.port, client_secret, proxy_pubkey, username=None,
                   require_server_proof=True,
                   extra_peer_pubkeys=(server_pubkey,))
        self.envs.append(b2b)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'INVITE 407->401 compound (absent username) '
                             'did not 200')
        # Exactly 3 transactions -- the recovery loop (which the bug
        # caused) would be 5.
        self.assertEqual(srv.count, 3,
                         'expected exactly 3 INVITEs, got %d (%r)'
                         % (srv.count, srv.codes))
        self.assertEqual(srv.codes, ['407', '401', '200'],
                         'unexpected challenge sequence: %r'
                         % (srv.codes,))
        # The final request carries BOTH full credentials, each under the
        # CORRECT header name (the bug emitted the proxy credential as a
        # second 'Authorization').
        req = SipRequest(srv.accepted.decode('utf-8'))
        for hname in ('proxy-authorization', 'authorization'):
            self.assertEqual(req.countHFs(hname), 1, 'no %s' % hname)
            h = req.getHFBody(hname)
            self.assertEqual(h.algorithm, R_ALGO)
            self.assertIsNotNone(h.nonce, 'no nonce on %s' % hname)
            self.assertIsNotNone(h.response, 'no response on %s' % hname)
        # No spurious second Authorization.
        self.assertEqual(req.countHFs('authorization'), 1,
                         'absent-username proxy credential mis-addressed as '
                         'Authorization')

    def test_outbound_proxy_setup_r25519(self):
        # A REAL configured route WITH
        # ``outbound_proxy`` completes call setup.  The O-leg proactive
        # prechallenge must go out as a well-formed Proxy-Authorization
        # (algorithm + client-challenge ONLY -- no nonce/response, no
        # None-valued parameters, no crash from clean-wire wrapping),
        # and the proxy 407 -> server 401 route completes in exactly 3
        # transactions.
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        proxy_secret = r_scalar(rng)
        proxy_pubkey = R.derive_public_key(proxy_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RDualResponder('INVITE', client_pubkey, 'alice',
                             proxy_secret, server_secret)
        self.cleanups.append(srv.stop)
        # route: dst@<responder>;op=<responder> -> uaO.outbound_proxy is
        # set by b2bua, so the O-leg targets the proxy and the prechallenge
        # is emitted as Proxy-Authorization.
        b2b = RB2b(srv.port, client_secret, proxy_pubkey, username='alice',
                   require_server_proof=True,
                   extra_peer_pubkeys=(server_pubkey,),
                   outbound_proxy=('127.0.0.1', srv.port))
        self.envs.append(b2b)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'outbound_proxy setup did not 200')
        self.assertEqual(srv.count, 3,
                         'expected exactly 3 INVITEs, got %d (%r)'
                         % (srv.count, srv.codes))
        self.assertEqual(srv.codes, ['407', '401', '200'],
                         'unexpected challenge sequence: %r'
                         % (srv.codes,))
        # FIRST request on the wire: a well-formed Proxy-Authorization
        # prechallenge (algorithm + client-challenge only).
        self.assertGreaterEqual(len(srv.requests), 1)
        first = SipRequest(srv.requests[0].decode('utf-8'))
        self.assertEqual(first.countHFs('proxy-authorization'), 1,
                         'prechallenge must go out as Proxy-Authorization')
        self.assertEqual(first.countHFs('authorization'), 0,
                         'no Authorization on the outbound_proxy prechallenge')
        pre = first.getHFBody('proxy-authorization')
        self.assertEqual(pre.algorithm, R_ALGO)
        self.assertIsNone(pre.nonce)
        self.assertIsNone(pre.response)
        # Exactly the client-challenge parameter; no None/empty values.
        otherparams = pre.otherparams or []
        self.assertEqual([str(n).lower() for n, _v in otherparams],
                         ['client-challenge'])
        for _n, v in otherparams:
            self.assertNotIn(str(v), ('None', '', 'none'))
        # The final request carries both full credentials under the
        # correct header names.
        req = SipRequest(srv.accepted.decode('utf-8'))
        for hname in ('proxy-authorization', 'authorization'):
            self.assertEqual(req.countHFs(hname), 1, 'no %s' % hname)
            h = req.getHFBody(hname)
            self.assertEqual(h.algorithm, R_ALGO)
            self.assertIsNotNone(h.nonce, 'no nonce on %s' % hname)
            self.assertIsNotNone(h.response, 'no response on %s' % hname)

    def test_invite_flaky_rechallenge_recovery(self):
        # The server's full-auth verification fails
        # once (the UAS rechallenge shape: 401, fresh
        # nonce, NO server proof).  A single transient failure must not
        # kill the leg.  require_server_proof=true: the proofless
        # rechallenge triggers the bounded fresh-E4 recovery (one
        # prechallenge round-trip, no client secret operation), then
        # the fresh bound proof is accepted.
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        proxy_secret = r_scalar(rng)
        proxy_pubkey = R.derive_public_key(proxy_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RDualResponder('INVITE', client_pubkey, 'alice',
                             proxy_secret, server_secret, flaky=True,
                             serveronly=True)
        self.cleanups.append(srv.stop)
        b2b = RB2b(srv.port, client_secret, proxy_pubkey, username='alice',
                   require_server_proof=True,
                   extra_peer_pubkeys=(server_pubkey,))
        self.envs.append(b2b)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'flaky rechallenge did not recover to 200')
        # prechallenge -> full auth -> 401-flaky (no proof) -> recovery
        # prechallenge -> fresh 401 (proof) -> full auth -> 200.
        self.assertEqual(srv.codes, ['401', '401-flaky', '401', '200'],
                         'unexpected sequence: %r' % srv.codes)
        self.assertEqual(srv.count, 4,
                         'expected exactly 4 INVITEs, got %d' % srv.count)
        req = SipRequest(srv.accepted.decode('utf-8'))
        au = req.getHFBody('authorization')
        self.assertEqual(au.algorithm, R_ALGO)
        self.assertIsNotNone(au.response)
        from sippy.Security.Sip25519.auth_flow import R25519_MAX_TX
        ua = b2b.uaO
        self.assertIsNotNone(ua, 'no originate UA found')
        self.assertLessEqual(ua._r25519['tx'], R25519_MAX_TX)

    def test_invite_flaky_rechallenge_recovery_proof_optional(self):
        # With require_server_proof=false the
        # proofless rechallenge is answered DIRECTLY with a fresh full
        # credential for the new nonce (no recovery round-trip).
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        proxy_secret = r_scalar(rng)
        proxy_pubkey = R.derive_public_key(proxy_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RDualResponder('INVITE', client_pubkey, 'alice',
                             proxy_secret, server_secret, flaky=True,
                             serveronly=True)
        self.cleanups.append(srv.stop)
        b2b = RB2b(srv.port, client_secret, proxy_pubkey, username='alice',
                   require_server_proof=False,
                   extra_peer_pubkeys=(server_pubkey,))
        self.envs.append(b2b)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'flaky rechallenge (proof optional) did not 200')
        # prechallenge -> full auth -> 401-flaky (no proof, optional) ->
        # fresh full auth -> 200.
        self.assertEqual(srv.codes, ['401', '401-flaky', '200'],
                         'unexpected sequence: %r' % srv.codes)
        self.assertEqual(srv.count, 3,
                         'expected exactly 3 INVITEs, got %d' % srv.count)
        req = SipRequest(srv.accepted.decode('utf-8'))
        au = req.getHFBody('authorization')
        self.assertEqual(au.algorithm, R_ALGO)
        self.assertIsNotNone(au.response)
        from sippy.Security.Sip25519.auth_flow import R25519_MAX_TX
        ua = b2b.uaO
        self.assertIsNotNone(ua, 'no originate UA found')
        self.assertLessEqual(ua._r25519['tx'], R25519_MAX_TX)

    def test_wire_authint_non_ascii_and_username_modes(self):
        # Real-UDP INVITE, the accepted R UAS
        # full verifier ACCEPTs (call forwarded) in BOTH username forms
        # and for qop=auth-int over a NON-ASCII body whose exact octets
        # must survive the leg (the auth-int hash binds to the exact
        # transmitted body octets).
        # (a) username PRESENT + auth-int + non-ASCII body.
        remote = RRemote()
        self.envs.append(remote)
        b2b = RB2b(remote.sip_port, remote.client_secret,
                   remote.server_pubkey, username='alice',
                   require_server_proof=True)
        self.envs.append(b2b)
        # Non-ASCII (UTF-8) SDP body: 'caf\u00e9' + CJK; the EXACT wire
        # octets must be hashed (qop=auth-int) and forwarded.
        body = (b'v=0\r\no=- 1 1 IN IP4 127.0.0.1 caf\xc3\xa9 '
                b'\xe4\xb8\xad\r\nm=audio 1 RTP/AVP 0\r\n')
        b2b.send_invite(body=body)
        out = remote.wait_outgoing_invite(timeout=8.0)
        self.assertIsNotNone(
            out, 'auth-int / non-ASCII INVITE was not ACCEPTed')
        req = SipRequest(out.decode('utf-8'))
        auth = req.getHFBody('authorization')
        self.assertEqual(auth.algorithm, R_ALGO)
        qop = auth.qop
        qops = [qop] if isinstance(qop, str) else list(qop)
        self.assertEqual(qops, ['auth-int'],
                         'body present: qop must be auth-int, got %r'
                         % qops)
        self.assertEqual(auth.username, 'alice')
        # The exact non-ASCII body octets survived the leg (and were the
        # hash input: the verifier ACCEPTed over them).
        self.assertIn(body, out,
                      'the exact non-ASCII body octets were not forwarded')

        # (b) username ABSENT: the wire form carries NO username
        # parameter (draft 6: absent == zero-length; no spurious
        # token); the UAS identifies the peer by (realm, client-pubkey)
        # and still ACCEPTs.
        remote2 = RRemote()
        self.envs.append(remote2)
        b2b2 = RB2b(remote2.sip_port, remote2.client_secret,
                    remote2.server_pubkey, username=None,
                    require_server_proof=True)
        self.envs.append(b2b2)
        body2 = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b2.send_invite(body=body2)
        out2 = remote2.wait_outgoing_invite(timeout=8.0)
        self.assertIsNotNone(
            out2, 'absent-username INVITE was not ACCEPTed')
        req2 = SipRequest(out2.decode('utf-8'))
        auth2 = req2.getHFBody('authorization')
        self.assertEqual(auth2.algorithm, R_ALGO)
        self.assertIsNone(
            auth2.username,
            'wire must not carry a spurious username token: %r'
            % str(auth2))
        self.assertNotIn('username', str(auth2).lower(),
                         'username parameter present on the wire')
        self.assertIn(body2, out2)


    def test_cancel_during_delayed_challenge_no_retry(self):
        # The server DELAYS the 401 (holds it; sends no
        # provisional, so the O-leg INVITE tx stays in TRYING); the caller
        # cancels the call (a real CANCEL on the wire) BEFORE the 401/proof
        # arrives.  The late 401 must NOT trigger a new re-authentication
        # INVITE: the O-leg is already Cancelling/Disconnected/Dead when the
        # 401 is processed, so the state gate in recvResponse blocks it.
        # (Per RFC3261 the O-leg CANCEL itself is deferred while the tx is in
        # TRYING with no provisional reply -- that is correct SIP and is not
        # asserted here.)
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RControlledUAS(client_pubkey, 'alice', server_secret)
        srv.hold_first = True
        self.cleanups.append(srv.stop)
        b2b = RB2b(srv.port, client_secret, server_pubkey, username='alice',
                   require_server_proof=True)
        self.envs.append(b2b)
        self._b2b = b2b
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        # Wait for the O-leg to send the E4 prechallenge (server holds the
        # 401, so the O-leg stays in the in-flight Trying state).
        got_pre = wait_for(
            lambda: len(srv.invites) >= 1 and srv.invites[0][2] is True, 8.0)
        self.assertTrue(got_pre, 'no E4 prechallenge INVITE in flight')
        ua = b2b.uaO
        self.assertIsNotNone(ua, 'no originate UA')
        tx_pre = ua._r25519['tx']
        self.assertEqual(tx_pre, 1, 'expected tx=1 after prechallenge')
        self.assertTrue(ua._r25519['prech_sent'],
                        'prechallenge flag should be set')
        # Cancel the call: the CALLER sends a real CANCEL on the A-leg; the
        # b2bua forwards the disconnect to the O-leg (ED2 thread, real UDP).
        b2b.send_cancel()
        # The A-leg is cancelled (487 to the INVITE, 200 to the CANCEL).
        got_487 = wait_for(
            lambda: 'SIP/2.0 487' in self._drain_a_leg(), 8.0)
        self.assertTrue(got_487, 'no 487 on the A-leg after CANCEL')
        # Deterministic barrier: the O-leg must actually have transitioned
        # out of the in-flight Trying state (Cancelling/Disconnected/Dead)
        # BEFORE we release the late 401, so the gate is exercised on the
        # right state (no race).
        left_trying = wait_for(
            lambda: ua.state is not None
            and ua.state.sname != 'Trying(UAC)', 8.0)
        self.assertTrue(left_trying,
                        'O-leg did not leave the Trying state after cancel: %r'
                        % (ua.state.sname if ua.state else None,))
        # The remembered E4 state is cleared after the cancel.
        self.assertEqual(ua._r25519['tx'], 0,
                         'E4 tx budget not reset after cancel')
        self.assertFalse(ua._r25519['prech_sent'],
                         'prechallenge flag not reset after cancel')
        self.assertEqual(ua._r25519_prech_cseqs, {},
                         'prechallenge CSeq map not cleared after cancel')
        # Now release the DELAYED 401 (arrives AFTER the CANCEL / cancel
        # state transition).
        srv.release_challenge()
        # Give the UAC a chance to (incorrectly) react to the late 401.
        time.sleep(0.8)
        # ZERO new INVITE transactions after the cancel: only the one
        # prechallenge INVITE was ever sent (a same-branch transport
        # retransmit is not a new retry; no full-auth retry either).
        self.assertEqual(len(srv.invites), 1,
                         'a NEW INVITE was sent after the CANCEL: %r'
                         % (srv.invites,))
        self.assertEqual(srv.full_count, 0,
                         'a full-auth retry was sent after CANCEL')

    def _drain_a_leg(self):
        """Read (and buffer) any A-leg datagrams; return their text so the
        487/200 assertions can inspect the wire without losing data."""
        b2b = self._b2b
        out = []
        b2b.client_sock.settimeout(0.05)
        while True:
            try:
                data, _a = b2b.client_sock.recvfrom(65536)
                out.append(data.decode('utf-8', 'backslashreplace'))
            except socket.timeout:
                break
        return ''.join(out)

    def test_duplicate_challenge_idempotent(self):
        # The server emits the 401 TWICE back-to-back
        # (same branch + CSeq -- a retransmitted duplicate challenge).
        # The UAC must answer with exactly ONE full-auth retry (stable
        # remembered client-challenge, no second retry, no extra effect).
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RControlledUAS(client_pubkey, 'alice', server_secret)
        srv.duplicate_401 = True
        self.cleanups.append(srv.stop)
        b2b = RB2b(srv.port, client_secret, server_pubkey, username='alice',
                   require_server_proof=True)
        self.envs.append(b2b)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        got = wait_for(lambda: srv.accepted_count >= 1, 8.0)
        self.assertTrue(got, 'duplicate-challenge flow did not reach 200: %r'
                        % (srv.invites,))
        # Exactly ONE full-auth retry (the duplicate 401 caused no second).
        self.assertEqual(srv.full_count, 1,
                         'duplicate 401 caused a second full-auth retry: %r'
                         % (srv.invites,))
        # prechallenge + one full auth = exactly two INVITEs.
        self.assertEqual(len(srv.invites), 2,
                         'unexpected INVITE count: %r' % (srv.invites,))
        # A stable single prechallenge (the remembered client-challenge
        # was not regenerated by the duplicate challenge).
        self.assertEqual(sum(1 for _b, _c, p, _f in srv.invites if p), 1,
                         'more than one prechallenge was sent: %r'
                         % (srv.invites,))
        # The leg is bounded.
        ua = b2b.uaO
        self.assertIsNotNone(ua, 'no originate UA')
        from sippy.Security.Sip25519.auth_flow import R25519_MAX_TX
        self.assertLessEqual(ua._r25519['tx'], R25519_MAX_TX)

    def test_reinvite_does_not_consume_initial_e4_budget(self):
        # An ESTABLISHED leg.  A re-INVITE (the real
        # hold/resume/re-SDP gen path, CCEventUpdate on the connected O-leg)
        # must NOT send a fresh prechallenge and must NOT increment the
        # initial tx budget.  A subsequent legitimate challenge is answered
        # with a bounded full auth that does not cross the leg.
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RControlledUAS(client_pubkey, 'alice', server_secret)
        self.cleanups.append(srv.stop)
        b2b = RB2b(srv.port, client_secret, server_pubkey, username='alice',
                   require_server_proof=True)
        self.envs.append(b2b)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        b2b.send_invite(body=body)
        # Establish the leg: prechallenge -> 401 -> full auth -> 200.
        got = wait_for(lambda: srv.accepted_count >= 1, 8.0)
        self.assertTrue(got, 'initial leg was not established: %r'
                        % (srv.invites,))
        ua = b2b.uaO
        self.assertIsNotNone(ua, 'no originate UA')
        tx0 = ua._r25519['tx']
        self.assertTrue(ua._r25519['prech_sent'],
                        'prechallenge flag should be set after establishment')
        # Fire the re-INVITE through the REAL b2bua path: the caller sends
        # an A-leg re-INVITE (hold/resume/re-SDP); the b2bua forwards it to
        # the O-leg, which genRequest's a re-INVITE (ED2 thread, real UDP).
        to_tag = b2b.read_to_tag()
        self.assertIsNotNone(
            to_tag, 'no A-leg 200 To tag (dialog not established)')
        b2b.send_ack(to_tag)
        self.assertTrue(wait_for(lambda: any(
            isinstance(cc.uaA.state, cc.uaA.UaStateConnected)
            for cc in list(b2b.callmap.ccmap))),
            'A-leg did not connect after ACK')
        new_sdp = b'v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\nm=audio 2 RTP/AVP 0\r\n'
        b2b.send_reinvite(to_tag=to_tag, body=new_sdp)
        # Wait for the re-INVITE leg to resolve: the server accepts the
        # re-INVITE's (bounded) full auth.
        got_re = wait_for(lambda: srv.accepted_count >= 2, 10.0)
        self.assertTrue(got_re, 're-INVITE leg did not resolve: %r'
                        % (srv.invites,))
        # The re-INVITE itself (the request after the initial full auth)
        # is a PLAIN re-INVITE: it carries NO fresh proactive prechallenge
        # and NO full auth -- so it did not consume the initial E4
        # prechallenge budget.
        reinvite = None
        for inv in srv.invites[2:]:
            if not inv[2] and not inv[3]:
                reinvite = inv
                break
        self.assertIsNotNone(
            reinvite, 'no bare re-INVITE observed: %r' % (srv.invites,))
        self.assertFalse(
            reinvite[2], 're-INVITE carried a fresh proactive prechallenge')
        self.assertFalse(reinvite[3], 're-INVITE carried a full auth')
        # The re-INVITE did NOT re-arm the proactive prechallenge.
        self.assertTrue(ua._r25519['prech_sent'],
                        're-INVITE re-armed the prechallenge flag')
        # The subsequent legitimate auth (the server challenges the bare
        # re-INVITE; the UAC answers with a bounded credential) is bounded
        # and does not cross the leg.
        self.assertEqual(srv.full_count, 2,
                         'expected exactly 2 full auths (initial + re-INVITE):'
                         ' %r' % (srv.invites,))
        from sippy.Security.Sip25519.auth_flow import R25519_MAX_TX
        self.assertLessEqual(ua._r25519['tx'], R25519_MAX_TX,
                             're-INVITE auth exceeded the E4 tx budget')


# ===========================================================================
# REGISTER leg: production IoTUAS init -> R responder (real UDP).
# ===========================================================================
@skipUnlessRistretto
class TestRegisterE4(_Base):
    def _cfgfile(self, client_secret, server_pubkey, username=None,
                 require_server_proof=True, extra_pubkeys=()):
        tmp = tempfile.mkdtemp(prefix='st3-r-reg-')
        self.cleanups.append(lambda: shutil.rmtree(tmp, ignore_errors=True))
        ck = make_r_clientkey(tmp, client_secret)
        pk = make_r_peerkeyfile(
            tmp, '127.0.0.1', (server_pubkey,) + tuple(extra_pubkeys))
        path = os.path.join(tmp, 'sip25519.ini')
        with open(path, 'w') as f:
            f.write('[sip25519]\n')
            f.write('clientkey = %s\n' % ck)
            f.write('peerkeyfile = %s\n' % pk)
            f.write('algos = %s\n' % R_ALGO)
            f.write('require_server_proof = %s\n'
                    % ('true' if require_server_proof else 'false'))
            if username:
                f.write('username = %s\n' % username)
        os.chmod(path, 0o600)
        return path

    def _iotuas(self, srv_port, cfgfile):
        logger = _RecordingLogger()
        return IoTUAS({
            'nh_addr': ('127.0.0.1', srv_port),
            '_sip_address': '127.0.0.1',
            '_sip_port': free_port(),
            '_sip_logger': logger,
        }, authname='alice', authpass='pw',
           sip25519_config=load_sip25519_config(cfgfile)), logger

    def test_register_401_e2e_via_iotuas_init(self):
        rng = random.Random()
        server_secret = r_scalar(rng)
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RRegisterServer(REALM, server_secret, client_pubkey, 'alice',
                              mode='401', require_proof=True)
        self.cleanups.append(srv.stop)
        cfgfile = self._cfgfile(client_secret, server_pubkey, 'alice',
                                require_server_proof=True)
        iua, logger = self._iotuas(srv.port, cfgfile)
        self.cleanups.append(iua.ragent.stopregister)
        self.assertIsNotNone(iua.ragent.sip25519_uac)
        self.assertTrue(iua.ragent.sip25519_uac.is_r25519())
        self.assertTrue(iua.ragent.sip25519_uac.require_server_proof)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'REGISTER 401 E4 did not reach 200')
        # The 200 came only after the full R verifier ACCEPTed a real
        # Authorization (the server otherwise 403s).
        self.assertIsNotNone(srv.accepted)
        req = SipRequest(srv.accepted.decode('utf-8'))
        auth = req.getHFBody('authorization')
        self.assertEqual(auth.algorithm, R_ALGO)
        self.assertEqual(auth.username, 'alice')
        # The prechallenge was sent first (algorithm + client-challenge
        # only), then the full authorization.
        self.assertGreaterEqual(srv.prechallenge_count, 1,
                                'no E4 prechallenge observed')
        # No key material in the logs (secret-free).
        logtext = ''.join(logger.text)
        self.assertNotIn(client_secret.hex(), logtext)
        self.assertNotIn(client_secret.hex().upper(), logtext)

    def test_register_407_proxy_authorization(self):
        rng = random.Random()
        server_secret = r_scalar(rng)
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RRegisterServer(REALM, server_secret, client_pubkey, 'alice',
                              mode='407', require_proof=True)
        self.cleanups.append(srv.stop)
        cfgfile = self._cfgfile(client_secret, server_pubkey, 'alice',
                                require_server_proof=True)
        iua, _ = self._iotuas(srv.port, cfgfile)
        self.cleanups.append(iua.ragent.stopregister)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'REGISTER 407 E4 did not reach 200')
        # The accepted retry was authenticated via Proxy-Authorization
        # (407 path).  A PRECHALLENGE Authorization (algorithm +
        # client-challenge, no nonce/response) MAY be carried alongside
        # it: it re-attaches the leg's remembered client-challenge for
        # the (still-pending) server scope so a stateless downstream
        # challenger can bind a proof to it.  What is FORBIDDEN is a
        # FULL (standalone) Authorization credential -- that would mean
        # the endpoint authenticated via the server challenge, not the
        # proxy challenge.
        self.assertEqual(srv.accepted_hf, 'proxy-authorization')
        self.assertIn(b'Proxy-Authorization:', srv.accepted)
        req = SipRequest(srv.accepted.decode('utf-8'))
        if req.countHFs('authorization') > 0:
            au = req.getHFBody('authorization')
            self.assertIsNone(
                au.response,
                'accepted REGISTER carried a FULL Authorization '
                '(must be proxy-authenticated)')
            self.assertIsNone(
                au.nonce,
                'accepted REGISTER Authorization is not a prechallenge')
        auth = req.getHFBody('proxy-authorization')
        self.assertEqual(auth.algorithm, R_ALGO)

    def test_register_407_then_401_compound(self):
        # Production REGISTER through a proxy that
        # 407s AND a server that 401s: the UAC must present the proxy
        # credential, then answer the server challenge while
        # RE-PRESENTING the proxy credential (nc incremented), so the
        # final REGISTER carries BOTH full credentials (RFC 3261).
        # Real UDP through the production IoTUAS init path, exact
        # transaction count.
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        proxy_secret = r_scalar(rng)
        proxy_pubkey = R.derive_public_key(proxy_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RDualResponder('REGISTER', client_pubkey, 'alice',
                             proxy_secret, server_secret)
        self.cleanups.append(srv.stop)
        cfgfile = self._cfgfile(client_secret, proxy_pubkey, 'alice',
                                require_server_proof=True,
                                extra_pubkeys=(server_pubkey,))
        iua, logger = self._iotuas(srv.port, cfgfile)
        fails = []
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        self.cleanups.append(iua.ragent.stopregister)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'REGISTER 407->401 compound flow did not 200')
        self.assertEqual(fails, [], 'rfail fired: %r' % fails)
        # Exact transaction count: (1) prechallenge, (2) full
        # Proxy-Authorization, (3) full Proxy-Authorization (nc++) +
        # full Authorization.
        self.assertEqual(srv.count, 3,
                         'expected exactly 3 REGISTERs, got %d (%r)'
                         % (srv.count, srv.codes))
        self.assertEqual(srv.codes, ['407', '401', '200'],
                         'unexpected challenge sequence: %r' % srv.codes)
        # The final (accepted) REGISTER carries BOTH full credentials.
        req = SipRequest(srv.accepted.decode('utf-8'))
        for hname in ('proxy-authorization', 'authorization'):
            self.assertEqual(req.countHFs(hname), 1, 'no %s' % hname)
            h = req.getHFBody(hname)
            self.assertEqual(h.algorithm, R_ALGO)
            self.assertIsNotNone(h.nonce, 'no nonce on %s' % hname)
            self.assertIsNotNone(h.response, 'no response on %s' % hname)
            self.assertEqual(h.username, 'alice')
        # The prechallenge was sent first (algorithm + client-challenge
        # only).
        self.assertGreaterEqual(srv.prechallenge_count, 1,
                                'no E4 prechallenge observed')
        # No key material in the logs (secret-free).
        logtext = ''.join(logger.text)
        self.assertNotIn(client_secret.hex(), logtext)

    def test_register_407_then_401_compound_absent_username(self):
        # REGISTER 407->401 compound with NO username
        # (clean-wire credential form).  Mirrors
        # test_register_407_then_401_compound but exercises the absent-
        # username path where the re-presented surviving Proxy-Authorization
        # was previously mis-addressed as 'Authorization' (5 transactions
        # instead of 3).  The final REGISTER carries BOTH full credentials
        # with no username parameter (absent == zero-length, draft 6).
        rng = random.Random()
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        proxy_secret = r_scalar(rng)
        proxy_pubkey = R.derive_public_key(proxy_secret)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RDualResponder('REGISTER', client_pubkey, 'alice',
                             proxy_secret, server_secret)
        self.cleanups.append(srv.stop)
        # username=None -> no 'username=' line in the sip25519 config.
        cfgfile = self._cfgfile(client_secret, proxy_pubkey, None,
                                require_server_proof=True,
                                extra_pubkeys=(server_pubkey,))
        iua, logger = self._iotuas(srv.port, cfgfile)
        fails = []
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        self.cleanups.append(iua.ragent.stopregister)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'REGISTER 407->401 compound (absent username) '
                             'did not 200')
        self.assertEqual(fails, [], 'rfail fired: %r' % fails)
        self.assertEqual(srv.count, 3,
                         'expected exactly 3 REGISTERs, got %d (%r)'
                         % (srv.count, srv.codes))
        self.assertEqual(srv.codes, ['407', '401', '200'],
                         'unexpected challenge sequence: %r'
                         % (srv.codes,))
        # Both full credentials present, each under the correct header
        # name, with NO username (absent form).
        req = SipRequest(srv.accepted.decode('utf-8'))
        for hname in ('proxy-authorization', 'authorization'):
            self.assertEqual(req.countHFs(hname), 1, 'no %s' % hname)
            h = req.getHFBody(hname)
            self.assertEqual(h.algorithm, R_ALGO)
            self.assertIsNotNone(h.nonce, 'no nonce on %s' % hname)
            self.assertIsNotNone(h.response, 'no response on %s' % hname)
            self.assertNotIn(h.username, ('alice',),
                             'username must be absent: %r' % (h.username,))
        self.assertEqual(req.countHFs('authorization'), 1,
                         'absent-username proxy credential mis-addressed as '
                         'Authorization')
        logtext = ''.join(logger.text)
        self.assertNotIn(client_secret.hex(), logtext)

    def test_register_missing_proof_aborts(self):
        # require_server_proof=true but the server sends a challenge with
        # NO server-response: the UAC must ABORT (rfail_cb) without any
        # client secret operation, no classic fallback, no retry.
        rng = random.Random()
        server_secret = r_scalar(rng)
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RRegisterServer(REALM, server_secret, client_pubkey, 'alice',
                              mode='401', require_proof=False)
        self.cleanups.append(srv.stop)
        cfgfile = self._cfgfile(client_secret, server_pubkey, 'alice',
                                require_server_proof=True)
        iua, _ = self._iotuas(srv.port, cfgfile)
        fails = []
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        self.cleanups.append(iua.ragent.stopregister)
        got = wait_for(lambda: len(fails) >= 1, 8.0)
        self.assertTrue(got, 'missing-proof challenge did not fail')
        time.sleep(0.4)
        # Only the initial prechallenge REGISTER was sent; the 401
        # (no proof) aborted with no auth retry.
        self.assertIsNone(srv.accepted)
        self.assertLessEqual(srv.count, 2,
                             'a retry was sent for a no-proof challenge')

    def _spy_client_proof(self):
        """Spy the R strategy's client-proof entry point (the definitive
        client-secret operation).  Returns (calls, restore)."""
        calls = []
        orig = R.make_uac_proof

        def spy(*a, **k):
            calls.append(1)
            return orig(*a, **k)
        R.make_uac_proof = spy
        return calls, (lambda: setattr(R, 'make_uac_proof', orig))

    def test_register_bad_pin_aborts(self):
        # The UAC's peerkeyfile pins a DIFFERENT pubkey than the server's
        # actual key: the server-pubkey TRUST CHECK must ABORT before ANY
        # client secret operation, with no classic Digest fallback and no
        # auth retry.
        # The spy now covers ALL FIVE named R client-secret entry
        # points (derive and prove) -- make_uac_proof alone
        # cannot prove no secret derive ran before the pin.  The server
        # fixture (the 401 challenge + proof) is PRECOMPUTED BEFORE the
        # spy is installed: the server mints and HOLDS the challenge, the
        # test installs the spy, then releases the challenge into the
        # client auth window.  So every op counted is a CLIENT op; the
        # assertion is that all five are ZERO.
        rng = random.Random()
        server_secret = r_scalar(rng)
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        # A WRONG peer key (not the server's actual key).
        wrong_pubkey = R.derive_public_key(r_scalar(rng))
        srv = RRegisterServer(REALM, server_secret, client_pubkey, 'alice',
                              mode='401', require_proof=True,
                              hold_challenge=True)
        self.cleanups.append(srv.stop)
        cfgfile = self._cfgfile(client_secret, wrong_pubkey, 'alice',
                                require_server_proof=True)
        iua, logger = self._iotuas(srv.port, cfgfile)
        fails = []
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        self.cleanups.append(iua.ragent.stopregister)
        # Wait for the server to PRECOMPUTE (mint) and hold the 401
        # challenge -- the server fixture is ready BEFORE the spy.
        got_held = wait_for(lambda: srv.challenge_held, 8.0)
        self.assertTrue(got_held, 'server did not precompute+hold the 401')
        # Now install the ALL-5-ops spy and release the challenge into
        # the client auth window.  Every op from here on is a client op.
        secret_calls, restore = _spy_all_r_secret_ops()
        try:
            srv.release_challenge()
            got = wait_for(lambda: len(fails) >= 1, 8.0)
            self.assertTrue(got, 'bad-pin challenge did not abort')
            time.sleep(0.4)
        finally:
            restore()
        self.assertIsNone(srv.accepted, 'bad-pin must not authenticate')
        # Only the initial prechallenge REGISTER; no full-auth retry.
        self.assertLessEqual(srv.count, 2,
                             'a retry was sent for an untrusted pin')
        # ZERO client secret operations of ALL FIVE named entry points
        # (the trust check aborted before the gate; no client secret op
        # -- including any key derive -- ran).
        self.assertEqual(secret_calls, [],
                         'a client secret operation ran despite an '
                         'untrusted pin: %r' % secret_calls)
        # No key material in the logs (secret-free).
        logtext = ''.join(logger.text)
        self.assertNotIn(client_secret.hex(), logtext)

    def test_register_unbound_proof_aborts(self):
        # The server's proof is bound to a DIFFERENT client-challenge than
        # the one the UAC sent (an UNBOUND proof): the UAC verifies the
        # proof against its REMEMBERED client-challenge, finds it unbound,
        # and ABORTS (no client secret operation, no classic fallback, no
        # retry).
        rng = random.Random()
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        # A fixed client-challenge the server binds its proof to (differs
        # from whatever the UAC actually sends).
        unbound_cc = os.urandom(32)
        srv = RRegisterServer(REALM, server_secret, client_pubkey, 'alice',
                              mode='401', require_proof=True,
                              unbound_cc=unbound_cc)
        self.cleanups.append(srv.stop)
        cfgfile = self._cfgfile(client_secret, server_pubkey, 'alice',
                                require_server_proof=True)
        iua, logger = self._iotuas(srv.port, cfgfile)
        fails = []
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        self.cleanups.append(iua.ragent.stopregister)
        proof_calls, restore = self._spy_client_proof()
        try:
            got = wait_for(lambda: len(fails) >= 1, 8.0)
            self.assertTrue(got, 'unbound-proof challenge did not abort')
            time.sleep(0.4)
        finally:
            restore()
        self.assertIsNone(srv.accepted)
        self.assertLessEqual(srv.count, 2,
                             'a retry was sent for an unbound proof')
        self.assertEqual(proof_calls, [],
                         'a client proof ran despite an unbound server proof')
        logtext = ''.join(logger.text)
        self.assertNotIn(client_secret.hex(), logtext)

    def test_register_continuous_challenge_bounded(self):
        # A server that ALWAYS re-challenges (never accepts): the UAC must
        # be bounded to a finite number of new R25519 transactions and then
        # ABORT (no unbounded challenge cycling).  require_proof=False on
        # both sides keeps the flow a simple challenge->full-auth loop
        # (no proof/no-proof alternation) so the bound is exact.
        rng = random.Random()
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        srv = RRegisterServer(REALM, server_secret, client_pubkey, 'alice',
                              mode='401', always_challenge=True,
                              require_proof=False)
        self.cleanups.append(srv.stop)
        cfgfile = self._cfgfile(client_secret, server_pubkey, 'alice',
                                require_server_proof=False)
        iua, _ = self._iotuas(srv.port, cfgfile)
        fails = []
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        self.cleanups.append(iua.ragent.stopregister)
        got = wait_for(lambda: len(fails) >= 1, 10.0)
        self.assertTrue(got, 'continuous challenge did not abort')
        time.sleep(0.5)
        self.assertIsNone(srv.accepted)
        # Bounded: 1 prechallenge + at most R25519_MAX_TX full-auth
        # attempts, then the bound trips and the leg aborts.
        from sippy.Security.Sip25519.auth_flow import R25519_MAX_TX
        self.assertGreaterEqual(srv.count, 2,
                                'expected prechallenge + at least one retry')
        self.assertLessEqual(srv.count, R25519_MAX_TX + 1,
                             'unbounded challenge cycling: %d REGISTERs'
                             % srv.count)


    def test_registration_second_cycle(self):
        # The production IoTUAS completes one full R25519
        # E4 registration cycle, then a SECOND cycle is triggered directly
        # (the renewal callback, no long sleep).  The second cycle must
        # start FRESH (state/budget/cc reset) and complete a fresh E4 that
        # is accepted -- real UDP for both cycles.
        rng = random.Random()
        server_secret = r_scalar(rng)
        client_secret = r_scalar(rng)
        client_pubkey = R.derive_public_key(client_secret)
        server_pubkey = R.derive_public_key(server_secret)
        srv = RRegisterServer(REALM, server_secret, client_pubkey, 'alice',
                              mode='401', require_proof=True, expires=2)
        self.cleanups.append(srv.stop)
        cfgfile = self._cfgfile(client_secret, server_pubkey, 'alice',
                                require_server_proof=True)
        iua, logger = self._iotuas(srv.port, cfgfile)
        fails = []
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        self.cleanups.append(iua.ragent.stopregister)
        # Cycle 1: prechallenge -> 401 -> full auth -> 200 (accepted).
        got1 = wait_for(lambda: srv.accepted_count >= 1, 8.0)
        self.assertTrue(got1, 'first registration cycle did not 200')
        self.assertEqual(fails, [], 'rfail fired in cycle 1: %r' % fails)
        cc1 = srv.prechallenge_ccs[0]
        # Wait for the UAC to process the 200 (reset the E4 state).
        reset1 = wait_for(lambda: iua.ragent._r25519['prech_sent'] is False,
                          5.0)
        self.assertTrue(reset1, 'cycle-1 E4 state not reset after 200')
        self.assertEqual(iua.ragent._r25519['tx'], 0,
                         'cycle-1 E4 tx budget not reset after 200')
        # The short (2s) expires triggers the natural renewal quickly
        # (the renewal callback fires on the ED2 thread, real UDP, no
        # long sleep and no manual doregister).
        got2 = wait_for(lambda: srv.accepted_count >= 2, 10.0)
        self.assertTrue(got2, 'second registration cycle did not 200: %r'
                        % (srv.codes if hasattr(srv, 'codes') else srv.count,))
        self.assertEqual(fails, [], 'rfail fired in cycle 2: %r' % fails)
        # The second cycle used a FRESH client-challenge (cc reset).
        self.assertGreaterEqual(len(srv.prechallenge_ccs), 2,
                                'no second-cycle prechallenge observed')
        cc2 = srv.prechallenge_ccs[1]
        self.assertIsNotNone(cc2, 'second-cycle client-challenge is empty')
        self.assertNotEqual(cc1, cc2,
                            'second cycle reused the first cycle '
                            'client-challenge')
        # After cycle 2's 200, the E4 state is reset again.
        reset2 = wait_for(lambda: iua.ragent._r25519['prech_sent'] is False,
                          5.0)
        self.assertTrue(reset2, 'cycle-2 E4 state not reset after 200')
        self.assertEqual(iua.ragent._r25519['tx'], 0,
                         'cycle-2 E4 tx budget not reset after 200')
        # No key material in the logs (secret-free).
        logtext = ''.join(logger.text)
        self.assertNotIn(client_secret.hex(), logtext)


# ===========================================================================
# UAC secret-entry-point spy (the proof gate runs BEFORE the client secret
# operation in the ACTUAL UAC path, not just the make_proof unit).
# ===========================================================================
@skipUnlessRistretto
class TestProofGateOrdering(_Base):
    def test_proof_verified_before_client_secret_op(self):
        # Instrument the R strategy's client-secret entry points
        # (derive_public_key + make_uac_proof) in the ACTUAL UAC adapter
        # path and assert the server proof was verified BEFORE either ran.
        calls = []
        orig_derive = R.derive_public_key
        orig_proof = R.make_uac_proof
        verify_calls = []
        orig_verify = R.verify_server_proof

        def spy_derive(secret):
            calls.append(('derive_public_key', len(verify_calls)))
            return orig_derive(secret)

        def spy_proof(secret, *a, **k):
            calls.append(('make_uac_proof', len(verify_calls)))
            return orig_proof(secret, *a, **k)

        def spy_verify(server_response, *a, **k):
            ok, reason = orig_verify(server_response, *a, **k)
            verify_calls.append(1)
            return ok, reason

        R.derive_public_key = spy_derive
        R.make_uac_proof = spy_proof
        R.verify_server_proof = spy_verify
        try:
            rng = random.Random()
            client_secret = r_scalar(rng)
            server_secret = r_scalar(rng)
            client_pubkey = R.derive_public_key(client_secret)
            server_pubkey = R.derive_public_key(server_secret)
            # Build the UAC adapter through the ACTUAL production config
            # path (registry + pins + secret + policy).
            tmp = tempfile.mkdtemp(prefix='st3-spy-')
            self.cleanups.append(
                lambda: shutil.rmtree(tmp, ignore_errors=True))
            ck = make_r_clientkey(tmp, client_secret)
            pk = make_r_peerkeyfile(tmp, '127.0.0.1', (server_pubkey,))
            ini = os.path.join(tmp, 'ini')
            with open(ini, 'w') as f:
                f.write('[sip25519]\nclientkey = %s\npeerkeyfile = %s\n'
                        'username = alice\nalgos = %s\n'
                        'require_server_proof = true\n' % (ck, pk, R_ALGO))
            cfg = MyConfigParser()
            cfg.read([ini])
            u = sip25519_uac_config(cfg)
            adapter = Sip25519UACAdapter(
                u['registry'], u['pins'], u['client_secret'], '127.0.0.1',
                username='alice', require_server_proof=True)
            self.assertTrue(adapter.is_r25519())
            # Server builds a challenge bound to a client-challenge.
            store = PublicTrustStore()
            store.add(TrustEntry(REALM, 'alice', client_pubkey, R_ALGO))
            authn = Sip25519Authenticator(
                REALM, server_secret, R.make_r25519_registry(), store,
                NonceCodec(), LiveNonceTable(), ReplayState(),
                result_cache=TransactionResultCache(), algorithm=R_ALGO)
            cc = os.urandom(32)
            ch, _tok = authn.build_challenge(
                'INVITE', 'sip:dst@%s' % REALM, cc)
            op = dict(ch.otherparams)
            # Reset the spy record for the UAC build.
            calls.clear()
            verify_calls.clear()
            adapter.build(ch, 'INVITE', 'sip:dst@%s' % REALM, b'',
                          client_challenge=cc,
                          server_response=op['server-response'].strip('"'),
                          qop_list=','.join(ch.qop))
            # The proof verification ran BEFORE any client secret op.
            self.assertTrue(len(verify_calls) >= 1,
                            'server proof was not verified')
            first_secret = calls[0] if calls else None
            self.assertIsNotNone(first_secret,
                                 'no client secret operation recorded')
            self.assertGreaterEqual(
                len(verify_calls), first_secret[1],
                'a client secret operation ran BEFORE the server proof '
                'was verified: %r' % calls)
        finally:
            R.derive_public_key = orig_derive
            R.make_uac_proof = orig_proof
            R.verify_server_proof = orig_verify

    def test_invalid_and_misbound_server_proofs_zero_secret_ops(self):
        # The ACTUAL configured R UAC adapter
        # must ABORT (no client secret operation, no classic fallback)
        # for every invalid/misbound server proof:
        #   (a) invalid proof (corrupt signature)
        #   (b) wrong remembered challenge (proof bound to a different
        #       client-challenge than the UAC remembered)
        #   (c) method changed after the proof was signed
        #   (d) request-URI changed after the proof was signed
        #   (e) qop list changed after the proof was signed
        #   (f) realm changed after the proof was signed
        # Public verification (point decode + C verify) may run; NO
        # client-secret operation may run.
        rng = random.Random()
        client_secret = r_scalar(rng)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        # The ACTUAL production config path (registry + pins + secret +
        # policy) -- same as the proof-gate ordering test.
        tmp = tempfile.mkdtemp(prefix='st3-misbound-')
        self.cleanups.append(
            lambda: shutil.rmtree(tmp, ignore_errors=True))
        ck = make_r_clientkey(tmp, client_secret)
        pk = make_r_peerkeyfile(tmp, '127.0.0.1', (server_pubkey,))
        ini = os.path.join(tmp, 'ini')
        with open(ini, 'w') as f:
            f.write('[sip25519]\nclientkey = %s\npeerkeyfile = %s\n'
                    'username = alice\nalgos = %s\n'
                    'require_server_proof = true\n' % (ck, pk, R_ALGO))
        cfg = MyConfigParser()
        cfg.read([ini])
        u = sip25519_uac_config(cfg)
        adapter = Sip25519UACAdapter(
            u['registry'], u['pins'], u['client_secret'], '127.0.0.1',
            username='alice', require_server_proof=True)
        self.assertTrue(adapter.is_r25519())
        # Server authenticator for minting real challenges/proofs.
        store = PublicTrustStore()
        store.add(TrustEntry(REALM, 'alice', R.derive_public_key(
            client_secret), R_ALGO))
        authn = Sip25519Authenticator(
            REALM, server_secret, R.make_r25519_registry(), store,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=R_ALGO)
        # A second authenticator on the SAME server key but a DIFFERENT
        # realm, used only to mint a proof bound to 'other-realm' for the
        # realm-misbound subcase (f): build_challenge binds its own
        # self.realm into the transcript, so mint()'s realm param alone
        # cannot change the binding.
        authn_other = Sip25519Authenticator(
            'other-realm', server_secret, R.make_r25519_registry(), store,
            NonceCodec(), LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=R_ALGO)
        METHOD = 'INVITE'
        URI = 'sip:dst@%s' % REALM
        QOP_LIST = 'auth,auth-int'

        def mint(cc, method=METHOD, uri=URI, realm=REALM, qop=QOP_LIST):
            """A real challenge whose server proof is bound to
            (method, uri, realm, qop-list, cc)."""
            ch, _tok = authn.build_challenge(method, uri, cc)
            op = dict(ch.otherparams)
            return ch, op['server-response'].strip('"')

        # Pre-mint ALL challenges/proofs BEFORE the spy: minting is a
        # SERVER-side secret operation (make_server_proof) and must not be
        # attributed to the UAC client path.
        cc = os.urandom(32);  ch, proof = mint(cc)             # positive / (a)
        cc2 = os.urandom(32); ch2, proof2 = mint(cc2)          # (b) bound to cc2
        cc3 = os.urandom(32); ch3, proof3 = mint(cc3)          # (c) bound to INVITE
        cc4 = os.urandom(32); ch4, proof4 = mint(cc4)          # (d) bound to URI
        cc5 = os.urandom(32); ch5, proof5 = mint(cc5)          # (e) bound to QOP_LIST
        cc6 = os.urandom(32)
        ch6, _t6 = authn_other.build_challenge(METHOD, URI, cc6)
        proof6 = dict(ch6.otherparams)['server-response'].strip('"')  # (f) bound to 'other-realm'

        calls, restore = _spy_all_r_secret_ops()
        try:
            # Positive control: the correctly-bound proof passes the
            # gate and the client secret ops run (spy wiring check).
            hdr = adapter.build(
                ch, METHOD, URI, b'', nc='00000001',
                client_challenge=cc, server_response=proof,
                qop_list=QOP_LIST)
            self.assertIsNotNone(hdr, 'positive control failed')
            self.assertTrue(len(calls) > 0,
                            'positive control: no client secret op ran')
            # (a) invalid proof: corrupt the signature (last octet of
            # s_c).
            calls.clear()
            bad = bytearray(base64.urlsafe_b64decode(
                proof + '=' * (-len(proof) % 4)))
            bad[-1] ^= 0x01
            with self.assertRaises((R25519Error, AuthFlowError)):
                adapter.build(
                    ch, METHOD, URI, b'', nc='00000001',
                    client_challenge=cc, server_response=b64url(bytes(bad)),
                    qop_list=QOP_LIST)
            self.assertEqual(calls, [],
                             'invalid proof: client secret ops ran: %r'
                             % calls)
            # (b) wrong remembered challenge: proof bound to cc2, but the
            # UAC remembers a DIFFERENT client-challenge (cc).
            calls.clear()
            with self.assertRaises((R25519Error, AuthFlowError)):
                adapter.build(
                    ch2, METHOD, URI, b'', nc='00000001',
                    client_challenge=cc,  # != cc2
                    server_response=proof2, qop_list=QOP_LIST)
            self.assertEqual(calls, [],
                             'wrong-remembered: client secret ops ran: %r'
                             % calls)
            # (c) method changed after the proof was signed: the proof
            # is bound to INVITE; the UAC is asked to authorize a
            # REGISTER.
            calls.clear()
            with self.assertRaises((R25519Error, AuthFlowError)):
                adapter.build(
                    ch3, 'REGISTER', URI, b'', nc='00000001',
                    client_challenge=cc3, server_response=proof3,
                    qop_list=QOP_LIST)
            self.assertEqual(calls, [],
                             'method-misbound: client secret ops ran: %r'
                             % calls)
            # (d) request-URI changed after the proof was signed.
            calls.clear()
            with self.assertRaises((R25519Error, AuthFlowError)):
                adapter.build(
                    ch4, METHOD, 'sip:other@%s' % REALM, b'',
                    nc='00000001',
                    client_challenge=cc4, server_response=proof4,
                    qop_list=QOP_LIST)
            self.assertEqual(calls, [],
                             'uri-misbound: client secret ops ran: %r'
                             % calls)
            # (e) qop list changed after the proof was signed: the proof
            # is bound to 'auth,auth-int' but the presented challenge
            # offers only 'auth'.
            calls.clear()
            ch5.qop = ['auth']
            with self.assertRaises((R25519Error, AuthFlowError)):
                adapter.build(
                    ch5, METHOD, URI, b'', nc='00000001',
                    client_challenge=cc5, server_response=proof5,
                    qop_list='auth')
            self.assertEqual(calls, [],
                             'qop-misbound: client secret ops ran: %r'
                             % calls)
            # (f) realm changed after the proof was signed: the proof is
            # bound to a different realm than the presented challenge.
            calls.clear()
            ch6.realm = REALM
            with self.assertRaises((R25519Error, AuthFlowError)):
                adapter.build(
                    ch6, METHOD, URI, b'', nc='00000001',
                    client_challenge=cc6, server_response=proof6,
                    qop_list=QOP_LIST)
            self.assertEqual(calls, [],
                             'realm-misbound: client secret ops ran: %r'
                             % calls)
        finally:
            restore()


# ===========================================================================
# The documented [sip25519] UAC snippet loads through the
# ACTUAL file path (MyConfigParser.read -> sip25519_uac_config).
# ===========================================================================
@skipUnlessRistretto
class TestDocConfig(unittest.TestCase):
    """No real UDP / no ED2 needed: pure config-path test."""

    DOC = os.path.join(REPO, 'documentation', 'sip25519-step6-uac.md')

    def _extract_ini_lines(self):
        """The ACTUAL documented [sip25519] block (option lines only;
        comments/blank dropped), extracted from the doc file."""
        with open(self.DOC, 'r', encoding='utf-8') as f:
            text = f.read()
        lines = text.split('\n')
        try:
            start = lines.index('[sip25519]')
        except ValueError:
            self.fail('documented [sip25519] block not found in %s'
                      % self.DOC)
        block = []
        for line in lines[start + 1:]:
            s = line.strip()
            if not s or s.startswith('#'):
                continue
            if s.startswith('[') or s.startswith('```') or \
                    s.startswith('#'):
                break  # next section / code fence ends the block
            if re.match(r'^[A-Za-z_][A-Za-z0-9_]*\s*=', s):
                block.append(s)
            else:
                break
        self.assertTrue(block, 'no option lines in the documented block')
        return block

    def test_documented_config_file_loads(self):
        # The EXACT documented snippet (only the clientkey/peerkeyfile
        # PATHS replaced with real temp files) must be accepted by
        # MyConfigParser.read + sip25519_uac_config with the documented
        # semantics.
        rng = random.Random()
        client_secret = r_scalar(rng)
        server_secret = r_scalar(rng)
        server_pubkey = R.derive_public_key(server_secret)
        tmp = tempfile.mkdtemp(prefix='st3-docini-')
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ck = make_r_clientkey(tmp, client_secret)
        pk = make_r_peerkeyfile(tmp, '127.0.0.1', (server_pubkey,))
        block = self._extract_ini_lines()
        vals = {}
        for line in block:
            k, v = line.split('=', 1)
            vals[k.strip()] = v.strip()
        self.assertIn('clientkey', vals)
        self.assertIn('peerkeyfile', vals)
        self.assertIn('algos', vals)
        # Only the PATHS are replaced; everything else is verbatim.
        vals['clientkey'] = ck
        vals['peerkeyfile'] = pk
        ini = os.path.join(tmp, 'sip25519.ini')
        with open(ini, 'w') as f:
            f.write('[sip25519]\n')
            for k in ('clientkey', 'peerkeyfile', 'username', 'algos',
                      'require_server_proof'):
                if k in vals:
                    f.write('%s = %s\n' % (k, vals[k]))
        os.chmod(ini, 0o600)
        cfg = MyConfigParser()
        cfg.read([ini])   # must not raise: the parser accepts it
        u = sip25519_uac_config(cfg)
        self.assertIsNotNone(u, 'documented snippet did not configure')
        self.assertEqual(u.get('username'), 'alice')
        algos = [str(a).strip() for a in u['algos']]
        self.assertIn('R25519-SCHNORR-SHA256', algos)
        self.assertTrue(u.get('require_server_proof') is True,
                        'documented require_server_proof = true must load')

        # Fail-closed subcases for the require policy:
        # (a) INVALID value: the parser (or the UAC config) must reject
        #     it -- never silently accepted.
        ini_bad = os.path.join(tmp, 'sip25519-bad.ini')
        with open(ini_bad, 'w') as f:
            f.write('[sip25519]\n')
            for k, v in vals.items():
                if k == 'require_server_proof':
                    v = 'banana'
                f.write('%s = %s\n' % (k, v))
        os.chmod(ini_bad, 0o600)
        try:
            cfg_bad = MyConfigParser()
            cfg_bad.read([ini_bad])
            u_bad = sip25519_uac_config(cfg_bad)
            self.assertIsNone(
                u_bad,
                'invalid require_server_proof was silently accepted')
        except (ValueError, Sip25519ConfigError):
            pass  # fail-closed: rejected (the expected path)

        # (b) MISSING value: the documented default (False) applies --
        #     not an error, not a silent true.
        ini_missing = os.path.join(tmp, 'sip25519-missing.ini')
        with open(ini_missing, 'w') as f:
            f.write('[sip25519]\n')
            for k, v in vals.items():
                if k != 'require_server_proof':
                    f.write('%s = %s\n' % (k, v))
        os.chmod(ini_missing, 0o600)
        cfg_m = MyConfigParser()
        cfg_m.read([ini_missing])
        u_m = sip25519_uac_config(cfg_m)
        self.assertIsNotNone(u_m)
        self.assertIs(u_m.get('require_server_proof'), False,
                      'missing require_server_proof must default to False')


if __name__ == '__main__':
    unittest.main()
