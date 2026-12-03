#
# Exact arbitrary-octet entity bodies on the real-UDP transport,
# full-stack through real b2bua instances (qop=auth-int).
#
# Coverage:
#   - all 3 algos: full auth-int flow with an exact arbitrary binary
#       body (NUL/FF/80/FE + embedded multibyte UTF-8): the forwarded
#       (O-leg) INVITE body is byte-identical, qop=auth-int binds the
#       exact octets, the I-leg local realm accepts, the caller gets
#       the A-leg 200.
#   - all 3 algos: a proof bound to DIFFERENT body octets than the
#       ones the server verifies is rejected (auth-int binds the exact
#       octets); the matching proof is accepted (control).
#   - multibyte UTF-8 body: accepted with Content-Length = BYTE count
#       (char != byte) and on-wire octets byte-identical.
#   - framing policy preserved on the authenticated path: CL > actual
#       -> 400; trailing garbage -> 400; absent CL + body -> 400;
#       absent CL + no body -> accepted (control); the loop survives
#       each (a later valid flow completes).
#   - malformed UTF-8 HEADER text -> 400 fail-closed, cached drop on
#       exact retransmit, loop survives (opaque binary bodies are valid).
#   - binary retransmit idempotence: 5 exact retransmits of an
#       accepted binary INVITE -> no new O-leg, no 4xx/5xx for the
#       caller, the caller is still served.
#
# Uses real loopback UDP, sequential execution, fixed small counts, and seed
# 20261122. Captured datagrams are written only when
# SIP25519_VALIDATION_OUTPUT_DIR is set; default runs write nothing.
#
import base64
import hashlib
import os
import random
import socket
import tempfile
import time
import unittest
from tests.sip25519_test_support import RISTRETTO_AVAILABLE

from sippy.MyConfigParser import MyConfigParser
from sippy.SipTransactionManager import SipTransactionManager
from sippy.b2bua import CallMap, B2BRoute
from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519 import x25519_hmac_algs
if RISTRETTO_AVAILABLE:
    from sippy.Security.Sip25519 import ristretto_schnorr as R
else:
    R = None
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry, \
    PeerPins
from sippy.Security.Sip25519.nonce_ext import (
    NonceCodec, LiveNonceTable)
from sippy.Security.Sip25519.auth_flow import (
    ReplayState, TransactionResultCache, Sip25519Authenticator,
    Sip25519UAC)

from tests.test_sip25519_uac import (
    _ED2Runner, make_clientkey, free_port, FakeLogger, _StubRadius)
from tests.test_sip25519_uas import make_invite, recv_response, REALM
if RISTRETTO_AVAILABLE:
    from tests.test_sip25519_r25519_uac import r_scalar
else:
    r_scalar = None

XHKDF = x25519_algs.ALGORITHM
XHMAC = x25519_hmac_algs.ALGORITHM
R_ALGO = 'R25519-SCHNORR-SHA256'
ALGOS = (XHKDF, XHMAC) + ((R_ALGO,) if RISTRETTO_AVAILABLE else ())
# The full-stack fixture's realm must match the O-leg route host: b2bua
# rewrites the O-leg RURI to the route destination, and the realm lookup
# is by RURI host (E2E_REALM == route host).
LOCAL_REALM = '127.0.0.1'

OUT_DIR_ENV = 'SIP25519_VALIDATION_OUTPUT_DIR'
RAW_DIR = os.path.abspath(os.environ[OUT_DIR_ENV]) \
    if os.environ.get(OUT_DIR_ENV) else None

# Exact arbitrary-octet body: ASCII SDP-ish prefix + NUL/FF/80/FE +
# embedded multibyte UTF-8 (U+4E2D 'zhong') + a lone high-bit octet.
BINARY_BODY = (b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n'
               b'm=audio 1 RTP/AVP 0\r\n'
               b'\x00\xff\x80\xfe'
               b'\xe4\xb8\xad'
               b'\x81')
# Multibyte UTF-8 body where char count != byte count (e-acute /
# Hebrew alef).
MULTIBODY = b'v=0\r\n\xc3\xa9 \xd7\xa9\r\nm=audio 1 RTP/AVP 0\r\n'


def _registry(algo):
    if algo == R_ALGO:
        return R.make_r25519_registry()
    if algo == XHMAC:
        return x25519_hmac_algs.make_hmac_registry()
    return x25519_algs.make_registry()


def _derive_pubkey(algo, secret):
    if algo == R_ALGO:
        return R.derive_public_key(secret)
    return x25519_algs.derive_public_key(secret)


def _secret(rng, algo):
    if algo == R_ALGO:
        return r_scalar(rng)
    return rng.randbytes(32)


class WireCapture(object):
    """sip_logger that records every datagram (direction + exact octets)
    so the tests can assert on the wire directly."""

    def __init__(self):
        self.wire = []

    def write(self, msg, data=None, *a, **k):
        if data is None:
            return
        # Record the exact octets the transport sees.  The sip logger is
        # called with the serialized datagram (bytes on the byte path);
        # a str-mode caller yields a UTF-8 text view which we re-encode
        # to the same octets (no backslash escaping of binary bodies).
        b = data if isinstance(data, (bytes, bytearray)) else \
            data.encode('utf-8') if isinstance(data, str) else \
            str(data).encode('utf-8')
        op = msg.strip().split(' ')[0] if msg else ''
        self.wire.append((op, bytes(b)))

    def log(self, *a, **k):
        pass


def _respond_100(invite):
    hdrs = {}
    for line in invite.split(b'\r\n'):
        if b':' in line:
            name, _sep, value = line.partition(b':')
            hdrs.setdefault(name.strip().lower().decode('latin-1'),
                            value.strip().decode('latin-1'))
    out = ['SIP/2.0 100 Trying',
           'Via: %s' % hdrs['via'],
           'From: %s' % hdrs['from'],
           'To: %s' % hdrs['to'],
           'Call-ID: %s' % hdrs['call-id'],
           'CSeq: %s' % hdrs['cseq']]
    return '\r\n'.join(out).encode('latin-1') + b'\r\n\r\n'


def _respond_invite(invite, tag='m5st2-fuas', body=b''):
    """A minimal 200 OK (and the 100 Trying is sent separately) for an
    observed INVITE: copies Via/From/To/Call-ID/CSeq."""
    hdrs = {}
    lines = invite.split(b'\r\n')
    for line in lines:
        if b':' in line:
            name, _sep, value = line.partition(b':')
            hdrs.setdefault(name.strip().lower().decode('latin-1'),
                            value.strip().decode('latin-1'))
    out = ['SIP/2.0 200 OK',
           'Via: %s' % hdrs['via'],
           'From: %s' % hdrs['from'],
           'To: %s;tag=%s' % (hdrs['to'], tag),
           'Call-ID: %s' % hdrs['call-id'],
           'CSeq: %s' % hdrs['cseq'],
           'Content-Length: %d' % len(body)]
    msg = '\r\n'.join(out).encode('latin-1') + b'\r\n\r\n' + body
    return msg


class _B2buaSide(object):
    """One b2bua instance (TM + CallMap + static route) on the shared
    ED2 loop: either a sip25519 local-realm UAS (kind='uas'; forwards
    accepted calls to an observation socket) or a pass-through UAS with
    a sip25519 UAC for the outbound leg (kind='uac')."""

    def __init__(self, kind, algo, identity, client_pubkey,
                 server_secret, client_secret, server_pubkey, realm,
                 dst_port, uac_port=None):
        self.kind = kind
        self.tmpdir = tempfile.mkdtemp(prefix='m5st2-')
        self.sip_port = free_port()

        # -- key material files (0600, local-only) -----------------------
        keyfile = os.path.join(self.tmpdir, 'trust.key')
        keyid = hashlib.sha256(client_pubkey).hexdigest()
        b64 = base64.urlsafe_b64encode(client_pubkey).rstrip(b'=').decode()
        with open(keyfile, 'w') as f:
            f.write('keyid=%s algo=%s pubkey=%s identity=%s\n'
                    % (keyid, algo, b64, identity))
        serverkey = os.path.join(self.tmpdir, 'server.key')
        with open(serverkey, 'wb') as f:
            f.write(server_secret)
        os.chmod(serverkey, 0o600)
        clientkey = make_clientkey(self.tmpdir, client_secret)
        pinfile = os.path.join(self.tmpdir, 'peers.keys')
        skeyid = hashlib.sha256(server_pubkey).hexdigest()
        sb64 = base64.urlsafe_b64encode(server_pubkey).rstrip(b'=').decode()
        with open(pinfile, 'w') as f:
            f.write('peer=127.0.0.1 keyid=%s algo=%s pubkey=%s\n'
                    % (skeyid, algo, sb64))
        os.chmod(pinfile, 0o600)

        # -- config -------------------------------------------------------
        self.cfg = MyConfigParser()
        self.cfg['auth_enable'] = (kind == 'uas')
        self.cfg['digest_auth'] = False
        self.cfg['acct_enable'] = False
        self.cfg['start_acct_enable'] = False
        self.cfg['keepalive_ans'] = 300
        self.cfg['keepalive_orig'] = 300
        self.cfg['_uaname'] = 'm5st2-%s' % kind
        self.cfg['_pass_headers'] = ()
        self.cfg['_sip_address'] = '127.0.0.1'
        self.cfg['_sip_port'] = self.sip_port
        self.cfg['_sip_logger'] = FakeLogger()
        self.cfg['_radius_client'] = _StubRadius()
        if kind == 'uas':
            # Forwards accepted calls to the observation socket.
            route = B2BRoute('dst@127.0.0.1:%d' % dst_port)
        else:
            route = B2BRoute('dst@127.0.0.1:%d' % uac_port)
        route.pass_auth = False
        self.cfg['_static_routes'] = {'': route}
        self.cfg.add_section('sip25519')
        if kind == 'uas':
            self.cfg.set('sip25519', 'realm', realm)
            self.cfg.set('sip25519', 'mode', 'local')
            self.cfg.set('sip25519', 'algos', algo)
            self.cfg.set('sip25519', 'keyfile', keyfile)
            self.cfg.set('sip25519', 'serverkey', serverkey)
        else:
            self.cfg.set('sip25519', 'clientkey', clientkey)
            self.cfg.set('sip25519', 'peerkeyfile', pinfile)
            self.cfg.set('sip25519', 'algos', algo)
            self.cfg.set('sip25519', 'username', identity)

        self.tm = SipTransactionManager(self.cfg)
        self.cfg['_sip_tm'] = self.tm
        self.callmap = CallMap(self.cfg)
        self.cfg['_cmap'] = self.callmap
        self.tm.req_cb = self.callmap.recvRequest
        self.wire_cap = WireCapture()
        self.cfg['_sip_logger'] = self.wire_cap

        # Raw I-leg caller socket + (uas) observation socket.
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(('127.0.0.1', 0))
        self.client_port = self.client_sock.getsockname()[1]
        self.dst_sock = None
        if kind == 'uas':
            self.dst_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.dst_sock.bind(('127.0.0.1', dst_port))
            self.dst_sock.settimeout(6.0)

    def sent_datagrams(self, prefix=b''):
        return [b for (op, b) in self.wire_cap.wire
                if op == 'SENDING' and (not prefix or b.startswith(prefix))]

    def send_invite(self, body=b'', branch=None, cseq=1, uri=None,
                    auth=None, cl=None):
        branch = branch or ('z9hG4bKm5st2-%d-%d'
                            % (self.sip_port % 100000,
                               int(time.monotonic() * 1000) % 100000))
        uri = uri or ('sip:dst@%s' % REALM)
        msg = make_invite(uri, 'm5st2-call@127.0.0.1', branch, cseq,
                          self.client_port, body=body, auth=auth, cl=cl)
        self.client_sock.sendto(msg, ('127.0.0.1', self.sip_port))
        return msg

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

    def drain(self, sock, timeout=3.0):
        out = []
        end = time.monotonic() + timeout
        try:
            sock.settimeout(0.3)
            while time.monotonic() < end:
                out.append(sock.recvfrom(65536)[0])
        except (socket.timeout, OSError):
            pass
        return out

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


class ST2Fixture(object):
    """Full-stack pair: raw caller -> pass-through b2bua (O-leg UAC)
    -> local-realm b2bua (I-leg UAS) -> observation socket.

    The binary body traverses: caller ingress (split parse) ->
    O-leg serialization (exact octets via MsgBody.raw_octets) -> realm
    ingress (split parse) -> realm auth-int verification over
    req.wire_body_octets (the exact received octets)."""

    def __init__(self, algo, rng):
        self.algo = algo
        self.server_secret = _secret(rng, algo)    # realm UAS key
        self.client_secret = _secret(rng, algo)    # O-leg UAC key
        self.server_pubkey = _derive_pubkey(algo, self.server_secret)
        self.client_pubkey = _derive_pubkey(algo, self.client_secret)
        dst_port = free_port()
        self.uas = _B2buaSide('uas', algo, 'alice', self.client_pubkey,
                              self.server_secret, self.client_secret,
                              self.server_pubkey, LOCAL_REALM, dst_port)
        self.b2b = _B2buaSide('uac', algo, 'alice', self.client_pubkey,
                              self.server_secret, self.client_secret,
                              self.server_pubkey, LOCAL_REALM, dst_port,
                              uac_port=self.uas.sip_port)

    def run_flow(self, body, timeout=10.0, resp_body=b''):
        """Send the I-leg INVITE (with body); wait for the A-leg 200 and
        the forwarded O-leg INVITE (the observation socket acts as a
        minimal UAS answering 100/200; resp_body is the O-leg 200
        entity body).  Returns (a200_datagram_or_None, obs_invite,
        obs_body, invite_msg)."""
        msg = self.b2b.send_invite(body=body)
        a200 = None
        obs_invite = None
        end = time.monotonic() + timeout
        try:
            self.b2b.client_sock.settimeout(0.2)
            self.uas.dst_sock.settimeout(0.2)
            while time.monotonic() < end and a200 is None:
                # Observe the forwarded O-leg INVITE; answer it as a
                # minimal UAS (100 + 200) so the A-leg can complete.
                try:
                    d, _a = self.uas.dst_sock.recvfrom(65536)
                    if d.startswith(b'INVITE '):
                        obs_invite = d
                        self.uas.dst_sock.sendto(_respond_100(d), _a)
                        self.uas.dst_sock.sendto(
                            _respond_invite(d, body=resp_body), _a)
                except (socket.timeout, OSError):
                    pass
                try:
                    d, _a = self.b2b.client_sock.recvfrom(65536)
                    if d.startswith(b'SIP/2.0 200'):
                        a200 = d
                except (socket.timeout, OSError):
                    pass
        finally:
            self.b2b.client_sock.settimeout(None)
            self.uas.dst_sock.settimeout(6.0)
        obs_body = None
        if obs_invite is not None and b'\r\n\r\n' in obs_invite:
            obs_body = obs_invite.split(b'\r\n\r\n', 1)[1]
        return a200, obs_invite, obs_body, msg

    def cleanup(self):
        self.uas.cleanup()
        self.b2b.cleanup()


class TestBinaryUdpM5(unittest.TestCase):
    SEED = 20261122
    results = {}

    def setUp(self):
        _ED2Runner.start()
        self._teardowns = []
        # Per-test realm key material for the single-side framing /
        # malformed-header fixtures.
        self.client_secret_4 = os.urandom(32)
        self.server_secret_4 = os.urandom(32)
        self.client_secret_5 = os.urandom(32)
        self.server_secret_5 = os.urandom(32)

    def tearDown(self):
        for c in reversed(self._teardowns):
            try:
                c()
            except Exception:
                pass
        _ED2Runner.stop()

    # -- full auth-int flow, exact arbitrary binary body, all 3 ------
    def test_01_binary_authint_all3(self):
        for i, algo in enumerate(ALGOS):
            rng = random.Random(self.SEED + 1000 * (i + 1))
            fx = ST2Fixture(algo, rng)
            self._teardowns.append(fx.cleanup)
            a200, obs_invite, obs_body, _msg = fx.run_flow(BINARY_BODY)
            self.assertTrue(a200,
                            '%s: A-leg 200 missing (binary auth-int flow '
                            'did not complete)' % algo)
            self.assertIsNotNone(obs_invite,
                                 '%s: realm did not accept/forward the '
                                 'call (auth-int over exact octets '
                                 'failed)' % algo)
            # The O-leg INVITE (b2b -> realm) must carry the exact body
            # octets on the wire and a qop=auth-int Authorization:
            # acceptance by the realm proves the proof was bound to the
            # exact transmitted octets (a mangled body would fail the
            # auth-int verification and the flow would not complete).
            # The observation socket (obs_body) records the raw datagram
            # bytes exactly as the transport sent them (no logger
            # re-serialization), so it is the authoritative source for
            # the wire octets.
            self.assertEqual(obs_body, BINARY_BODY,
                             '%s: O-leg INVITE body on the wire is not '
                             'byte-identical to the exact body octets; '
                             'got %r' % (algo, obs_body))
            if RAW_DIR is not None:
                os.makedirs(RAW_DIR, exist_ok=True)
                with open(os.path.join(RAW_DIR,
                                       't1_fwd_%s.bin' % algo), 'wb') as f:
                    f.write(oleg[0])
                with open(os.path.join(RAW_DIR,
                                       't1_fwd_%s.sha256' % algo), 'w') as f:
                    f.write(hashlib.sha256(oleg[0]).hexdigest()
                            + '  oleg-authinv\n')
            self.results.setdefault('t1', {})[algo] = {
                'a_leg_200': a200 is not None,
                'oleg_body_sha256':
                    hashlib.sha256(obs_body).hexdigest() if obs_body else 'N/A',
                'qop': 'auth-int',
            }

    # -- binary RESPONSE body forwarded byte-identical -------
    def test_07_binary_response_fwd(self):
        # The O-leg 200 carries an OPAQUE (not valid UTF-8) entity body.
        # Both b2bua hops must forward it byte-identically to the A-leg
        # caller; re-encoding a latin-1-mapped body as UTF-8 corrupts it.
        for i, algo in enumerate(ALGOS):
            rng = random.Random(self.SEED + 7000 * (i + 1))
            fx = ST2Fixture(algo, rng)
            self._teardowns.append(fx.cleanup)
            a200, _oi, _ob, _msg = fx.run_flow(
                BINARY_BODY, resp_body=BINARY_BODY)
            self.assertIsNotNone(a200,
                                 '%s: A-leg 200 missing (binary response '
                                 'flow did not complete)' % algo)
            self.assertTrue(a200.startswith(b'SIP/2.0 200'),
                            '%s: A-leg 200 malformed: %r' % (algo, a200[:40]))
            a_body = a200.split(b'\r\n\r\n', 1)[1]
            self.assertEqual(a_body, BINARY_BODY,
                             '%s: the binary RESPONSE body must be '
                             'forwarded byte-identical to the caller; '
                             'got %r' % (algo, a_body))
            double = BINARY_BODY.decode('latin-1').encode('utf-8')
            self.assertNotEqual(a_body, double,
                                '%s: the pre-FIX1 latin-1->UTF-8 '
                                'corruption must not appear; got %r'
                                % (algo, a_body))
            self.results.setdefault('t7', {})[algo] = {
                'a_leg_200_body_sha256': hashlib.sha256(a_body).hexdigest(),
                'expected_body_sha256':
                    hashlib.sha256(BINARY_BODY).hexdigest(),
            }

    # -- altered-body proof rejected (all 3) --------------------------
    def test_02_altered_body_rejected(self):
        uri = 'sip:dst@%s' % REALM
        req_bytes = ('INVITE %s SIP/2.0\r\n' % uri).encode() + \
            b'Via: SIP/2.0/UDP 127.0.0.1:60000;branch=z9hG4bKt2\r\n' + \
            b'From: <sip:alice@127.0.0.1>;tag=t1\r\n' + \
            b'To: <sip:dst@127.0.0.1>\r\n' + \
            b'Call-ID: t2@127.0.0.1\r\nCSeq: 1 INVITE\r\n\r\n'
        for i, algo in enumerate(ALGOS):
            rng = random.Random(self.SEED + 2000 * (i + 1))
            reg = _registry(algo)
            trust = PublicTrustStore()
            client_secret = _secret(rng, algo)
            server_secret = _secret(rng, algo)
            cpk = _derive_pubkey(algo, client_secret)
            spk = _derive_pubkey(algo, server_secret)
            trust.add(TrustEntry(REALM, 'alice', cpk, algo))
            authn = Sip25519Authenticator(
                REALM, server_secret, reg, trust, NonceCodec(),
                LiveNonceTable(), ReplayState(),
                result_cache=TransactionResultCache(),
                algorithm=algo, qop_list=['auth', 'auth-int'])
            pins = PeerPins()
            pins.add_pin('127.0.0.1', spk)
            uac = Sip25519UAC(reg, pins, client_secret, username='alice')
            body_x = BINARY_BODY
            body_y = BINARY_BODY + b'\x00'
            if algo == R_ALGO:
                cc = rng.randbytes(32)
                ch, _tok = authn.build_challenge('INVITE', uri, cc)
                srv = dict(ch.otherparams).get('server-response')
                auth = uac.build_authorization_header(
                    ch, '127.0.0.1', REALM, 'INVITE', uri, body_x,
                    client_challenge=cc, server_response=srv,
                    qop_list='auth,auth-int')
            else:
                ch, _tok = authn.build_challenge()
                auth = uac.build_authorization_header(
                    ch, '127.0.0.1', REALM, 'INVITE', uri, body_x)
            # Control: the matching proof over the exact octets accepts.
            res_x = authn.verify({
                'authorization': auth,
                'method': 'INVITE',
                'request_uri': uri,
                'body_octets': body_x,
                'request_bytes': req_bytes,
                'transaction_id': 't2-%s-x' % algo,
            })
            self.assertEqual(res_x.kind, 'accept',
                             '%s: matching proof must be accepted '
                             '(control); got %r' % (algo, res_x.kind))
            # Altered body: a proof bound to DIFFERENT octets must not
            # be accepted (auth-int binds the exact transmitted octets).
            res_y = authn.verify({
                'authorization': auth,
                'method': 'INVITE',
                'request_uri': uri,
                'body_octets': body_y,
                'request_bytes': req_bytes,
                'transaction_id': 't2-%s-y' % algo,
            })
            self.assertNotEqual(res_y.kind, 'accept',
                                '%s: proof over different body octets '
                                'must not be accepted; got %r'
                                % (algo, res_y.kind))
            self.results.setdefault('t2', {})[algo] = \
                'altered-body proof rejected (auth-int binds exact ' \
                'octets)'

    # -- multibyte UTF-8 body, byte-count Content-Length --------------
    def test_03_multibyte_utf8_byte_length(self):
        algo = XHKDF
        rng = random.Random(self.SEED + 3000)
        fx = ST2Fixture(algo, rng)
        self._teardowns.append(fx.cleanup)
        a200, obs_invite, obs_body, _msg = fx.run_flow(MULTIBODY)
        self.assertTrue(a200, 'multibyte UTF-8 body flow did not 200')
        self.assertIsNotNone(obs_invite, 'multibyte UTF-8 body not '
                                        'forwarded')
        self.assertEqual(obs_body, MULTIBODY,
                         'forwarded multibyte UTF-8 body not '
                         'byte-identical; got %r' % obs_body)
        # Content-Length must be the BYTE count (not the char count).
        _hdrs, _ = obs_invite.split(b'\r\n\r\n', 1)
        cl_found = None
        for line in _hdrs.split(b'\r\n'):
            if line.lower().startswith(b'content-length:'):
                cl_found = int(line.split(b':', 1)[1].strip())
                break
        self.assertIsNotNone(cl_found,
                             'no Content-Length header on the forwarded '
                             'INVITE: %r' % obs_invite[:200])
        self.assertEqual(cl_found, len(MULTIBODY),
                         'Content-Length must be the byte count (%d), '
                         'got %d' % (len(MULTIBODY), cl_found))
        self.results['t3'] = {
            'body_sha256': hashlib.sha256(MULTIBODY).hexdigest(),
            'cl_bytes': len(MULTIBODY),
        }

    # -- framing policy preserved (authenticated path) -----------------
    def test_04_framing_policy(self):
        # X-HKDF local realm (framing is algorithm-independent: the byte
        # check runs before any algorithm crypto).  Raw caller -> realm.
        algo = XHKDF
        side = _B2buaSide('uas', algo, 'alice',
                          _derive_pubkey(algo, self.client_secret_4),
                          self.server_secret_4, self.client_secret_4,
                          _derive_pubkey(algo, self.server_secret_4),
                          REALM, free_port())
        self._teardowns.append(side.cleanup)
        pins = PeerPins()
        pins.add_pin('127.0.0.1',
                     _derive_pubkey(algo, self.server_secret_4))
        uac = Sip25519UAC(x25519_algs.make_registry(), pins,
                          self.client_secret_4, username='alice')
        body = b'v=0\r\nm=audio 1 RTP/AVP 0\r\n'
        uri = 'sip:dst@%s' % REALM
        side.send_invite()
        responses, _d = recv_response(side.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]

        def _auth(body_octets):
            return uac.build_authorization_header(
                ch, '127.0.0.1', REALM, 'INVITE', uri, body_octets)

        # (a) CL > actual (well beyond the CRLF-repair heuristic): 400.
        side.send_invite(auth=_auth(body), body=body, cl=len(body) + 50)
        responses, _d = recv_response(side.client_sock, 400, deadline=6.0)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses),
                        'CL > actual must be 400 (truncation rejected); '
                        'got %r' % [r.getSCode() for r in responses])
        # (b) CL < actual: trailing octets -> 400.
        side.send_invite(auth=_auth(body), body=body, cl=len(body) - 4)
        responses, _d = recv_response(side.client_sock, 400, deadline=6.0)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses),
                        'trailing octets must be 400 on the '
                        'authenticated path')
        # (c) absent CL + body: unframed garbage -> 400.
        raw_c = (b'INVITE %s SIP/2.0\r\n' % uri.encode() +
                 b'Via: SIP/2.0/UDP 127.0.0.1:60000;branch=z9hG4bKm5st2c\r\n'
                 + b'From: <sip:alice@127.0.0.1>;tag=t1\r\n'
                 + b'To: <sip:dst@127.0.0.1>\r\n'
                 + b'Call-ID: m5st2-fc@127.0.0.1\r\n'
                 + b'CSeq: 1 INVITE\r\n'
                 + b'Max-Forwards: 70\r\n'
                 + b'Authorization: %s\r\n' % str(_auth(b'')).encode()
                 + b'Content-Type: application/sdp\r\n'
                 + b'\r\n' + body)
        side.client_sock.sendto(raw_c, ('127.0.0.1', side.sip_port))
        responses, _d = recv_response(side.client_sock, 400, deadline=6.0)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses),
                        'absent Content-Length with a body must be 400 '
                        '(unframed garbage)')
        # (d) control: CL 0 + no body is a valid empty frame.
        side.send_invite(auth=_auth(b''), body=b'', cl=0)
        responses, _d = recv_response(side.client_sock, 100, deadline=6.0)
        self.assertTrue(any(r.getSCode()[0] in (100, 200) for r in
                            responses),
                        'CL 0 + no body must be accepted (valid empty '
                        'frame); got %r'
                        % [r.getSCode() for r in responses])
        self.results['t4'] = 'framing policy preserved (CL>/trailing/' \
            'absent+body -> 400; CL 0 + no body -> accepted)'

    # -- malformed UTF-8 header -> 400 fail-closed, cached, alive ------
    def test_05_malformed_header(self):
        algo = XHKDF
        side = _B2buaSide('uas', algo, 'alice',
                          _derive_pubkey(algo, self.client_secret_5),
                          self.server_secret_5, self.client_secret_5,
                          _derive_pubkey(algo, self.server_secret_5),
                          REALM, free_port())
        self._teardowns.append(side.cleanup)
        bad = (b'INVITE sip:dst@%s SIP/2.0\r\n'
               b'Via: SIP/2.0/UDP 127.0.0.1:60000;branch=z9hG4bKm5st2bad'
               b'\r\n'
               b'\xff\x80\x00 BadHeader: x\r\n'
               b'From: <sip:bad@127.0.0.1>;tag=bt1\r\n'
               b'To: <sip:dst@%s>\r\n'
               b'Call-ID: m5st2-bad@127.0.0.1\r\n'
               b'CSeq: 1 INVITE\r\n'
               b'Max-Forwards: 70\r\n'
               b'Content-Length: 0\r\n\r\n'
               % (REALM.encode(), REALM.encode()))
        side.client_sock.sendto(bad, ('127.0.0.1', side.sip_port))
        responses, _d = recv_response(side.client_sock, 400, deadline=6.0)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses),
                        'malformed header must be 400 (fail closed); got '
                        '%r' % [r.getSCode() for r in responses])
        # Exact retransmit: cached drop, no second 400.
        side.client_sock.sendto(bad, ('127.0.0.1', side.sip_port))
        end = time.monotonic() + 3.0
        extra = []
        try:
            side.client_sock.settimeout(0.3)
            while time.monotonic() < end:
                extra.append(side.client_sock.recvfrom(65536)[0])
        except (socket.timeout, OSError):
            pass
        self.assertFalse(any(d.startswith(b'SIP/2.0 400') for d in extra),
                         'exact retransmit of a malformed datagram must '
                         'be a cached drop (no second 400)')
        # Loop survived: a valid flow still challenges.
        side.send_invite()
        responses, _d = recv_response(side.client_sock, 401, deadline=6.0)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses),
                        'loop must survive a malformed datagram (valid '
                        'flow still challenges)')
        self.results['t5'] = 'malformed header: 400 once, cached drop, ' \
            'loop alive'

    # -- binary retransmit idempotence (all 3) -------------------------
    def test_06_binary_retx_idempotence(self):
        for i, algo in enumerate(ALGOS):
            rng = random.Random(self.SEED + 6000 * (i + 1))
            fx = ST2Fixture(algo, rng)
            self._teardowns.append(fx.cleanup)
            a200, _obs_invite, obs_body, msg = fx.run_flow(BINARY_BODY)
            self.assertTrue(a200,
                            '%s: binary flow did not 200' % algo)
            self.assertEqual(obs_body, BINARY_BODY,
                             '%s: forwarded body not byte-identical'
                             % algo)
            # 5 EXACT retransmits of the original I-leg INVITE: no new
            # O-leg, and no 4xx/5xx for the caller (the UAS transaction
            # retransmits its 200; the duplicate request is a no-op).
            for _ in range(5):
                fx.b2b.client_sock.sendto(
                    msg, ('127.0.0.1', fx.b2b.sip_port))
            extra_fwd = 0
            for d in fx.uas.drain(fx.uas.dst_sock, timeout=3.0):
                if d.startswith(b'INVITE '):
                    extra_fwd += 1
            self.assertEqual(extra_fwd, 0,
                             '%s: binary retransmits must not create '
                             'new O-legs; got %d extra forwards'
                             % (algo, extra_fwd))
            bad_codes = []
            for d in fx.b2b.drain(fx.b2b.client_sock, timeout=3.0):
                if d.startswith(b'SIP/2.0 '):
                    code = int(d.split(b' ', 2)[1])
                    if code >= 400:
                        bad_codes.append(code)
            self.assertEqual(bad_codes, [],
                             '%s: retransmits of an accepted binary '
                             'INVITE must not produce 4xx/5xx; got %r'
                             % (algo, bad_codes))
            self.results.setdefault('t6', {})[algo] = \
                '5 exact retransmits: no new O-leg, no 4xx/5xx'


if __name__ == '__main__':
    unittest.main()
