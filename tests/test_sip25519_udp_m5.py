# -*- coding: utf-8 -*-
"""Real-UDP retransmission, downgrade-abort, and binary-body checks.

Exercises X25519-HKDF-SHA256, X25519-HMAC-SHA256, and
R25519-SCHNORR-SHA256 using loopback UDP and fixed small counts.

Byte-identical retransmissions must reuse cached verification and responses
without repeated crypto, forwarding, or RADIUS operations. Reusing a proof
under a new transaction identity must fail without disturbing the original
transaction. Classic-only 401 and 407 challenges must not trigger downgrade
or client-secret operations.

Malformed UTF-8 headers must produce at most one correlated 400 per request;
malformed responses must never trigger response loops. The event loop must
survive malformed traffic. Opaque binary bodies remain valid and auth-int
must bind their exact octets, as required by RFC 3261 section 7.3.

Captured outcomes are written only when SIP25519_VALIDATION_OUTPUT_DIR is set.
"""
import base64
import hashlib
import json
import os
import random
import re
import shutil
import socket
import tempfile
import threading
import time
import unittest
from tests.sip25519_test_support import RISTRETTO_AVAILABLE

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..'))

from sippy.Core.EventDispatcher import ED2
from sippy.MyConfigParser import MyConfigParser
from sippy.SipTransactionManager import SipTransactionManager
from sippy.SipMsg import SipMsg, WireHeaderError
from sippy.b2bua import CallMap, B2BRoute
from sippy.SipRequest import SipRequest
from sippy.SipHeader import SipHeader
from sippy.SipWWWAuthenticate import SipWWWAuthenticate
from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519 import x25519_hmac_algs
if RISTRETTO_AVAILABLE:
    from sippy.Security.Sip25519 import ristretto_schnorr as R
else:
    R = None
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.auth_flow import (
    ReplayState, TransactionResultCache, Sip25519Authenticator)
from tests.test_sip25519_uas import (
    make_invite, recv_response, free_port, FakeLogger, _StubRadius)
from tests.test_sip25519_uac import _ED2Runner, make_clientkey, make_peerkeyfile
if RISTRETTO_AVAILABLE:
    from tests.test_sip25519_r25519_uac import (
        RB2b, r_scalar, make_r_clientkey, make_r_peerkeyfile, R_ALGO, REALM)
else:
    RB2b = r_scalar = make_r_clientkey = make_r_peerkeyfile = None
    R_ALGO = 'R25519-SCHNORR-SHA256'
    REALM = 'st2-realm.example'

XHKDF = x25519_algs.ALGORITHM
XHMAC = x25519_hmac_algs.ALGORITHM
ALGOS = (XHKDF, XHMAC) + ((R_ALGO,) if RISTRETTO_AVAILABLE else ())
SDP_ASCII = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
BINARY_TAIL = b'\x00\xff\x80'
STORM_N = 20

OUT_DIR_ENV = 'SIP25519_VALIDATION_OUTPUT_DIR'
# Write artifacts only to the explicitly configured output directory.
# Default test runs write nothing.
RAW_DIR = os.path.abspath(os.environ[OUT_DIR_ENV]) \
    if os.environ.get(OUT_DIR_ENV) else None


def _unparsed400_from(text):
    """Minimal 400 echoing correlatable fields (mirror of the
    production helper shape)."""
    try:
        callid = from_ = to_ = cseq = via = None
        for line in text.split('\r\n'):
            low = line.lower()
            if low.startswith('call-id:') and callid is None:
                callid = line.split(':', 1)[1].strip()
            elif low.startswith('from:') and from_ is None:
                from_ = line.split(':', 1)[1].strip()
            elif low.startswith('to:') and to_ is None:
                to_ = line.split(':', 1)[1].strip()
            elif low.startswith('cseq:') and cseq is None:
                cseq = line.split(':', 1)[1].strip()
            elif low.startswith('via:') and via is None:
                via = line.split(':', 1)[1].strip()
        if not (callid and from_ and to_ and cseq):
            return None
        hdrs = ['SIP/2.0 400 Bad Request']
        if via is not None:
            hdrs.append('Via: %s' % via)
        hdrs += ['From: %s' % from_, 'To: %s' % to_,
                 'Call-ID: %s' % callid, 'CSeq: %s' % cseq,
                 'Content-Length: 0', '']
        from sippy.SipResponse import SipResponse
        return SipResponse('\r\n'.join(hdrs))
    except Exception:
        return None


class XB2b(object):
    """X25519 (HKDF/HMAC) b2bua client fixture; mirrors the
    RB2b (R25519) fixture for the X wire tokens (same config shape,
    no require_server_proof -- X has no server proof)."""

    def __init__(self, target_sip_port, client_secret, server_pubkey,
                 algo, username=None):
        self.sip_port = free_port()
        self.tmpdir = tempfile.mkdtemp(prefix='m5-x-b2b-')
        self.clientkey = make_clientkey(self.tmpdir, client_secret)
        self.peerkeyfile = make_peerkeyfile(self.tmpdir, '127.0.0.1',
                                            server_pubkey)
        self.username = username
        self.cfg = MyConfigParser()
        self.cfg['auth_enable'] = False
        self.cfg['digest_auth'] = False
        self.cfg['acct_enable'] = False
        self.cfg['start_acct_enable'] = False
        self.cfg['keepalive_ans'] = 300
        self.cfg['keepalive_orig'] = 300
        self.cfg['_uaname'] = 'm5-x-b2b'
        self.cfg['_pass_headers'] = ()
        self.cfg['_sip_address'] = '127.0.0.1'
        self.cfg['_sip_port'] = self.sip_port
        self.cfg['_sip_logger'] = FakeLogger()
        self.cfg['_radius_client'] = _StubRadius()
        route = B2BRoute('dst@127.0.0.1:%d' % target_sip_port)
        route.pass_auth = False
        self.cfg['_static_routes'] = {'': route}
        self.cfg.add_section('sip25519')
        self.cfg.set('sip25519', 'clientkey', self.clientkey)
        self.cfg.set('sip25519', 'peerkeyfile', self.peerkeyfile)
        self.cfg.set('sip25519', 'algos', algo)
        if username:
            self.cfg.set('sip25519', 'username', username)
        self.tm = SipTransactionManager(self.cfg)
        self.cfg['_sip_tm'] = self.tm
        self.callmap = CallMap(self.cfg)
        self.cfg['_cmap'] = self.callmap
        self.tm.req_cb = self.callmap.recvRequest
        self._sent = 0
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(('127.0.0.1', 0))
        self.client_port = self.client_sock.getsockname()[1]

    def send_invite(self, body=b'', branch=None, cseq=1, uri=None):
        self._sent += 1
        branch = branch or ('z9hG4bKm5xb-%d' % self._sent)
        uri = uri or ('sip:dst@%s' % REALM)
        msg = make_invite(uri, 'm5xb-call-%d@127.0.0.1' % self._sent,
                          branch, cseq, self.client_port, body=body)
        self.client_sock.sendto(msg, ('127.0.0.1', self.sip_port))
        return msg, uri, branch

    def stop(self):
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


class UDPResponder(object):
    """Loopback-UDP sip25519 responder for one algorithm and server scope.

    Mirrors production ingress: strict UTF-8 headers, opaque body octets,
    then SipRequest and Sip25519Authenticator.verify(). Malformed headers
    yield one clean 400 followed by cached drops. Count crypto verification
    calls so retransmission deduplication is observable (one verification
    for N byte-identical retransmissions)."""

    def __init__(self, algo, server_secret, client_pubkey, identity,
                 qop_list=('auth', 'auth-int'), classic401=False,
                 classic407=False):
        self.algo = algo
        self.classic401 = classic401
        self.classic407 = classic407
        if algo == R_ALGO:
            reg = R.make_r25519_registry()
        elif algo == XHMAC:
            reg = x25519_hmac_algs.make_hmac_registry()
        else:
            reg = x25519_algs.make_registry()
        trust = PublicTrustStore()
        trust.add(TrustEntry(REALM, identity, client_pubkey, algo))
        self.authn = Sip25519Authenticator(
            REALM, server_secret, reg, trust, NonceCodec(),
            LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(), algorithm=algo,
            qop_list=list(qop_list))
        self.strategy = reg.get(algo)
        self.crypto_calls = 0
        self._orig_verify = self.strategy.verify

        def _spied_verify(*a, **k):
            self.crypto_calls += 1
            return self._orig_verify(*a, **k)

        self.strategy.verify = _spied_verify
        self.skt = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.skt.bind(('127.0.0.1', 0))
        self.port = self.skt.getsockname()[1]
        self.requests = []
        self.codes = []
        self.verify_kinds = []
        self.responses = []
        self.accepted = None
        self.accepted_count = 0
        self.twos = 0
        self.decode_drops = []
        self._running = True
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _tx(self, req):
        return '%s|%s|%s' % (
            req.getHFBody('via').getBranch(),
            str(req.getHFBody('call-id')),
            req.getHFBody('cseq').getCSeqNum())

    def _challenge(self, req, addr, cc=None):
        if self.algo == R_ALGO and cc is not None:
            hdr, _tok = self.authn.build_challenge('INVITE',
                                                   str(req.getRURI()), cc)
        else:
            hdr, _tok = self.authn.build_challenge()
        resp = req.genResponse(401, 'Unauthorized')
        self._tag_to(resp, req)
        resp.appendHeader(SipHeader(name='www-authenticate', body=hdr))
        self.skt.sendto(str(resp).encode('utf-8'), addr)

    @staticmethod
    def _tag_to(resp, req):
        """A UAS response must carry a To tag (RFC 3261 8.1.1.7); b2bua
        rejects a tag-less 200 (502).  Deterministic per O-leg
        transaction (branch-derived) so byte-identical retransmissions
        receive byte-identical 200s -- the shape of a real UAS's
        cached response for the same dialog."""
        to = resp.getHFBody('to')
        if to is not None and to.getTag() is None:
            branch = req.getHFBody('via').getBranch()
            to.address.setParam(
                'tag', hashlib.sha256(branch.encode('latin-1')).hexdigest()
                [:16])
        return resp

    @staticmethod
    def _is_pre(h):
        if h is None or h.algorithm != R_ALGO:
            return False
        if h.nonce is not None or \
           h.response is not None:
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
            if not data.startswith(b'INVITE '):
                continue
            self.requests.append(data)
            # Production ingress: split at the header terminator
            # -- header part strict UTF-8 (malformed -> clean 400 +
            # cached drop, mirroring SipTransactionManager.handleIncoming),
            # entity body arbitrary octets carried losslessly.
            try:
                text, bwo = SipMsg.split_wire_datagram(data)
            except WireHeaderError:
                self.decode_drops.append(
                    hashlib.sha256(data).hexdigest())
                resp = _unparsed400_from(
                    data.decode(errors='backslashreplace'))
                if resp is not None:
                    self.codes.append('400')
                    self.skt.sendto(str(resp).encode('utf-8'), addr)
                continue
            try:
                # Upstream master's SipRequest splits a raw datagram itself
                # (SipMsg(buf) -> split_wire_datagram); there is no
                # body_wire_octets keyword.  Pass the whole datagram so the
                # body octets are carried losslessly exactly as the transport
                # did.
                req = SipRequest(data)
                body = bwo if bwo is not None else b''
            except Exception:
                self.codes.append('parse-drop')
                continue
            auth = (req.getHFBody('authorization')
                    if req.countHFs('authorization') > 0 else None)
            if self.classic401 or self.classic407:
                # MITM / classic-only endpoint: always classic Digest
                # (no sip25519 algorithm advertised); 401 =
                # www-authenticate, 407 = proxy-authenticate.
                code = 407 if self.classic407 else 401
                hname = 'proxy-authenticate' if self.classic407 \
                    else 'www-authenticate'
                resp = req.genResponse(code,
                                       'Proxy Authentication Required'
                                       if self.classic407
                                       else 'Unauthorized')
                self._tag_to(resp, req)
                resp.appendHeader(SipHeader(
                    name=hname,
                    body=SipWWWAuthenticate(realm=REALM,
                                            nonce='cafe%d' % len(self.requests),
                                            algorithm='MD5')))
                self.codes.append('%d-classic' % code)
                self.skt.sendto(str(resp).encode('utf-8'), addr)
                continue
            if self._is_pre(auth):
                self.codes.append('401-pre')
                self._challenge(req, addr, self._cc_bytes(auth))
                continue
            if auth is None or auth.response is None:
                self.codes.append('401')
                self._challenge(req, addr, None)
                continue
            res = self.authn.verify({
                'authorization': auth,
                'method': 'INVITE',
                'request_uri': str(req.getRURI()),
                'body_octets': body,
                'request_bytes': data,
                'transaction_id': self._tx(req),
            })
            self.verify_kinds.append(res.kind)
            if res.kind == 'accept':
                self.accepted_count += 1
                self.accepted = data
                self.codes.append('200')
                self.twos += 1
                ok = str(self._tag_to(req.genResponse(200, 'OK'), req)) \
                    .encode('utf-8')
                self.responses.append(ok)
                self.skt.sendto(ok, addr)
            elif res.kind == 'challenge':
                self.codes.append('401-re')
                self._challenge(req, addr, None)
            else:
                self.codes.append('403')
                self.skt.sendto(
                    str(self._tag_to(req.genResponse(403, 'Forbidden'),
                                     req)).encode('utf-8'),
                    addr)

    def stop(self):
        self._running = False
        self._t.join(2.0)
        try:
            self.skt.close()
        except OSError:
            pass


def _secret_op_spy(algo):
    """Wrap the client-side secret operation (crypto proof generation)
    for the algorithm; returns (restore_fn, counter_list)."""
    counter = []
    if algo == R_ALGO:
        orig = R.make_uac_proof
        R.make_uac_proof = (lambda *a, **k: (
            counter.append(1), orig(*a, **k))[1])
    elif algo == XHMAC:
        orig = x25519_hmac_algs.compute_z
        x25519_hmac_algs.compute_z = (lambda *a, **k: (
            counter.append(1), orig(*a, **k))[1])
    else:
        orig = x25519_algs.compute_z
        x25519_algs.compute_z = (lambda *a, **k: (
            counter.append(1), orig(*a, **k))[1])

    def restore():
        if algo == R_ALGO:
            R.make_uac_proof = orig
        elif algo == XHMAC:
            x25519_hmac_algs.compute_z = orig
        else:
            x25519_algs.compute_z = orig

    return restore, counter


def send_a_leg_ack(sock, sip_port, branch, call_id, cseq, to_tag,
                   from_tag):
    """Caller-side ACK for the A-leg INVITE 200 (stops b2bua UAS
    retransmit; a real SIP caller always ACKs)."""
    msg = (
        'ACK sip:dst@%s SIP/2.0\r\n'
        'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s\r\n'
        'Max-Forwards: 70\r\n'
        'From: <sip:alice@127.0.0.1>;tag=%s\r\n'
        'To: <sip:dst@%s>;tag=%s\r\n'
        'Call-ID: %s\r\n'
        'CSeq: %d ACK\r\n'
        '\r\n' % (REALM, sock.getsockname()[1], branch, from_tag, REALM,
                  to_tag, call_id, cseq))
    sock.sendto(msg.encode('utf-8'), ('127.0.0.1', sip_port))


class TestUdpM5(unittest.TestCase):
    SEED = 20261121
    results = {}

    def setUp(self):
        _ED2Runner.start()
        self._teardowns = []

    def tearDown(self):
        for c in reversed(self._teardowns):
            try:
                c()
            except Exception:
                pass
        _ED2Runner.stop()

    # ------------------------------------------------------------------
    def _client_for(self, algo, port, client_secret, server_pubkey):
        if algo == R_ALGO:
            b2b = RB2b(port, client_secret, server_pubkey,
                       require_server_proof=True)
            self._teardowns.append(b2b.cleanup)
        else:
            b2b = XB2b(port, client_secret, server_pubkey, algo)
            self._teardowns.append(b2b.stop)
        return b2b

    def _keys_for(self, algo, rng):
        if algo == R_ALGO:
            ss, cs = r_scalar(rng), r_scalar(rng)
            spk = R.derive_public_key(ss)
            cpk = R.derive_public_key(cs)
        else:
            ss, cs = rng.randbytes(32), rng.randbytes(32)
            spk = x25519_algs.derive_public_key(ss)
            cpk = x25519_algs.derive_public_key(cs)
        return ss, cs, spk, cpk

    def test_01_storm(self):
        for i, algo in enumerate(ALGOS):
            rng = random.Random(self.SEED + 1000 * (i + 1))
            ss, cs, spk, cpk = self._keys_for(algo, rng)
            resp = UDPResponder(algo, ss, cpk, 'alice')
            self._teardowns.append(resp.stop)
            b2b = self._client_for(algo, resp.port, cs, spk)
            b2b.send_invite()
            # Read the first A-leg 200 (the storm has not started yet).
            first = None
            end = time.monotonic() + 10.0
            while first is None and time.monotonic() < end:
                try:
                    d, _ = b2b.client_sock.recvfrom(65536)
                    if d.startswith(b'SIP/2.0 200'):
                        first = d
                except (socket.timeout, OSError):
                    pass
            self.assertIsNotNone(first,
                                 '%s: initial flow did not 200; codes=%r'
                                 % (algo, resp.codes))
            # Parse the A-leg identifiers from the 200 itself so the ACK
            # matches whatever branch/Call-ID the fixture used (XB2b and
            # RB2b differ).
            m = re.search(rb'To: [^\r\n]*;tag=([^\s,]+)', first)
            m_via = re.search(rb'Via: [^\r\n]*;branch=([^\s;]+)', first)
            m_cid = re.search(rb'Call-ID: ([^\r\n]+)', first)
            m_cseq = re.search(rb'CSeq: (\d+) INVITE', first)
            m_from = re.search(rb'From: [^\r\n]*;tag=([^\s,]+)', first)
            for mm in (m, m_via, m_cid, m_cseq, m_from):
                self.assertIsNotNone(mm, '%s: A-leg 200 lacks a needed '
                                        'field; first=%r' % (algo,
                                                              first[:200]))
            to_tag = m.group(1).decode('latin-1')
            # ACK it: a real caller ACKs; this stops the UAS retransmit
            # artifact so the storm window count is exact.
            send_a_leg_ack(b2b.client_sock, b2b.sip_port,
                           m_via.group(1).decode('latin-1'),
                           m_cid.group(1).decode('latin-1'),
                           int(m_cseq.group(1)), to_tag,
                           m_from.group(1).decode('latin-1'))
            b2b.client_sock.settimeout(0.5)
            try:
                while True:
                    b2b.client_sock.recvfrom(65536)
            except (socket.timeout, OSError):
                pass
            auth_bytes = resp.accepted
            self.assertIsNotNone(auth_bytes,
                                 '%s: no accepted request captured' % algo)
            # Storm: STORM_N byte-identical retransmissions of the
            # accepted O-leg request (same tx identity, same branch).
            for _ in range(STORM_N):
                b2b.client_sock.sendto(auth_bytes,
                                       ('127.0.0.1', resp.port))
            end = time.monotonic() + 10.0
            while (len(resp.requests) < 2 + STORM_N
                   and time.monotonic() < end):
                time.sleep(0.05)
            self.assertEqual(len(resp.requests), 2 + STORM_N,
                             '%s: storm not fully processed; n=%d'
                             % (algo, len(resp.requests)))
            # Caller side: exactly one cached 200 per duplicate, all
            # byte-identical to the server's cached 200 (no
            # amplification).  Any A-leg retransmit artifact (different
            # bytes) is counted separately and must be zero once the
            # ACK has stopped the UAS retransmit.
            oleg200 = []
            extra200 = 0
            end = time.monotonic() + 8.0
            while (len(oleg200) < STORM_N
                   and time.monotonic() < end):
                try:
                    d, _ = b2b.client_sock.recvfrom(65536)
                    if d.startswith(b'SIP/2.0 200'):
                        if d == resp.responses[0]:
                            oleg200.append(d)
                        else:
                            extra200 += 1
                except (socket.timeout, OSError):
                    pass
            self.assertEqual(len(oleg200), STORM_N,
                             '%s: expected %d cached server 200s for the '
                             'storm, got %d (extra=%d)'
                             % (algo, STORM_N, len(oleg200), extra200))
            self.assertEqual(extra200, 0,
                             '%s: no non-cached 200s may leak into the '
                             'storm window (ACK must have stopped the '
                             'UAS retransmit); got %d' % (algo, extra200))
            self.assertEqual(resp.crypto_calls, 1,
                             '%s: storm must verify crypto ONCE (result '
                             'cache hits), got %d'
                             % (algo, resp.crypto_calls))
            # accepted_count includes cache-hit accepts (the duplicates
            # are served from the cached result); crypto_calls above is
            # the "one forward effect" metric.
            self.assertEqual(len(resp.verify_kinds), 1 + STORM_N,
                             '%s: expected %d verify outcomes, got %d'
                             % (algo, 1 + STORM_N, len(resp.verify_kinds)))
            self.assertEqual(resp.verify_kinds,
                             ['accept'] * (1 + STORM_N),
                             '%s: kinds=%r (duplicates are cached '
                             'accepts, no re-verification)'
                             % (algo, resp.verify_kinds))
            self.assertEqual(b2b.cfg['_radius_client'].calls, [],
                             '%s: no RADIUS operations expected' % algo)
            self.assertGreater(len(resp.authn.result_cache), 0,
                               '%s: result cache must hold the accepted '
                               'transaction' % algo)
            # Replay: same proof, NEW transaction identity (new branch)
            # -- the attacker re-injection case.  The server must reject
            # it (replay), and the rejection must NOT disturb the
            # original transaction: re-transmitting the original accepted
            # request still gets the cached accept (no extra crypto).
            m = re.search(rb'branch=([^\s;]+)', auth_bytes)
            self.assertIsNotNone(m)
            replay = auth_bytes.replace(m.group(1),
                                        b'replay-%d' % self.SEED)
            b2b.client_sock.sendto(replay, ('127.0.0.1', resp.port))
            end = time.monotonic() + 10.0
            while (len(resp.requests) < 3 + STORM_N
                   and time.monotonic() < end):
                time.sleep(0.05)
            self.assertEqual(len(resp.requests), 3 + STORM_N,
                             '%s: replay request not seen; n=%d'
                             % (algo, len(resp.requests)))
            self.assertEqual(resp.verify_kinds[1 + STORM_N], 'challenge',
                             '%s: same proof under a NEW transaction must '
                             'be replay-rejected, got %r'
                             % (algo, resp.verify_kinds))
            # Original transaction must remain intact after the rejected
            # replay: re-transmit it and expect the cached accept with NO
            # new crypto verification.
            b2b.client_sock.sendto(auth_bytes, ('127.0.0.1', resp.port))
            end = time.monotonic() + 10.0
            while (len(resp.requests) < 4 + STORM_N
                   and time.monotonic() < end):
                time.sleep(0.05)
            self.assertEqual(len(resp.requests), 4 + STORM_N,
                             '%s: original retransmit after replay not '
                             'seen; n=%d' % (algo, len(resp.requests)))
            self.assertEqual(resp.verify_kinds[2 + STORM_N], 'accept',
                             '%s: original tx must still be a cached '
                             'accept after the rejected replay, got %r'
                             % (algo, resp.verify_kinds))
            self.assertEqual(resp.crypto_calls, 1,
                             '%s: the rejected replay + original '
                             'retransmit must add NO new crypto '
                             'verification; got %d'
                             % (algo, resp.crypto_calls))
            # The cached accept is still served to the caller (idempotent
            # end-to-end): drain for the SAME cached server 200 bytes
            # (the replay's 401 challenge, and any stray A-leg retransmit,
            # are drained, ignored).
            rec200 = None
            end = time.monotonic() + 8.0
            while rec200 is None and time.monotonic() < end:
                try:
                    d, _ = b2b.client_sock.recvfrom(65536)
                    if d.startswith(b'SIP/2.0 200') and \
                            d == resp.responses[0]:
                        rec200 = d
                except (socket.timeout, OSError):
                    pass
            self.assertIsNotNone(rec200,
                                 '%s: cached accept for the original '
                                 'retransmit did not reach the caller'
                                 % algo)
            self.results['storm'] = self.results.get('storm', {})
            self.results['storm'][algo] = {
                'seed': self.SEED + 1000 * (i + 1),
                'storm_n': STORM_N,
                'requests_total': len(resp.requests),
                'codes': resp.codes,
                'crypto_calls': resp.crypto_calls,
                'total_accepts_incl_cached': resp.accepted_count,
                'replay_rejected': resp.verify_kinds[1 + STORM_N] == 'challenge',
                'storm_200s_at_caller': len(oleg200),
                'extra_200s_in_storm_window': extra200,
                'server_200_sha256':
                    hashlib.sha256(resp.responses[0]).hexdigest(),
                'recovery_200_arrived': rec200 is not None,
                'post_replay_accept_same_cached':
                    rec200 == resp.responses[0],
                'radius_calls': len(b2b.cfg['_radius_client'].calls),
                'result_cache_len': len(resp.authn.result_cache),
                'auth_request_sha256':
                    hashlib.sha256(auth_bytes).hexdigest(),
                'replay_sha256': hashlib.sha256(replay).hexdigest(),
            }

    def test_02_downgrade(self):
        # BOTH classic-only MITM variants for all 3 algos: 401
        # (www-authenticate) and 407 (proxy-authenticate).  The abort
        # path is shared (algorithm-registration gate in the challenge
        # handler; no branch on 401 vs 407): no classic fallback, no
        # secret ops, no retry loop, never a 200.
        for i, algo in enumerate(ALGOS):
            rng = random.Random(self.SEED + 5000 * (i + 1))
            ss, cs, spk, cpk = self._keys_for(algo, rng)
            for mode in ('401', '407'):
                resp = UDPResponder(algo, ss, cpk, 'alice',
                                    classic401=(mode == '401'),
                                    classic407=(mode == '407'))
                self._teardowns.append(resp.stop)
                restore, counter = _secret_op_spy(algo)
                try:
                    b2b = self._client_for(algo, resp.port, cs, spk)
                    b2b.send_invite()
                    time.sleep(3.0)
                    # Drain A-leg responses.
                    b2b.client_sock.settimeout(0.5)
                    a_leg = []
                    try:
                        while True:
                            a_leg.append(
                                b2b.client_sock.recvfrom(65536)[0])
                    except (socket.timeout, OSError):
                        pass
                finally:
                    restore()
                self.assertEqual(len(resp.requests), 1,
                                 '%s/%s: exactly one O-leg request '
                                 'expected (no classic retry, no loop), '
                                 'got %d' % (algo, mode,
                                             len(resp.requests)))
                for raw in resp.requests:
                    self.assertNotIn(b'algorithm=MD5', raw,
                                     '%s/%s: classic Digest in client '
                                     'request' % (algo, mode))
                    self.assertNotIn(b'algorithm=md5', raw,
                                     '%s/%s: classic Digest in client '
                                     'request' % (algo, mode))
                if algo != R_ALGO:
                    self.assertNotIn(b'Authorization', resp.requests[0],
                                     '%s/%s: client sent an '
                                     'Authorization to a classic-only '
                                     'endpoint' % (algo, mode))
                self.assertTrue(
                    any(a.startswith((b'SIP/2.0 401', b'SIP/2.0 407'))
                        for a in a_leg),
                    '%s/%s: the classic %s challenge must be seen by '
                    'the client; a_leg=%r' % (algo, mode, mode,
                                              [a[:32] for a in a_leg]))
                self.assertFalse(
                    any(a.startswith(b'SIP/2.0 200') for a in a_leg),
                    '%s/%s: classic-only endpoint must never 200 this '
                    'client' % (algo, mode))
                self.assertEqual(counter, [],
                                 '%s/%s: NO client secret operation may '
                                 'run against a classic challenge '
                                 '(proof gate)' % (algo, mode))
                self.results['downgrade'] = self.results.get('downgrade',
                                                             {})
                self.results['downgrade'].setdefault(mode, {})[algo] = {
                    'seed': self.SEED + 5000 * (i + 1),
                    'requests_seen': len(resp.requests),
                    'codes': resp.codes,
                    'a_leg_datagrams':
                        [a[:32].decode('latin-1') for a in a_leg],
                    'secret_ops': len(counter),
                    'request_sha256':
                        hashlib.sha256(resp.requests[0]).hexdigest(),
                }

    def test_03_binary_body(self):
        # X-HKDF minimal real-UDP flow (auth-int offered).
        # Exact arbitrary-octet bodies are now carried losslessly
        # over the UDP transport (split at the header terminator; header
        # strict UTF-8, body opaque).  A binary body with VALID headers
        # completes the auth-int flow; only malformed HEADER text (or a
        # malformed response) is rejected fail-closed.
        algo = XHKDF
        rng = random.Random(self.SEED + 9000)
        ss, cs, spk, cpk = self._keys_for(algo, rng)

        # CONTROL: ASCII SDP body -> auth-int completes (200).
        resp_c = UDPResponder(algo, ss, cpk, 'alice')
        self._teardowns.append(resp_c.stop)
        b2b_c = self._client_for(algo, resp_c.port, cs, spk)
        b2b_c.send_invite(body=SDP_ASCII)
        r200, _ = recv_response(b2b_c.client_sock, 200, deadline=10.0)
        self.assertTrue(any(r.getSCode()[0] == 200 for r in r200),
                        'control (ASCII auth-int) must 200; codes=%r'
                        % resp_c.codes)
        self.assertIn(b'qop=auth-int', resp_c.accepted,
                      'control must use qop=auth-int with a body; got %r'
                      % resp_c.accepted[:200])
        # BINARY: same flow with a non-UTF-8 body tail (accepted).
        resp_b = UDPResponder(algo, ss, cpk, 'alice')
        self._teardowns.append(resp_b.stop)
        b2b_b = self._client_for(algo, resp_b.port, cs, spk)
        binary_msg, _uri, _branch = b2b_b.send_invite(
            body=SDP_ASCII + BINARY_TAIL)
        r200b, _ = recv_response(b2b_b.client_sock, 200, deadline=10.0)
        self.assertTrue(any(r.getSCode()[0] == 200 for r in r200b),
                        'M5 ST2: a binary body with valid headers must '
                        'complete (no more transport 400); codes=%r'
                        % resp_b.codes)
        self.assertIsNotNone(resp_b.accepted,
                             'binary flow must reach the sip25519 server;'
                             ' codes=%r' % resp_b.codes)
        _hdrs, fwd_body = resp_b.accepted.split(b'\r\n\r\n', 1)
        self.assertEqual(fwd_body, SDP_ASCII + BINARY_TAIL,
                         'forwarded O-leg body must be byte-identical; '
                         'got %r' % fwd_body)
        self.assertIn(b'qop=auth-int', resp_b.accepted,
                      'binary flow must use qop=auth-int over the exact '
                      'octets; got %r' % resp_b.accepted[:200])
        # Exact retransmit of the binary INVITE: cached drop at b2bua's
        # ingress (l1, then l2 after the rCachePurge flush), no
        # new O-leg, no crash.
        n_before = len(resp_b.requests)
        b2b_b.client_sock.sendto(binary_msg,
                                 ('127.0.0.1', b2b_b.sip_port))
        time.sleep(1.0)
        self.assertEqual(len(resp_b.requests), n_before,
                         'binary retransmit must be a cached drop, not a '
                         'new O-leg; got %d before, %d after'
                         % (n_before, len(resp_b.requests)))
        # Malformed HEADER text (non-UTF-8 in the header part) is still
        # rejected fail-closed: one clean 400, cached on exact
        # retransmit, and the loop survives.
        bad_hdr = (b'INVITE sip:dst@%s SIP/2.0\r\n'
                   b'Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbad\r\n'
                   b'\xff\x80\x00 BadHeader: x\r\n'
                   b'From: <sip:bad@127.0.0.1>;tag=bt1\r\n'
                   b'To: <sip:dst@%s>\r\n'
                   b'Call-ID: bad-call@127.0.0.1\r\n'
                   b'CSeq: 1 INVITE\r\n'
                   b'Max-Forwards: 70\r\n'
                   b'Content-Length: 0\r\n\r\n'
                   % (REALM.encode(), REALM.encode()))
        n_req_before = len(resp_b.requests)
        b2b_b.client_sock.sendto(bad_hdr, ('127.0.0.1', b2b_b.sip_port))
        a_leg = []
        end = time.monotonic() + 5.0
        try:
            b2b_b.client_sock.settimeout(0.5)
            while time.monotonic() < end:
                a_leg.append(b2b_b.client_sock.recvfrom(65536)[0])
        except (socket.timeout, OSError):
            pass
        got_400 = any(a.startswith(b'SIP/2.0 400') for a in a_leg)
        self.assertTrue(got_400,
                        'malformed header must get a clean 400 (fail '
                        'closed); a_leg=%r' % [a[:40] for a in a_leg])
        self.assertEqual(len(resp_b.requests), n_req_before,
                         'malformed header must never reach the '
                         'sip25519 server; got %d' % len(resp_b.requests))
        # Exact retransmit of the malformed datagram: cached drop, no
        # second 400.
        n_400 = sum(1 for a in a_leg if a.startswith(b'SIP/2.0 400'))
        b2b_b.client_sock.sendto(bad_hdr, ('127.0.0.1', b2b_b.sip_port))
        a_leg2 = []
        end = time.monotonic() + 4.0
        try:
            while time.monotonic() < end:
                a_leg2.append(b2b_b.client_sock.recvfrom(65536)[0])
        except (socket.timeout, OSError):
            pass
        n_400_2 = sum(1 for a in a_leg2 if a.startswith(b'SIP/2.0 400'))
        self.assertEqual(n_400_2, 0,
                         'exact retransmit of a malformed datagram must '
                         'be a cached drop (no second 400)')
        # ED2 survived: a subsequent VALID request on the same b2bua
        # must still complete.
        b2b_b.send_invite(body=SDP_ASCII)
        r200c, _ = recv_response(b2b_b.client_sock, 200, deadline=10.0)
        alive_200 = any(r.getSCode()[0] == 200 for r in r200c)
        self.assertTrue(alive_200,
                        'ED2 event loop must survive malformed and '
                        'binary datagrams')
        # Exact minimal repro, preserved (only when an explicit
        # output dir is given; never by default).
        if RAW_DIR is not None:
            os.makedirs(RAW_DIR, exist_ok=True)
            with open(os.path.join(RAW_DIR, 'binary_repro.bin'), 'wb') as f:
                f.write(binary_msg)
            sha = hashlib.sha256(binary_msg).hexdigest()
            with open(os.path.join(RAW_DIR, 'binary_repro.sha256'), 'w') as f:
                f.write(sha + '  binary_repro.bin\n')
        else:
            sha = hashlib.sha256(binary_msg).hexdigest()
        self.results['binary'] = {
            'seed': self.SEED + 9000,
            'control_ascii_authint': '200 (qop=auth-int verified)',
            'control_sha256':
                hashlib.sha256(resp_c.accepted).hexdigest(),
            'binary_repro_sha256': sha,
            'binary_flow': '200 (M5 ST2: exact-octet body accepted)',
            'binary_fwd_body_sha256':
                hashlib.sha256(SDP_ASCII + BINARY_TAIL).hexdigest(),
            'server_requests_seen': len(resp_b.requests),
            'malformed_header_400': got_400,
            'ed2_survived_and_next_invite_200': alive_200,
            'note': 'M5 ST2: exact arbitrary-octet bodies are carried '
                    'losslessly over the UDP transport (split at the '
                    'header terminator; header strict UTF-8, body opaque '
                    'with the exact octets retained).  Malformed HEADER '
                    'text is rejected fail-closed (one clean 400, cached '
                    'drop on exact retransmit, malformed responses never '
                    'answered).  binary_repro bytes are run-specific '
                    '(randomized ephemeral Via port); the sha256 above '
                    'is for the recorded run only; deterministic repro = '
                    'rerun this test with the recorded seed.'
        }

    def test_03b_malformed_response_guard(self):
        # Response-loop guard on split ingress:
        # a malformed RESPONSE (first line SIP/2.0 <status>, non-UTF-8
        # bytes) is NEVER answered with a 400 (answering a response would
        # invite response loops).
        algo = XHKDF
        rng = random.Random(self.SEED + 9100)
        ss, cs, spk, cpk = self._keys_for(algo, rng)
        resp = UDPResponder(algo, ss, cpk, 'alice')
        self._teardowns.append(resp.stop)
        b2b = self._client_for(algo, resp.port, cs, spk)
        bad_resp = (b'SIP/2.0 200 OK\r\n'
                    b'Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKresp\r\n'
                    b'\xff\x80 Bad: x\r\n'
                    b'From: <sip:bad@127.0.0.1>\r\n'
                    b'To: <sip:dst@%s>;tag=rt1\r\n'
                    b'Call-ID: bad-resp@127.0.0.1\r\n'
                    b'CSeq: 1 INVITE\r\n'
                    b'Content-Length: 0\r\n\r\n' % REALM.encode())
        b2b.client_sock.sendto(bad_resp, ('127.0.0.1', b2b.sip_port))
        a_leg = []
        end = time.monotonic() + 4.0
        try:
            b2b.client_sock.settimeout(0.5)
            while time.monotonic() < end:
                a_leg.append(b2b.client_sock.recvfrom(65536)[0])
        except (socket.timeout, OSError):
            pass
        self.assertFalse(any(a.startswith(b'SIP/2.0 400') for a in a_leg),
                         'a malformed RESPONSE must never be answered '
                         'with a 400 (no response loops); a_leg=%r'
                         % [a[:40] for a in a_leg])
        self.assertEqual(len(resp.requests), 0,
                         'a malformed response must never reach the '
                         'sip25519 server')

    def test_04_malformed_retx(self):
        # Malformed-header handling on split ingress:
        # 5 EXACT retransmits of one unprocessable REQUEST datagram
        # (non-UTF-8 bytes in the HEADER part; the entity body
        # is lossless, so only malformed header text is unprocessable)
        # -> exactly ONE correlated 400 (first only); duplicates dropped
        # per the stored cache entry; the drop survives the l1->l2
        # rCachePurge transition (l2 consulted); no O-leg is ever
        # created; the ED2 loop survives (a later valid flow completes).
        algo = XHKDF
        rng = random.Random(self.SEED + 11000)
        ss, cs, spk, cpk = self._keys_for(algo, rng)
        resp = UDPResponder(algo, ss, cpk, 'alice')
        self._teardowns.append(resp.stop)
        b2b = self._client_for(algo, resp.port, cs, spk)
        bad = (
            'INVITE sip:dst@127.0.0.1 SIP/2.0\r\n'
            'Via: SIP/2.0/UDP 127.0.0.1:60000;branch=z9hG4bKm5bad-1\r\n'
            'Max-Forwards: 70\r\n'
        ).encode('utf-8') + b'\xff\x80\x00 BadHeader: x\r\n' + (
            'From: <sip:alice@127.0.0.1>;tag=btag1\r\n'
            'To: <sip:dst@127.0.0.1>\r\n'
            'Call-ID: m5bad-1@127.0.0.1\r\n'
            'CSeq: 1 INVITE\r\n'
            'Content-Length: 0\r\n'
            '\r\n'
        ).encode('utf-8')
        # 5 exact retransmits of the first unprocessable request.
        for _ in range(5):
            b2b.client_sock.sendto(bad, ('127.0.0.1', b2b.sip_port))
        time.sleep(2.0)
        b2b.client_sock.settimeout(0.5)
        fourhundred = []
        try:
            while True:
                d, _ = b2b.client_sock.recvfrom(65536)
                if d.startswith(b'SIP/2.0 400'):
                    fourhundred.append(d)
        except (socket.timeout, OSError):
            pass
        self.assertEqual(len(fourhundred), 1,
                         'FIX1: 5 exact retransmits of one unprocessable '
                         'request must yield exactly ONE correlated 400; '
                         'got %d' % len(fourhundred))
        self.assertEqual(len(resp.requests), 0,
                         'FIX1: no O-leg may be created from an '
                         'unprocessable datagram')
        o_legs_after_malformed = len(resp.requests)
        # l1 -> l2 cache transition (periodic rCachePurge flush): the
        # drop must survive it (l2 consulted on the decode-error path).
        b2b.tm.rCachePurge()
        for _ in range(2):
            b2b.client_sock.sendto(bad, ('127.0.0.1', b2b.sip_port))
        time.sleep(1.5)
        b2b.client_sock.settimeout(0.5)
        extra = 0
        try:
            while True:
                d, _ = b2b.client_sock.recvfrom(65536)
                if d.startswith(b'SIP/2.0 400'):
                    extra += 1
        except (socket.timeout, OSError):
            pass
        self.assertEqual(extra, 0,
                         'FIX1: retransmits after the l1->l2 cache '
                         'transition must be dropped (l2 consulted); '
                         'got %d extra 400s' % extra)
        # Malformed RESPONSE datagram: never answered (no 400 loop).
        bad_resp = (
            'SIP/2.0 503 Service Unavailable\r\n'
            'Via: SIP/2.0/UDP 127.0.0.1:60000;branch=z9hG4bKm5bad-r\r\n'
            'From: <sip:dst@127.0.0.1>;tag=rtag1\r\n'
            'To: <sip:alice@127.0.0.1>;tag=btag1\r\n'
            'Call-ID: m5bad-r@127.0.0.1\r\n'
            'CSeq: 1 INVITE\r\n'
            'Content-Length: 3\r\n'
            '\r\n'
        ).encode('utf-8') + b'\xff\xfe\xfd'
        for _ in range(3):
            b2b.client_sock.sendto(bad_resp, ('127.0.0.1', b2b.sip_port))
        time.sleep(1.5)
        resp400 = 0
        b2b.client_sock.settimeout(0.5)
        try:
            while True:
                d, _ = b2b.client_sock.recvfrom(65536)
                if d.startswith(b'SIP/2.0 400'):
                    resp400 += 1
        except (socket.timeout, OSError):
            pass
        self.assertEqual(resp400, 0,
                         'FIX1: a malformed RESPONSE must never be '
                         'answered (response-loop guard); got %d 400s'
                         % resp400)
        # The event loop survived everything: a valid flow completes.
        b2b.send_invite(body=SDP_ASCII)
        r200, _ = recv_response(b2b.client_sock, 200, deadline=10.0)
        self.assertTrue(any(r.getSCode()[0] == 200 for r in r200),
                        'FIX1: ED2 loop must survive malformed '
                        'datagrams (next valid INVITE completes)')
        self.results['malformed_retx'] = {
            'seed': self.SEED + 11000,
            'retransmits': 5,
            'first_400s': len(fourhundred),
            'post_purge_400s': extra,
            'malformed_response_400s': resp400,
            'o_legs_after_malformed_datagrams': o_legs_after_malformed,
            'o_legs_after_final_liveness_invite': len(resp.requests),
            'loop_survived': True,
        }

    def test_99_dump(self):
        out = {
            'seed': self.SEED,
            'generated_at': time.time(),
            'scope': 'real loopback UDP only; fixed small counts '
                     '(storm ~20 duplicates, downgrade 1 request); '
                     'not a load test',
            'results': self.results,
        }
        if RAW_DIR is not None:
            os.makedirs(RAW_DIR, exist_ok=True)
            with open(os.path.join(RAW_DIR, 'udp_m5_counts.json'), 'w') as f:
                json.dump(out, f, indent=1)
        self.assertIn('storm', self.results)
        self.assertEqual(len(self.results['storm']), len(ALGOS))
        self.assertIn('downgrade', self.results)
        self.assertEqual(len(self.results['downgrade']), 2)
        for mode in ('401', '407'):
            self.assertEqual(len(self.results['downgrade'][mode]), len(ALGOS))
        self.assertIn('binary', self.results)
        self.assertIn('malformed_retx', self.results)


if __name__ == '__main__':
    unittest.main()
