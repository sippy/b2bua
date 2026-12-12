#
# End-to-end real-socket test of the B2BUA late-offer (draft section 13,
# revision-02) RUNTIME WIRING: an offerless authenticated INVITE (qop=
# auth-int over the exactly-empty body) is accepted by a 'local'
# sip25519 realm with late_offer=yes; the B2BUA's A-leg 2xx that carries
# the SDP late offer is observed to carry the Authentication-Info
# (accepted INVITE credentials unmodified + offer-proof), and the dialog
# ACK (INVITE credentials unmodified + answer-proof, reusing the same nc
# and cnonce) is verified by the B2BUA UAS.  A missing/forged answer-
# proof is observed to fail closed (the B2BUA tears the dialog down with
# a BYE).
#
# This exercises the FULL SIP transaction stack + UA/UAS state machines +
# the actual copy/parse/serialization of the multi-parameter auth headers
# over the wire (the unit tests in test_sip25519_late_offer.py cover the
# state logic directly).  The shared proof core is sip25519-km (covered
# by its own suite).

import base64
import hashlib
import os
import random
import socket
import tempfile
import time
import unittest

from sippy.MyConfigParser import MyConfigParser
from sippy.SipTransactionManager import SipTransactionManager
from sippy.b2bua import CallMap, B2BRoute
from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519 import x25519_hmac_algs
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry, \
    PeerPins
from sippy.Security.Sip25519.auth_flow import Sip25519UACAdapter
from sippy.Security.Sip25519 import late_offer as lo
from sippy.SipResponse import SipResponse
from sippy.SipWWWAuthenticate import SipWWWAuthenticate
from sip25519_km.late_offer import parse_digest_params, params_to_dict

from tests.test_sip25519_uac import (_ED2Runner, make_clientkey,
                                     free_port, FakeLogger, _StubRadius)
from tests.test_sip25519_uas import make_invite, recv_response

REALM = 'lo-e2e.test'
PEER = '127.0.0.1'
URI = 'sip:dst@%s' % REALM
USER = 'alice'
ALGO_HKDF = x25519_algs.ALGORITHM
ALGO_HMAC = x25519_hmac_algs.ALGORITHM

# The B-leg (O-leg) default offer the B2BUA originates with (the
# late_offer_sdp_file content); the B-side (observation socket) answers
# it, and that answer becomes the A-leg 2xx body -- the "late offer" the
# caller must answer in the dialog ACK.
O_LEG_OFFER = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
# The A-leg 2xx body (== the O-leg 200 body) = the late OFFER.
A_OFFER = b'v=0\r\no=- 7 7 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
# The caller's dialog-ACK body = the late ANSWER.
A_ANSWER = b'v=0\r\no=- 8 8 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'


class WireCapture(object):
    def __init__(self):
        self.wire = []

    def write(self, msg, data=None, *a, **k):
        if data is None:
            return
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


def _respond_invite(invite, tag='loe2e-fuas', body=b''):
    hdrs = {}
    for line in invite.split(b'\r\n'):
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
    return ('\r\n'.join(out).encode('latin-1') + b'\r\n\r\n' + body)


def _make_ack(invite_datagram, branch, to_tag, contact, body=b'',
              auth_wire=None):
    """A dialog ACK reusing the INVITE's branch (top Via branch) and
    CSeq, with a body (the late answer) and an optional Authorization
    (the INVITE credentials unmodified + answer-proof)."""
    hdrs = {}
    for line in invite_datagram.split(b'\r\n'):
        if b':' in line:
            name, _sep, value = line.partition(b':')
            hdrs.setdefault(name.strip().lower().decode('latin-1'),
                            value.strip().decode('latin-1'))
    out = ['ACK %s SIP/2.0' % hdrs['request-line'] if
           'request-line' in hdrs else 'ACK %s SIP/2.0' % URI,
           'Via: SIP/2.0/UDP 127.0.0.1:0;branch=%s' % branch,
           'Max-Forwards: 70',
           'From: %s' % hdrs['from'],
           'To: %s;tag=%s' % (hdrs['to'], to_tag),
           'Call-ID: %s' % hdrs['call-id'],
           'CSeq: %s' % hdrs['cseq'],
           'Contact: %s' % contact]
    if body:
        out.append('Content-Type: application/sdp')
        out.append('Content-Length: %d' % len(body))
    if auth_wire is not None:
        out.append('Authorization: %s' % auth_wire)
    return ('\r\n'.join(out).encode('latin-1') + b'\r\n\r\n' + body)


class _UAS(object):
    """A B2BUA UAS with a 'local' sip25519 realm (one algorithm) and
    late_offer=yes + a default B-leg offer; routes to the observation
    socket."""

    def __init__(self, algo, client_pubkey, server_secret, server_pubkey,
                 sdp_file):
        self.tmpdir = tempfile.mkdtemp(prefix='loe2e-')
        self.sip_port = free_port()
        keyfile = os.path.join(self.tmpdir, 'trust.key')
        keyid = hashlib.sha256(client_pubkey).hexdigest()
        b64 = base64.urlsafe_b64encode(client_pubkey).rstrip(b'=').decode()
        with open(keyfile, 'w') as f:
            f.write('keyid=%s algo=%s pubkey=%s identity=%s\n'
                    % (keyid, algo, b64, USER))
        serverkey = os.path.join(self.tmpdir, 'server.key')
        with open(serverkey, 'wb') as f:
            f.write(server_secret)
        os.chmod(serverkey, 0o600)

        self.cfg = MyConfigParser()
        self.cfg['auth_enable'] = True
        self.cfg['digest_auth'] = False
        self.cfg['acct_enable'] = False
        self.cfg['start_acct_enable'] = False
        self.cfg['keepalive_ans'] = 300
        self.cfg['keepalive_orig'] = 300
        self.cfg['_uaname'] = 'loe2e-uas'
        self.cfg['_pass_headers'] = ()
        self.cfg['_sip_address'] = '127.0.0.1'
        self.cfg['_sip_port'] = self.sip_port
        self.cfg['_sip_logger'] = FakeLogger()
        self.cfg['_radius_client'] = _StubRadius()
        self.dst_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dst_port = free_port()
        self.dst_sock.bind(('127.0.0.1', self.dst_port))
        self.dst_sock.settimeout(6.0)
        route = B2BRoute('dst@127.0.0.1:%d' % self.dst_port)
        route.pass_auth = False
        self.cfg['_static_routes'] = {'': route}
        self.cfg.add_section('sip25519')
        self.cfg.set('sip25519', 'realm', REALM)
        self.cfg.set('sip25519', 'mode', 'local')
        self.cfg.set('sip25519', 'algos', algo)
        self.cfg.set('sip25519', 'keyfile', keyfile)
        self.cfg.set('sip25519', 'serverkey', serverkey)
        self.cfg.set('sip25519', 'late_offer', 'yes')
        self.cfg.set('sip25519', 'late_offer_sdp_file', sdp_file)

        self.tm = SipTransactionManager(self.cfg)
        self.cfg['_sip_tm'] = self.tm
        self.callmap = CallMap(self.cfg)
        self.cfg['_cmap'] = self.callmap
        self.tm.req_cb = self.callmap.recvRequest
        self.wire_cap = WireCapture()
        self.cfg['_sip_logger'] = self.wire_cap

        # Caller (I-leg) raw socket.
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(('127.0.0.1', 0))
        self.client_port = self.client_sock.getsockname()[1]

    def sent_invites(self):
        return [b for (op, b) in self.wire_cap.wire
                if op == 'SENDING' and b.startswith(b'INVITE ')]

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


class TestLateOfferE2E(unittest.TestCase):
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

    def _run(self, algo, seed, answer_mutation=None, expect_bye=False,
             omit_ack_auth=False):
        rng = random.Random(seed)
        client_secret = rng.randbytes(32)
        server_secret = rng.randbytes(32)
        # Both X25519 schemes (HKDF / HMAC) share the X25519 key form.
        cpk = x25519_algs.derive_public_key(client_secret)
        spk = x25519_algs.derive_public_key(server_secret)
        sdp_file = os.path.join('/tmp', 'loe2e-sdp-%d' % seed)
        with open(sdp_file, 'wb') as f:
            f.write(O_LEG_OFFER)

        uas = _UAS(algo, cpk, server_secret, spk, sdp_file)
        self._teardowns.append(uas.cleanup)
        self._teardowns.append(lambda: os.path.exists(sdp_file) and
                               os.unlink(sdp_file))

        # Caller UAC credential (pinned to the B2BUA server pubkey).
        reg = x25519_algs.make_registry() if algo == ALGO_HKDF else \
            x25519_hmac_algs.make_hmac_registry()
        pins = PeerPins()
        pins.add_pin(PEER, spk)
        adapter = Sip25519UACAdapter(reg, pins, client_secret, PEER,
                                     username=USER)

        # 1. Offerless INVITE (no body, no auth) -> 401 challenge.
        branch0 = 'z9hG4bKloe2e-0-%d' % seed
        uas.client_sock.sendto(make_invite(URI, 'loe2e-call-%d@127.0.0.1'
                                           % seed, branch0, 1,
                                           uas.client_port),
                               ('127.0.0.1', uas.sip_port))
        _resp, _dat = recv_response(uas.client_sock, 401)
        ch = None
        for r in _resp:
            if r.getSCode()[0] == 401:
                for h in r.getHFBodys('www-authenticate'):
                    if adapter.is_sip25519(h):
                        ch = h
                        break
        self.assertIsNotNone(ch, '%s: no sip25519 challenge observed' % algo)

        # 2. Authenticated retry: offerless (empty body), qop=auth-int.
        auth = adapter.build(ch, 'INVITE', URI, b'', qop_override='auth-int')
        branch1 = 'z9hG4bKloe2e-1-%d' % seed
        retry = make_invite(URI, 'loe2e-call-%d@127.0.0.1' % seed, branch1,
                            2, uas.client_port, auth=auth)
        uas.client_sock.sendto(retry, ('127.0.0.1', uas.sip_port))

        # 3. Answer the O-leg INVITE (observation socket) with 100 + 200
        #    (body = the late offer the caller must answer).
        a200 = None
        obs_invite = None
        end = time.monotonic() + 8.0
        try:
            uas.client_sock.settimeout(0.2)
            uas.dst_sock.settimeout(0.2)
            while time.monotonic() < end and a200 is None:
                try:
                    d, a = uas.dst_sock.recvfrom(65536)
                    if d.startswith(b'INVITE '):
                        obs_invite = d
                        uas.dst_sock.sendto(_respond_100(d), a)
                        uas.dst_sock.sendto(
                            _respond_invite(d, body=A_OFFER), a)
                except (socket.timeout, OSError):
                    pass
                try:
                    d, _a = uas.client_sock.recvfrom(65536)
                    if d.startswith(b'SIP/2.0 200'):
                        a200 = d
                except (socket.timeout, OSError):
                    pass
        finally:
            uas.client_sock.settimeout(None)
            uas.dst_sock.settimeout(6.0)

        self.assertIsNotNone(obs_invite,
                             '%s: B2BUA did not originate the O-leg' % algo)
        self.assertIsNotNone(a200,
                             '%s: A-leg 200 not observed' % algo)
        # The O-leg INVITE must carry the default B-leg offer body (the
        # B2BUA may normalize SDP line endings; check the media line).
        self.assertIn(b'm=audio 1 RTP/AVP 0', obs_invite)

        # 4. The A-leg 200 carries the late offer body + an
        #    Authentication-Info with the offer-proof.
        resp = SipResponse(a200.decode('utf-8', errors='backslashreplace'))
        self.assertEqual(resp.getSCode()[0], 200)
        self.assertIsNotNone(resp.getBody(),
                             '%s: A-leg 200 has no late-offer body' % algo)
        # The A-leg 200 body is the late offer (the O-leg 200 body,
        # forwarded); the B2BUA may normalize SDP line endings, so
        # compare line-ending-robustly.
        got_offer = bytes(resp.getBody().localStr(as_bytes=True))
        self.assertEqual(got_offer.replace(b'\r\n', b'\n'),
                         A_OFFER.replace(b'\r\n', b'\n'),
                         '%s: A-leg 200 body is not the late offer' % algo)
        self.assertEqual(resp.countHFs('authentication-info'), 1,
                         '%s: A-leg 200 must carry exactly one '
                         'Authentication-Info' % algo)
        ai = str(resp.getHFBody('authentication-info'))
        aip = params_to_dict(parse_digest_params(ai))
        self.assertIn('offer-proof', aip,
                      '%s: Authentication-Info lacks offer-proof' % algo)
        # The accepted INVITE credentials are preserved unmodified.
        ap = params_to_dict(parse_digest_params(str(auth)))
        for k in ('realm', 'nonce', 'nc', 'cnonce', 'qop', 'response',
                  'algorithm'):
            self.assertEqual(aip[k], ap[k],
                             '%s: Authentication-Info %s differs from the '
                             'accepted INVITE' % (algo, k))

        # 5. Caller verifies the offer-proof (before applying the SDP)
        #    and builds the dialog ACK (credentials unmodified +
        #    answer-proof, reusing nc/cnonce).
        to_tag = resp.getHFBody('to').getTag()
        contact = str(resp.getHFBody('contact').getUrl()) if \
            resp.countHFs('contact') > 0 else URI
        fields = (ap['algorithm'], str(auth), 'loe2e-call-%d@127.0.0.1'
                  % seed, 'ftag1', 2, URI, ap['realm'], ap['nonce'],
                  ap['nc'], ap['cnonce'], USER, ap['response'], 'auth-int',
                  cpk, spk)
        uac_state = lo.LateOfferUAC(adapter, *fields)
        # Verify over the EXACT received offer octets (the UAS signed the
        # exact bytes it transmitted, which the B2BUA may have
        # line-ending-normalized).
        st, _r = uac_state.verify_offer(to_tag, contact, got_offer, ai)
        self.assertEqual(st, lo.VALID,
                         '%s: caller offer-proof verification failed' % algo)
        if omit_ack_auth:
            ack_auth = None
        else:
            ack_auth = uac_state.build_ack_authorization(A_ANSWER)
            if answer_mutation is not None:
                ack_auth = answer_mutation(ack_auth)

        # 6. Send the dialog ACK and observe the B2BUA's reaction.
        uas.client_sock.sendto(
            _make_ack(retry, branch1, to_tag,
                      'sip:alice@127.0.0.1:%d' % uas.client_port,
                      body=A_ANSWER, auth_wire=ack_auth),
            ('127.0.0.1', uas.sip_port))
        # Watch for a BYE (fail-closed) or nothing (accepted).
        bye = None
        end = time.monotonic() + 4.0
        try:
            uas.client_sock.settimeout(0.2)
            while time.monotonic() < end:
                try:
                    d, _a = uas.client_sock.recvfrom(65536)
                    if d.startswith(b'BYE '):
                        bye = d
                        break
                except (socket.timeout, OSError):
                    pass
        finally:
            uas.client_sock.settimeout(None)
        return (bye, aip, ap, ack_auth)

    def test_hkdf_accepted(self):
        bye, _aip, _ap, _ack = self._run(ALGO_HKDF, 41)
        self.assertIsNone(bye,
                          'HKDF: a valid answer-proof must be accepted '
                          '(no BYE); got %r' % (bye,))

    def test_hmac_accepted(self):
        bye, _aip, _ap, _ack = self._run(ALGO_HMAC, 42)
        self.assertIsNone(bye,
                          'HMAC: a valid answer-proof must be accepted '
                          '(no BYE); got %r' % (bye,))

    def test_hkdf_missing_answer_proof_bye(self):
        # A dialog ACK with no Authorization (no answer-proof) must fail
        # closed: the B2BUA rejects the media and tears the dialog down
        # (BYE), never answering the ACK.
        bye, _aip, _ap, _ack = self._run(ALGO_HKDF, 43,
                                         omit_ack_auth=True)
        self.assertIsNotNone(bye,
                             'HKDF: a missing answer-proof must be '
                             'rejected (BYE); no BYE observed')

    def test_hkdf_forged_answer_proof_bye(self):
        # An answer-proof computed over DIFFERENT answer octets (or a
        # stale/duplicate credential) must fail closed: BYE, no media.
        def mutate(w):
            # Corrupt the answer-proof value (last parameter).
            parts = w.rsplit(',', 1)
            proof = parts[1].split('=', 1)[1].strip('"')
            forged = 'A' * len(proof)
            return parts[0] + ',answer-proof="%s"' % forged
        bye, _aip, _ap, _ack = self._run(ALGO_HKDF, 44,
                                         answer_mutation=mutate)
        self.assertIsNotNone(bye,
                             'HKDF: a forged answer-proof must be rejected '
                             '(BYE); no BYE observed')


if __name__ == '__main__':
    unittest.main()
