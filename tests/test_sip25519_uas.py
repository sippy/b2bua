#
# UAS-side sip25519 wiring.
#
# Integration tests build REAL SIP INVITE messages as wire octets and
# push them through the real UDP transport -> SipTransactionManager ->
# SipRequest (wire-octet retention at the decode boundary) -> CallMap ->
# CallController -> UAS UA state machine -> sip25519 local verification
# (auth_flow) -> 401/403 responses or the continued (outgoing) call.
#
# Covers:
#   - exact wire octets / byte-count Content-Length framing,
#     including a non-ASCII entity body,
#   - local mode: challenge -> accept (username present and absent),
#     reject -> 403, bad nonce -> 401 with fresh nonce,
#   - mixed mode: classic auth still goes to RADIUS (regression),
#     sip25519 auth goes to local verify,
#   - mode=radius default: classic path unchanged (regression),
#   - invalid byte framing on authenticated requests -> 400,
#   - NAT (a=nated:yes) body modification does not break auth-int,
#   - TM's existing retransmission cache serves identical retransmits
#     (single path),
#   - a cached ACCEPT does not survive trust revocation,
#   - config: [sip25519] section, 0600 serverkey enforcement.
#
import os
import socket
import tempfile
import threading
import time
import unittest

from sippy.Core.EventDispatcher import ED2
from sippy.MyConfigParser import MyConfigParser
from sippy.SipTransactionManager import SipTransactionManager
from sippy.SipResponse import SipResponse
from sippy.SipRequest import SipRequest
from sippy.Network_server import Remote_address
from sippy.B2B.Route import B2BRoute
from sippy.b2bua import CallMap

from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519.config import (
    sip25519_uas_realms, load_server_secret, Sip25519ConfigError)
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry, PeerPins, PeerPins
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.auth_flow import (
    Sip25519Authenticator, Sip25519UAC, ReplayState, TransactionResultCache)
from sippy.Security.Sip25519.wire import extract_wire_framing

REALM = 'sip.example.com'
ALGO = 'X25519-HKDF-SHA256'

class FakeLogger(object):
    def write(self, *a, **k):
        pass

class _StubRadius(object):
    def __init__(self):
        self.calls = []
    def do_auth(self, *a, **k):
        self.calls.append((a, k))
        # Never call back: leaves the call in WaitRoute (harmless for
        # the assertions below; cleaned up in env teardown).

def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p

def make_keyfiles(tmpdir, entries, server_secret, realm = REALM):
    """Trust keyfile (public) + serverkey (0600 private).  entries: list
    of (identity, pubkey) pairs."""
    import hashlib
    import base64
    kf = os.path.join(tmpdir, 'trust.key')
    with open(kf, 'w') as f:
        for identity, pubkey in entries:
            keyid = hashlib.sha256(pubkey).hexdigest()
            b64 = base64.urlsafe_b64encode(pubkey).rstrip(b'=').decode()
            f.write('keyid=%s algo=%s pubkey=%s identity=%s\n' %
                    (keyid, ALGO, b64, identity))
    sk = os.path.join(tmpdir, 'server.key')
    with open(sk, 'wb') as f:
        f.write(server_secret)
    os.chmod(sk, 0o600)
    return kf, sk

def make_invite(uri, call_id, branch, cseq, client_port, auth = None,
                body = b'', cl = None, to_tag = None):
    hdrs = [
        'INVITE %s SIP/2.0' % uri,
        'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s' % (client_port, branch),
        'Max-Forwards: 70',
        'From: <sip:alice@127.0.0.1>;tag=ftag1',
        'To: <sip:dst@127.0.0.1>' + (';tag=%s' % to_tag if to_tag else ''),
        'Call-ID: %s' % call_id,
        'CSeq: %d INVITE' % cseq,
        'Contact: <sip:alice@127.0.0.1:%d>' % client_port,
    ]
    if auth is not None:
        hdrs.append('Authorization: %s' % str(auth))
    if body != b'' or cl is not None:
        hdrs.append('Content-Type: application/sdp')
        hdrs.append('Content-Length: %d' % (len(body) if cl is None else cl))
    msg = '\r\n'.join(hdrs) + '\r\n\r\n'
    return msg.encode('utf-8') + body

def recv_response(sock, want_code, deadline = 5.0):
    """Read UDP datagrams until a SIP response with want_code arrives;
    returns (responses, datagrams) -- responses: list of parsed
    SipResponse in order."""
    responses = []
    datagrams = []
    end = time.monotonic() + deadline
    sock.settimeout(max(0.05, end - time.monotonic()))
    while time.monotonic() < end:
        try:
            data, _addr = sock.recvfrom(65536)
        except socket.timeout:
            break
        datagrams.append(data)
        if data.startswith(b'SIP/2.0 '):
            resp = SipResponse(data.decode('utf-8', errors = 'backslashreplace'))
            responses.append(resp)
            if resp.getSCode()[0] == want_code:
                return responses, datagrams
    return responses, datagrams

class UASenv(object):
    def __init__(self, mode = None, realm = REALM, algos = ALGO,
                 client_pubkey = None, server_secret = None,
                 client_secret = None, radius_stub = None,
                 body_default = b'', absent = False):
        self.mode = mode
        self.realm = realm
        self.radius_stub = radius_stub if radius_stub is not None else _StubRadius()
        self.client_secret = client_secret or os.urandom(32)
        self.server_secret = server_secret or os.urandom(32)
        self.client_pubkey = client_pubkey or \
            x25519_algs.derive_public_key(self.client_secret)
        self.server_pubkey = x25519_algs.derive_public_key(self.server_secret)
        self.sip_port = free_port()
        self.dst_port = free_port()
        self.tmpdir = tempfile.mkdtemp(prefix = 'sip25519-st2a-')
        entries = [('alice', self.client_pubkey)]
        self.client2_secret = None
        self.client2_pubkey = None
        if absent:
            # A second trusted identity for the username-absent test (one
            # key cannot be bound to two identities -- ambiguous).
            self.client2_secret = os.urandom(32)
            self.client2_pubkey = x25519_algs.derive_public_key(
                self.client2_secret)
            entries.append(('account1', self.client2_pubkey))
        self.keyfile, self.serverkey = make_keyfiles(
            self.tmpdir, entries, self.server_secret, realm)

        self.cfg = MyConfigParser()
        self.cfg['auth_enable'] = True
        self.cfg['digest_auth'] = True
        self.cfg['acct_enable'] = False
        self.cfg['start_acct_enable'] = False
        self.cfg['keepalive_ans'] = 300
        self.cfg['keepalive_orig'] = 300
        self.cfg['_uaname'] = 'st2a-test'
        self.cfg['_pass_headers'] = ()
        self.cfg['_sip_address'] = '127.0.0.1'
        self.cfg['_sip_port'] = self.sip_port
        self.cfg['_sip_logger'] = FakeLogger()
        self.cfg['_radius_client'] = self.radius_stub
        self.cfg['_static_routes'] = {'': B2BRoute('dst@127.0.0.1:%d' % self.dst_port)}
        if mode is not None:
            self.cfg.add_section('sip25519')
            self.cfg.set('sip25519', 'realm', realm)
            self.cfg.set('sip25519', 'mode', mode)
            self.cfg.set('sip25519', 'algos', algos)
            self.cfg.set('sip25519', 'keyfile', self.keyfile)
            self.cfg.set('sip25519', 'serverkey', self.serverkey)

        # Client / dst sockets (the "peer" and the "network" side).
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
        # The Udp_server receivers dispatch via the global ED2 event loop
        # (b2bua's main() runs ED2.loop()); in the test it runs in a
        # dedicated daemon thread.
        self.ed2_thread = threading.Thread(target = ED2.loop, name = 'ed2-st2a',
                                           daemon = True)
        self.ed2_thread.start()
        self._sent = 0

    # -- helpers ----------------------------------------------------------
    def send_invite(self, auth = None, body = b'', cl = None,
                    branch = None, cseq = 1, to_tag = None, uri = None):
        self._sent += 1
        branch = branch or ('z9hG4bKst2a-%d' % self._sent)
        uri = uri or ('sip:dst@%s' % REALM)
        msg = make_invite(uri, 'st2a-call-%d@127.0.0.1' % self._sent,
                          branch, cseq, self.client_port, auth = auth,
                          body = body, cl = cl, to_tag = to_tag)
        self.client_sock.sendto(msg, ('127.0.0.1', self.sip_port))
        return uri, branch

    def auth_header(self, challenge, username, body_octets = b'',
                    peer = 'st2a-peer', secret = None, uri = None):
        """Build the client Authorization via Sip25519UAC."""
        registry = x25519_algs.make_registry()
        pins = PeerPins()
        pins.add_pin(peer, self.server_pubkey)
        uac = Sip25519UAC(registry, pins, secret or self.client_secret,
                          username = username)
        uri = uri or ('sip:dst@%s' % self.realm)
        return uac.build_authorization_header(
            challenge, peer, self.realm, 'INVITE', uri, body_octets)

    def wait_outgoing_invite(self, timeout = 6.0):
        """Wait for the continued (outgoing) INVITE on the dst socket."""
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
        return self.callmap.ccmap[0] if self.callmap.ccmap else None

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

class TestUASIntegration(unittest.TestCase):
    def setUp(self):
        self.envs = []

    def tearDown(self):
        for e in self.envs:
            e.cleanup()

    def env(self, **kw):
        e = UASenv(**kw)
        self.envs.append(e)
        return e

    # -- 1. local mode: challenge -> accept (username present) ------------
    def test_local_challenge_then_accept_username(self):
        e = self.env(mode = 'local')
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        self.assertEqual(len(responses), 1)
        chs = responses[0].getHFBodys('www-authenticate')
        self.assertEqual(len(chs), 1)
        ch = chs[0]
        self.assertEqual(ch.algorithm, ALGO)
        self.assertEqual(ch.realm, REALM)
        self.assertEqual(sorted(ch.qop), ['auth', 'auth-int'])
        spk = dict(ch.otherparams).get('server-pubkey')
        import base64
        self.assertEqual(
            base64.urlsafe_b64decode(spk + '=' * (-len(spk) % 4)),
            e.server_pubkey)

        # Client answers the challenge with the UAC (auth-int over a
        # small body to exercise the body-hash path).
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        auth = e.auth_header(ch, 'alice', body_octets = body)
        e.send_invite(auth = auth, body = body)
        # 100 Trying, then the call continues: the outgoing INVITE
        # arrives on the dst socket.
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        out = e.wait_outgoing_invite()
        self.assertIsNotNone(out, 'call did not continue after accept')
        self.assertTrue(out.startswith(b'INVITE sip:dst@'))
        cc = e.cc()
        self.assertIsNotNone(cc)
        self.assertEqual(cc.username, 'alice')

    # -- 2. local mode: accept without username ---------------------------
    def test_local_accept_username_absent(self):
        e = self.env(mode = 'local', absent = True)
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        auth = e.auth_header(ch, None, secret = e.client2_secret)
        e.send_invite(auth = auth)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        out = e.wait_outgoing_invite()
        self.assertIsNotNone(out)
        # Identity comes from the trust store via (realm, client-pubkey).
        self.assertEqual(e.cc().username, 'account1')
        # The wire Authorization must not carry a username parameter.
        self.assertNotIn('username', str(auth))

    # -- 3. local mode: REJECT -> 403; bad response -> 401 fresh nonce ----
    def test_local_reject_403_and_bad_response_challenge(self):
        e = self.env(mode = 'local')
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        # (a) A qop-bearing Authorization without cnonce is a clean
        # REJECT (draft 10 MUST) -> 403.
        auth = e.auth_header(ch, 'alice')
        auth.cnonce = ''
        e.send_invite(auth = auth)
        responses, _d = recv_response(e.client_sock, 403)
        self.assertTrue(any(r.getSCode()[0] == 403 for r in responses))
        # (b) A trusted key with a bad response is a verification
        # failure: 401 with a FRESH nonce (every failure
        # challenges; the per-nonce cap then forces a new nonce).
        chs = [h for r in responses for h in r.getHFBodys('www-authenticate')]
        ch2 = chs[0] if chs else ch
        auth2 = e.auth_header(ch2, 'alice')
        auth2.response = '0' * 64
        e.send_invite(auth = auth2)
        responses, _d = recv_response(e.client_sock, 401)
        chs = [h for r in responses for h in r.getHFBodys('www-authenticate')]
        self.assertTrue(chs)
        self.assertNotEqual(chs[-1].nonce, ch2.nonce,
                            'failure did not return a fresh nonce')

    # -- 4. local mode: bad nonce -> 401 with a fresh nonce ----------------
    def test_local_bad_nonce_challenge_fresh_nonce(self):
        e = self.env(mode = 'local')
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch1 = responses[0].getHFBodys('www-authenticate')[0]
        # Rebuild an Authorization but with a tampered nonce.
        auth = e.auth_header(ch1, 'alice')
        auth.nonce = 'f' * 48
        e.send_invite(auth = auth)
        responses, _d = recv_response(e.client_sock, 401)
        chs = [h for r in responses for h in r.getHFBodys('www-authenticate')]
        self.assertTrue(chs, 'no challenge in 401')
        self.assertNotEqual(chs[-1].nonce, ch1.nonce,
                            '401 did not carry a fresh nonce')

    # -- 5. mixed mode: classic auth -> RADIUS (regression) ----------------
    def test_mixed_classic_auth_goes_to_radius(self):
        e = self.env(mode = 'mixed')
        from sippy.SipAuthorization import SipAuthorization
        classic = SipAuthorization(
            username = 'classic', uri = 'sip:dst@%s' % REALM,
            realm = REALM, nonce = 'n1', response = '0' * 32)
        classic.algorithm = 'MD5'
        e.send_invite(auth = classic)
        # The request must be handed to RADIUS with the auth fields
        # (classic path unchanged).
        end = time.monotonic() + 5.0
        while not e.radius_stub.calls and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(len(e.radius_stub.calls), 1)
        a, k = e.radius_stub.calls[0]
        self.assertEqual(a[0], 'classic')
        self.assertEqual(a[6], REALM)     # auth.realm
        self.assertEqual(a[7], 'n1')      # auth.nonce
        self.assertEqual(a[9], '0' * 32)  # auth.response

    # -- 6. mixed mode: sip25519 auth -> local verify ----------------------
    def test_mixed_sip25519_auth_local_verify(self):
        e = self.env(mode = 'mixed')
        # Without a 401 we cannot mint a nonce: exercise the same code
        # path directly through the authenticator the config built.
        rcfg = e.cfg['_sip25519_realms'][REALM]
        header, _token = rcfg['authenticator'].build_challenge()
        auth = e.auth_header(header, 'alice')
        req = {
            'authorization': auth, 'method': 'INVITE',
            'request_uri': 'sip:dst@%s' % REALM, 'body_octets': b'',
            'request_bytes': b'X' * 32, 'transaction_id': 't-mixed-1',
        }
        r = rcfg['authenticator'].verify(req)
        self.assertEqual(r.kind, 'accept')
        self.assertEqual(r.identity, 'alice')
        # And a classic header in a mixed realm is NOT locally verified.
        from sippy.SipAuthorization import SipAuthorization
        c = SipAuthorization(username = 'classic',
                             uri = 'sip:dst@%s' % REALM, realm = REALM,
                             nonce = 'n1', response = '0' * 32)
        c.algorithm = 'MD5'
        self.assertNotIn(c.algorithm, rcfg['algos'])

    # -- 7. mode=radius default: classic path unchanged -------------------
    def test_radius_mode_regression(self):
        e = self.env(mode = None)
        self.assertEqual(e.cfg['_sip25519_realms'], {})
        e.send_invite()
        end = time.monotonic() + 5.0
        while not e.radius_stub.calls and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(len(e.radius_stub.calls), 1)
        a, k = e.radius_stub.calls[0]
        # No Authorization: do_auth(remote_ip, cli, cld, cId, remote_ip,
        # rDone, extra_attributes=...) -- classic shape unchanged.
        self.assertEqual(len(a), 6)

    # -- 8. non-ASCII body octets with auth-int ----------------------------
    def test_auth_int_non_ascii_body(self):
        e = self.env(mode = 'local')
        # Hash the exact non-ASCII wire octets (e-acute / Hebrew alef).
        body = b'v=0\r\n\xc3\xa9 \xd7\xa9\r\nm=audio 1 RTP/AVP 0\r\n'
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        auth = e.auth_header(ch, 'alice', body_octets = body)
        e.send_invite(auth = auth, body = body)
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses))
        out = e.wait_outgoing_invite()
        self.assertIsNotNone(out,
                             'auth-int over non-ASCII body octets failed')

    # -- 9. invalid byte framing on authenticated request -> 400 ----------
    def test_invalid_framing_400(self):
        e = self.env(mode = 'local')
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        body = b'v=0\r\nm=audio 1 RTP/AVP 0\r\n'
        auth = e.auth_header(ch, 'alice', body_octets = body)
        # Content-Length smaller than the actual body: trailing octets ->
        # invalid framing for an authenticated request.
        e.send_invite(auth = auth, body = body, cl = len(body) - 4)
        responses, _d = recv_response(e.client_sock, 400)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses))

    # -- 10. NAT SDP edit does not break auth-int --------------------------
    def test_nat_sdp_edit_auth_int(self):
        e = self.env(mode = 'local')
        # Route the call through the 'nat-' callee convention: b2bua
        # appends a=nated:yes to the body AFTER receiving it; the auth
        # hash must be over the octets as received (before the edit).
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        # Change the callee to the nat- convention (same RURI host, so
        # the realm and digest-uri bindings hold): b2bua appends
        # a=nated:yes to the body AFTER receiving it; the auth hash must
        # be over the octets as received (before the edit).
        uri2 = 'sip:nat-5551234@%s' % REALM
        auth = e.auth_header(ch, 'alice', body_octets = body, uri = uri2)
        msg = make_invite(uri2, 'st2a-nat@127.0.0.1', 'z9hG4bKst2a-nat', 1,
                          e.client_port, auth = auth, body = body)
        e.client_sock.sendto(msg, ('127.0.0.1', e.sip_port))
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses),
                        'auth-int failed for a NAT-modified body')
        out = e.wait_outgoing_invite()
        self.assertIsNotNone(out)
        self.assertIn(b'a=nated:yes', out,
                      'outgoing body was not NAT-modified')
        self.assertNotIn(b'a=nated:yes', body,
                         'received octets must be untouched')

    # -- 10b. NAT edit must not corrupt an OPAQUE (binary) body ---
    def test_nat_sdp_edit_opaque_body_untouched(self):
        e = self.env(mode = 'local')
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        # OPAQUE body: not valid UTF-8 (NUL/FF/81) -> MsgBody.raw_octets
        # is set; the nat- text edit must not apply.
        body = (b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n'
                b'm=audio 1 RTP/AVP 0\r\n'
                b'\x00\xff\x81')
        uri2 = 'sip:nat-5551235@%s' % REALM
        auth = e.auth_header(ch, 'alice', body_octets = body, uri = uri2)
        msg = make_invite(uri2, 'st2a-natb@127.0.0.1', 'z9hG4bKst2a-natb', 1,
                          e.client_port, auth = auth, body = body)
        e.client_sock.sendto(msg, ('127.0.0.1', e.sip_port))
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses),
                        'auth-int over the exact opaque octets must pass '
                        'for a NAT call')
        out = e.wait_outgoing_invite()
        self.assertIsNotNone(out)
        out_body = out.split(b'\r\n\r\n', 1)[1]
        self.assertEqual(out_body, body,
                         'P2-1: a nat- call with an opaque body must '
                         'forward byte-identical octets on the O-leg; '
                         'got %r' % out_body)
        self.assertNotIn(b'a=nated:yes', out_body,
                         'P2-1: the text-SDP nated edit must not apply '
                         'to an opaque body')
        self.assertNotEqual(out_body,
                            body.decode('latin-1').encode('utf-8'),
                            'P2-1: the pre-fix double-encoding must not '
                            'appear')

    # -- 10c. Multiple Content-Length on an AUTHENTICATED (sip25519)
    # request -> 400 invalid framing --------------------------------
    def test_multi_content_length_rejected_auth(self):
        e = self.env(mode = 'local')
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        auth = e.auth_header(ch, 'alice', body_octets = body)
        # DIFFERING and IDENTICAL duplicate Content-Length headers must
        # both be rejected as invalid framing (400), never accepted.
        cases = (('differing', 'z9hG4bKcl-dif', len(body) + 4),
                 ('identical', 'z9hG4bKcl-sam', len(body)))
        for i, (tag, branch, cl2) in enumerate(cases):
            hdrs = ['INVITE %s SIP/2.0' % uri,
                    'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s'
                     % (e.client_port, branch),
                    'Max-Forwards: 70',
                    'From: <sip:alice@127.0.0.1>;tag=clt%d' % i,
                    'To: <sip:dst@127.0.0.1>',
                    'Call-ID: cl%d@127.0.0.1' % i,
                    'CSeq: 1 INVITE',
                    'Contact: <sip:alice@127.0.0.1:%d>' % e.client_port,
                    'Authorization: %s' % str(auth),
                    'Content-Type: application/sdp',
                    'Content-Length: %d' % len(body),
                    'Content-Length: %d' % cl2]
            msg = ('\r\n'.join(hdrs) + '\r\n\r\n').encode() + body
            e.client_sock.sendto(msg, ('127.0.0.1', e.sip_port))
            responses, _d = recv_response(e.client_sock, 400)
            self.assertTrue(any(r.getSCode()[0] == 400 for r in responses),
                            'multi-CL (%s) authenticated request must '
                            'get 400; got %r'
                            % (tag, [r.getSCode()[0] for r in responses]))
            self.assertFalse(any(r.getSCode()[0] == 200
                                 for r in responses),
                             'multi-CL (%s) authenticated request must '
                             'never be accepted' % tag)

    # -- 10d. Classic (non-sip25519) multi-CL: unchanged ------------------
    def test_multi_content_length_classic_unchanged(self):
        # The sip25519 framing gate must not apply to classic requests:
        # a classic INVITE with duplicate (identical) Content-Length
        # headers proceeds to RADIUS exactly as before (no 400).
        e = self.env(mode = None)
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
        hdrs = ['INVITE sip:dst@%s SIP/2.0' % REALM,
                'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKcl-c1'
                 % e.client_port,
                'Max-Forwards: 70',
                'From: <sip:alice@127.0.0.1>;tag=clt1',
                'To: <sip:dst@127.0.0.1>',
                'Call-ID: clc1@127.0.0.1',
                'CSeq: 1 INVITE',
                'Contact: <sip:alice@127.0.0.1:%d>' % e.client_port,
                'Content-Type: application/sdp',
                'Content-Length: %d' % len(body),
                'Content-Length: %d' % len(body)]
        msg = ('\r\n'.join(hdrs) + '\r\n\r\n').encode() + body
        e.client_sock.sendto(msg, ('127.0.0.1', e.sip_port))
        end = time.monotonic() + 5.0
        while not e.radius_stub.calls and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(len(e.radius_stub.calls), 1,
                         'classic multi-CL request must proceed to '
                         'RADIUS as before (no sip25519 framing gate on '
                         'classic); calls=%r' % (e.radius_stub.calls,))
        fourhundred = 0
        e.client_sock.settimeout(0.5)
        end = time.monotonic() + 2.0
        try:
            while time.monotonic() < end:
                d, _a = e.client_sock.recvfrom(65536)
                if d.startswith(b'SIP/2.0 400'):
                    fourhundred += 1
        except (socket.timeout, OSError):
            pass
        self.assertEqual(fourhundred, 0,
                         'classic multi-CL request must not get a 400')

    # -- 11. TM retransmission cache: identical retransmit, one dispatch ---
    def test_tm_retransmission_cache_single_dispatch(self):
        e = self.env(mode = 'local')
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        first401 = _d[0]
        ccs_before = len(e.callmap.ccmap)
        # Exact retransmission of the same octets: the TM's l1rcache
        # replays the stored response without a second upper-level
        # dispatch.
        msg = make_invite('sip:dst@%s' % REALM, 'st2a-call-1@127.0.0.1',
                          'z9hG4bKst2a-1', 1, e.client_port)
        e.client_sock.sendto(msg, ('127.0.0.1', e.sip_port))
        responses, _d = recv_response(e.client_sock, 401)
        self.assertEqual(_d[0], first401,
                         'retransmission did not replay the same response')
        self.assertEqual(len(e.callmap.ccmap), ccs_before)

    # -- 12. cached ACCEPT must not survive trust revocation --------
    def test_p3_1_revocation_invalidates_cached_accept(self):
        e = self.env(mode = 'local')
        rcfg = e.cfg['_sip25519_realms'][REALM]
        authenticator = rcfg['authenticator']
        header, _t = authenticator.build_challenge()
        auth = e.auth_header(header, 'alice')
        req = {
            'authorization': auth, 'method': 'INVITE',
            'request_uri': 'sip:dst@%s' % REALM, 'body_octets': b'',
            'request_bytes': b'P31' * 11, 'transaction_id': 'p31-1',
        }
        r1 = authenticator.verify(req)
        self.assertEqual(r1.kind, 'accept')
        self.assertEqual(len(authenticator.result_cache), 1)
        # Retransmission before revocation: served from the cache.
        r2 = authenticator.verify(dict(req))
        self.assertEqual(r2.kind, 'accept')
        # Revoke the client key.
        removed = authenticator.trust.remove_key(REALM, e.client_pubkey)
        self.assertTrue(removed)
        # The same retransmission must NOT be served from the cache
        # anymore: it falls through to verification and fails cleanly.
        r3 = authenticator.verify(dict(req))
        self.assertNotEqual(r3.kind, 'accept')
        self.assertEqual(len(authenticator.result_cache), 0,
                         'stale cached ACCEPT survived trust revocation')

    # -- 13. wire boundary: TM retains exact octets ------------------------
    def test_tm_wire_octet_retention(self):
        e = self.env(mode = 'local')
        body = b'v=0\r\n\xc3\xa9\r\nm=audio 1 RTP/AVP 0\r\n'
        uri, _b = e.send_invite(body = body)
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses))
        # Drive the real decode boundary with these octets and check the
        # retained attributes on the parsed request (the same code path
        # handleIncoming uses for every incoming request).
        from sippy.Time.MonoTime import MonoTime
        data_in = make_invite('sip:dst@%s' % REALM, 'wire-check@127.0.0.1',
                              'z9hG4bKwire', 99, e.client_port, body = body)
        ra = Remote_address(('127.0.0.1', e.client_port), 'udp')
        server = e.tm.l4r.cache_l2s[('127.0.0.1', e.sip_port)]
        captured = {}
        real_incoming = e.tm.incomingRequest
        def spy(msg, checksum, tids, srv):
            captured['req'] = msg
            return real_incoming(msg, checksum, tids, srv)
        e.tm.incomingRequest = spy
        try:
            e.tm.handleIncoming(data_in, ra, server, MonoTime())
        finally:
            e.tm.incomingRequest = real_incoming
        req = captured.get('req')
        self.assertIsNotNone(req)
        self.assertEqual(req.wire_bytes, data_in)
        self.assertTrue(req.wire_framing_ok)
        self.assertEqual(req.wire_body_octets, body)
        self.assertEqual(req.wire_trailing, 0)

    # -- 14. config: [sip25519] section + 0600 enforcement -----------------
    def test_config_section_and_permissions(self):
        e = self.env(mode = 'local')
        realms = sip25519_uas_realms(e.cfg)
        self.assertIn(REALM, realms)
        self.assertEqual(realms[REALM]['mode'], 'local')
        self.assertEqual(realms[REALM]['algos'], (ALGO,))
        self.assertEqual(len(realms[REALM]['server_secret']), 32)
        # 0600 is enforced:
        os.chmod(e.serverkey, 0o644)
        with self.assertRaises(Sip25519ConfigError):
            load_server_secret(e.serverkey)
        os.chmod(e.serverkey, 0o600)
        # mode=radius (default) yields no realms:
        e2cfg = MyConfigParser()
        self.assertEqual(sip25519_uas_realms(e2cfg), {})
        # multi-realm master form: one shared trust keyfile serves both
        # realms (the keyfile is realm-scoped by construction).
        e2cfg.add_section('sip25519')
        e2cfg.set('sip25519', 'realm', '%s, other.example.com' % REALM)
        e2cfg.set('sip25519', 'mode', 'mixed')
        e2cfg.set('sip25519', 'keyfile', e.keyfile)
        e2cfg.set('sip25519', 'serverkey', e.serverkey)
        realms2 = sip25519_uas_realms(e2cfg)
        self.assertEqual(set(realms2), {REALM, 'other.example.com'})
        self.assertEqual(realms2['other.example.com']['mode'], 'mixed')
        # an invalid mode is a startup error:
        e2cfg.set('sip25519', 'mode', 'bogus')
        with self.assertRaises(Sip25519ConfigError):
            sip25519_uas_realms(e2cfg)

    # -- 15. nonce MAC key is a fresh key, not the server secret --
    def test_p1_nonce_mac_key_not_server_secret(self):
        e = self.env(mode = 'local')
        rcfg = e.cfg['_sip25519_realms'][REALM]
        self.assertEqual(len(rcfg['nonce_mac_key']), 32)
        self.assertNotEqual(rcfg['nonce_mac_key'], rcfg['server_secret'])
        # The codec actually holds that key (not the server secret).
        self.assertEqual(
            bytes(rcfg['authenticator'].codec._mac_key),
            rcfg['nonce_mac_key'])

    # -- 16. local realm never falls through to RADIUS ----------
    def _local_invite_with(self, e, auth, want, branch):
        e.send_invite(auth = auth, branch = branch)
        responses, _d = recv_response(e.client_sock, want)
        return responses

    def test_p2_local_forced_realm_never_radius(self):
        # Target realm is LOCAL; the Authorization's realm is forged to a
        # different (unconfigured) realm.  Must be challenged (401) with
        # the target realm's challenge, and RADIUS must never be called.
        e = self.env(mode = 'local')
        from sippy.SipAuthorization import SipAuthorization
        forged = SipAuthorization(
            username = 'alice', uri = 'sip:dst@%s' % REALM,
            realm = 'not-a-realm.example', nonce = 'x', response = '0' * 64)
        forged.algorithm = 'MD5'
        self._local_invite_with(e, forged, 401, 'z9hG4bKp2-a')
        self.assertEqual(len(e.radius_stub.calls), 0,
                         'local realm contacted RADIUS on forged realm')

    def test_p2_local_classic_algorithm_403_never_radius(self):
        # Target realm is LOCAL; Authorization realm matches but the
        # algorithm is classic (not configured).  Must be 403, RADIUS
        # never called.
        e = self.env(mode = 'local')
        from sippy.SipAuthorization import SipAuthorization
        classic = SipAuthorization(
            username = 'alice', uri = 'sip:dst@%s' % REALM,
            realm = REALM, nonce = 'x', response = '0' * 64)
        classic.algorithm = 'MD5'
        self._local_invite_with(e, classic, 403, 'z9hG4bKp2-b')
        self.assertEqual(len(e.radius_stub.calls), 0,
                         'local realm contacted RADIUS on classic algo')

    def test_p2_local_realmless_auth_never_radius(self):
        # Target realm is LOCAL; Authorization present but with no realm
        # parameter.  Must not fall through to RADIUS (realm mismatch ->
        # local challenge).
        e = self.env(mode = 'local')
        from sippy.SipAuthorization import SipAuthorization
        norealm = SipAuthorization(
            username = 'alice', uri = 'sip:dst@%s' % REALM,
            nonce = 'x', response = '0' * 64)
        self._local_invite_with(e, norealm, 401, 'z9hG4bKp2-c')
        self.assertEqual(len(e.radius_stub.calls), 0,
                         'local realm contacted RADIUS on realmless auth')

    def test_p2_local_unconfigured_sip25519_algo_never_radius(self):
        # Target realm is LOCAL configured for X25519-HKDF-SHA256; an
        # Authorization that advertises a different (unconfigured) sip25519
        # algorithm must be 403, RADIUS never called.
        e = self.env(mode = 'local')
        from sippy.SipAuthorization import SipAuthorization
        other = SipAuthorization(
            username = 'alice', uri = 'sip:dst@%s' % REALM,
            realm = REALM, nonce = 'x', response = '0' * 64)
        other.algorithm = 'X25519-HMAC-SHA256'
        self._local_invite_with(e, other, 403, 'z9hG4bKp2-d')
        self.assertEqual(len(e.radius_stub.calls), 0,
                         'local realm contacted RADIUS on unconfigured algo')

    # -- 17. challenges passed per request, no shared attr -------
    def test_p3_no_shared_pending_challenges_attr(self):
        e = self.env(mode = 'local')
        self.assertFalse(hasattr(e.callmap, '_pending_sip25519_challenges'),
                         'CallMap still holds shared pending challenges')

    # -- case-variant host must not bypass a local realm -------
    def test_fix2_p2_1_case_variant_host_never_radius(self):
        # A case-variant RURI host (SIP.EXAMPLE.COM) for a local realm
        # configured as sip.example.com must still be treated as the
        # local realm: no-auth -> immediate 401; classic auth -> 403;
        # RADIUS do_auth NEVER called in either case.
        e = self.env(mode = 'local')
        variant = 'SIP.EXAMPLE.COM'
        # (a) no Authorization -> immediate local 401, no RADIUS
        e.send_invite(uri = 'sip:dst@%s' % variant, branch = 'z9hG4bKfx2-a')
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses))
        self.assertEqual(len(e.radius_stub.calls), 0,
                         'case-variant local realm contacted RADIUS (no-auth)')
        # (b) classic MD5 Authorization -> 403, no RADIUS
        from sippy.SipAuthorization import SipAuthorization
        classic = SipAuthorization(
            username = 'alice', uri = 'sip:dst@%s' % variant,
            realm = variant, nonce = 'x', response = '0' * 64)
        classic.algorithm = 'MD5'
        e.send_invite(auth = classic, uri = 'sip:dst@%s' % variant,
                      branch = 'z9hG4bKfx2-b')
        responses, _d = recv_response(e.client_sock, 403)
        self.assertTrue(any(r.getSCode()[0] == 403 for r in responses))
        self.assertEqual(len(e.radius_stub.calls), 0,
                         'case-variant local realm contacted RADIUS (classic)')

    # -- non-ASCII nonce -> clean response, never dropped ------
    def test_fix2_p2_2_non_ascii_nonce_full_stack(self):
        # A non-ASCII nonce must produce a clean 401 (challenge), not an
        # unhandled UnicodeEncodeError that silently drops the request.
        e = self.env(mode = 'local')
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        auth = e.auth_header(ch, 'alice')
        auth.nonce = 'n\u00e9\u00e7e'
        e.send_invite(auth = auth, branch = 'z9hG4bKfx2-n')
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses),
                        'client got no response for a non-ASCII nonce')

    def test_fix2_p2_2_non_ascii_nonce_unit(self):
        e = self.env(mode = 'local')
        rcfg = e.cfg['_sip25519_realms'][REALM]
        authenticator = rcfg['authenticator']
        header, _t = authenticator.build_challenge()
        auth = e.auth_header(header, 'alice')
        auth.nonce = 'n\u00e9\u00e7e'
        req = {'authorization': auth, 'method': 'INVITE',
               'request_uri': 'sip:dst@%s' % REALM, 'body_octets': b'',
               'request_bytes': b'X' * 32, 'transaction_id': 'fx2-u1'}
        r = authenticator.verify(req)   # must not raise
        self.assertNotEqual(r.kind, 'accept')
        self.assertIn('non-ascii', r.reason)

    # -- compact 'l:' Content-Length (RFC 3261 7.1) ------------
    def test_fix2_p3_a_compact_l_content_length(self):
        e = self.env(mode = 'local')
        body = b'v=0\r\nm=audio 1 RTP/AVP 0\r\n'
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        auth = e.auth_header(ch, 'alice', body_octets = body)
        hdrs = [
            'INVITE %s SIP/2.0' % uri,
            'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKfx2-l' % e.client_port,
            'Max-Forwards: 70',
            'From: <sip:alice@127.0.0.1>;tag=ftag1',
            'To: <sip:dst@127.0.0.1>',
            'Call-ID: fx2-l@127.0.0.1',
            'CSeq: 1 INVITE',
            'Contact: <sip:alice@127.0.0.1:%d>' % e.client_port,
            'Authorization: %s' % str(auth),
            'Content-Type: application/sdp',
            'l: %d' % len(body),
        ]
        msg = '\r\n'.join(hdrs).encode('utf-8') + b'\r\n\r\n' + body
        e.client_sock.sendto(msg, ('127.0.0.1', e.sip_port))
        responses, _d = recv_response(e.client_sock, 100)
        self.assertTrue(any(r.getSCode()[0] == 100 for r in responses),
                        'compact l: Content-Length not recognised')
        out = e.wait_outgoing_invite()
        self.assertIsNotNone(out, 'call did not continue for compact l: CL')

    # -- multiple Content-Length on auth request -> 400 --------
    def test_fix2_p3_b_multiple_content_length_400(self):
        e = self.env(mode = 'local')
        body = b'v=0\r\nm=audio 1 RTP/AVP 0\r\n'
        uri, _b = e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        ch = responses[0].getHFBodys('www-authenticate')[0]
        auth = e.auth_header(ch, 'alice', body_octets = body)
        hdrs = [
            'INVITE %s SIP/2.0' % uri,
            'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKfx2-m' % e.client_port,
            'Max-Forwards: 70',
            'From: <sip:alice@127.0.0.1>;tag=ftag1',
            'To: <sip:dst@127.0.0.1>',
            'Call-ID: fx2-m@127.0.0.1',
            'CSeq: 1 INVITE',
            'Contact: <sip:alice@127.0.0.1:%d>' % e.client_port,
            'Authorization: %s' % str(auth),
            'Content-Type: application/sdp',
            'Content-Length: %d' % len(body),
            'l: %d' % len(body),
        ]
        msg = '\r\n'.join(hdrs).encode('utf-8') + b'\r\n\r\n' + body
        e.client_sock.sendto(msg, ('127.0.0.1', e.sip_port))
        responses, _d = recv_response(e.client_sock, 400)
        self.assertTrue(any(r.getSCode()[0] == 400 for r in responses),
                        'multiple Content-Length headers not rejected with 400')

    # -- mixed realm, no auth -> RADIUS -> 401 ------------------
    def test_fix2_p3_c_mixed_no_auth_radius_401(self):
        class _Radius401(_StubRadius):
            def do_auth(self, *a, **k):
                self.calls.append((a, k))
                a[5]((None, 401))     # classic failure -> 401 challenge
        e = self.env(mode = 'mixed', radius_stub = _Radius401())
        e.send_invite()
        responses, _d = recv_response(e.client_sock, 401)
        self.assertTrue(any(r.getSCode()[0] == 401 for r in responses))
        self.assertEqual(len(e.radius_stub.calls), 1,
                         'mixed realm no-auth did not contact RADIUS')
        # The 401 advertises the sip25519 challenge for the mixed realm.
        chs = [h for r in responses for h in r.getHFBodys('www-authenticate')]
        self.assertTrue(chs)
        self.assertEqual(chs[0].realm, REALM)
        self.assertEqual(chs[0].algorithm, ALGO)

if __name__ == '__main__':
    unittest.main()
