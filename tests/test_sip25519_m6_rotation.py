#
# Key rotation/revocation drills + config hardening.
#
# Coverage:
#   1a  client key rotation: trust holds old+new for one identity ->
#       both authenticate during the window; after old removed + reload
#       -> old rejected (fresh 401 challenge, never accept), new
#       accepted.  (real UDP, all 3 algorithms)
#   1b  server key rotation (UAC pins): old+new pinned -> challenges
#       from either accepted; old pin removed -> old-key challenge
#       aborts (DowngradeAbortError; no downgrade, no secret op).
#       (all 3 algorithms)
#   1c  server key swap on the UAS (new serverkey + live reload):
#       outstanding old-key nonces rejected cleanly; new challenge
#       works.  (real UDP, all 3 algorithms)
#   1d  revocation mid-session: a cached ACCEPT does not survive
#       revocation-via-reload (the trust re-check path, verified
#       under the reload swap).  (all 3 algorithms)
#   3   config hardening: duplicate keyid with conflicting identity,
#       unknown algorithm, world/group-readable private key files,
#       empty trust in local mode -- all rejected on load with
#       secret-free errors; reload failure keeps the old config.
#   5   reload via the management CLI (SimpleAPI
#       'sip25519_reload' command) -- success (rotation swap observed),
#       failure (old config kept, secret-free error), no recorded
#       config file (clear error); SIGHUP remains discAll.
#

import base64
import hashlib
import os
import random
import signal
import socket
import time
import unittest
from tests.sip25519_test_support import RISTRETTO_AVAILABLE

from sippy.Security.Sip25519 import x25519_algs, x25519_hmac_algs
if RISTRETTO_AVAILABLE:
    from sippy.Security.Sip25519 import ristretto_schnorr as R
else:
    R = None
from sippy.Security.Sip25519.trust import (
    PeerPins, PublicTrustStore, TrustEntry, TrustError)
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.auth_flow import (
    DowngradeAbortError, ReplayState, Sip25519Authenticator, Sip25519UAC,
    TransactionResultCache)
from sippy.Security.Sip25519.digest_ext import b64url_encode_canonical
from sippy.Security.Sip25519.config import (
    Sip25519ConfigError, load_client_secret, load_server_secret,
    sip25519_uas_realms)
from sippy.MyConfigParser import MyConfigParser

from tests.test_sip25519_uas import UASenv, make_invite, recv_response, REALM
if RISTRETTO_AVAILABLE:
    from tests.test_sip25519_r25519_uac import r_scalar
else:
    r_scalar = None

XHKDF = 'X25519-HKDF-SHA256'
XHMAC = 'X25519-HMAC-SHA256'
R_ALGO = 'R25519-SCHNORR-SHA256'
ALGOS = (XHKDF, XHMAC) + ((R_ALGO,) if RISTRETTO_AVAILABLE else ())
PEER = 'm6-peer'
URI = 'sip:dst@%s' % REALM
BODY = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
REQ_BYTES = ('INVITE %s SIP/2.0\r\n' % URI).encode() + \
    b'Via: SIP/2.0/UDP 127.0.0.1:60000;branch=z9hG4bKm6\r\n' + \
    b'From: <sip:alice@127.0.0.1>;tag=t1\r\n' + \
    b'To: <sip:dst@127.0.0.1>\r\n' + \
    b'Call-ID: m6@127.0.0.1\r\nCSeq: 1 INVITE\r\n\r\n'
SEED = 20261121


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


def _b64(pubkey):
    return base64.urlsafe_b64encode(pubkey).rstrip(b'=').decode()


class M6Env(object):
    """Real-UDP UAS (UASenv) + file writers for reload configs."""

    def __init__(self, algo):
        self.algo = algo
        rng = random.Random(SEED + 7)
        self.client_secret = _secret(rng, algo)
        self.client_pubkey = _derive_pubkey(algo, self.client_secret)
        self.server_secret = _secret(rng, algo)
        self.server_pubkey = _derive_pubkey(algo, self.server_secret)
        # A second (new) client identity key for the rotation window.
        self.new_client_secret = _secret(rng, algo)
        self.new_client_pubkey = _derive_pubkey(algo, self.new_client_secret)
        self.env = UASenv(mode = 'local', algos = algo,
                          client_secret = self.client_secret,
                          server_secret = self.server_secret,
                          client_pubkey = self.client_pubkey)
        self.b2bua = self.env.callmap

    # -- file writers ----------------------------------------------------
    def _write(self, name, data, mode = 'wb'):
        path = os.path.join(self.env.tmpdir, name)
        with open(path, mode) as f:
            f.write(data)
        return path

    def write_trust(self, name, entries):
        """entries: list of (identity, pubkey) for self.algo."""
        lines = []
        for identity, pubkey in entries:
            lines.append('keyid=%s algo=%s pubkey=%s identity=%s\n' %
                         (hashlib.sha256(pubkey).hexdigest(), self.algo,
                          _b64(pubkey), identity))
        return self._write(name, ''.join(lines), 'w')

    def write_serverkey(self, name, secret):
        path = self._write(name, secret)
        os.chmod(path, 0o600)
        return path

    def write_cfg(self, name, keyfile, serverkey):
        return self._write(name,
            '[sip25519]\nrealm=%s\nmode=local\nalgos=%s\nkeyfile=%s\n'
            'serverkey=%s\n' % (REALM, self.algo, keyfile, serverkey),
            'w')

    def reload(self, cfg_file):
        return self.b2bua.sip25519_reload(cfg_file)

    # -- raw UDP client flow (all 3 algorithms) --------------------------
    def _uac(self, client_secret, server_pubs):
        pins = PeerPins()
        for p in server_pubs:
            pins.add_pin(PEER, p)
        return Sip25519UAC(_registry(self.algo), pins, client_secret,
                           username = 'alice')

    def _first_invite(self, client_secret, server_pubs, branch, call_id,
                      body = BODY):
        """Send the first (pre)challenge INVITE; return (challenge, cc).

        The challenge is selected by VIA BRANCH: an earlier transaction
        on the same socket may still be receiving retransmitted 401s
        (its request was never answered), and a stale challenge must
        never be used (wrong nonce / wrong client-challenge binding).
        """
        pre = None
        cc = None
        if self.algo == R_ALGO:
            cc = os.urandom(32)
            pre = 'Digest algorithm=%s,client-challenge="%s"' % (
                R_ALGO, b64url_encode_canonical(cc))
        msg = make_invite(URI, call_id, branch, 1, self.env.client_port,
                          auth = pre, body = body)
        self.env.client_sock.sendto(msg, ('127.0.0.1', self.env.sip_port))
        from sippy.SipResponse import SipResponse
        end = time.monotonic() + 8.0
        sock = self.env.client_sock
        while time.monotonic() < end:
            sock.settimeout(max(0.05, end - time.monotonic()))
            try:
                d, _a = sock.recvfrom(65536)
            except (socket.timeout, OSError):
                break
            if not d.startswith(b'SIP/2.0 '):
                continue
            try:
                resp = SipResponse(
                    d.decode('utf-8', errors = 'backslashreplace'))
            except Exception:
                continue
            if resp.getSCode()[0] != 401:
                continue
            via = resp.getHFBodys('via')
            if via and via[0].getBranch() == branch:
                ch = resp.getHFBodys('www-authenticate')[0]
                return ch, cc
        raise AssertionError(
            'no 401 challenge matching branch %s for %s' %
            (branch, self.algo))

    def _build_auth(self, uac, ch, cc, body = BODY):
        if self.algo == R_ALGO:
            srv = dict(ch.otherparams).get('server-response')
            return uac.build_authorization_header(
                ch, PEER, REALM, 'INVITE', URI, body,
                client_challenge = cc, server_response = srv,
                qop_list = 'auth,auth-int')
        return uac.build_authorization_header(
            ch, PEER, REALM, 'INVITE', URI, body)

    def _send_authed(self, client_secret, server_pubs, branch, call_id,
                     body = BODY, wait_out = True, out_timeout = 4.0):
        """Full (pre)challenge -> 401 -> authed INVITE round trip.

        Returns (codes, out): the response codes seen in a short window
        after the authed INVITE, and the O-leg INVITE bytes on the dst
        socket (the ACCEPT signal) when wait_out, else None.  NOTE: the
        UAS answers every INVITE with 100 Trying BEFORE the auth gate,
        so 100 alone is not an accept signal; a verification failure
        surfaces as a 401 with a fresh challenge (never an O-leg).
        """
        ch, cc = self._first_invite(client_secret, server_pubs, branch,
                                    call_id, body)
        uac = self._uac(client_secret, server_pubs)
        auth = self._build_auth(uac, ch, cc, body)
        msg = make_invite(URI, call_id, branch, 1, self.env.client_port,
                          auth = auth, body = body)
        self.env.client_sock.sendto(msg, ('127.0.0.1', self.env.sip_port))
        return self._codes(deadline = 1.5), \
            (self.env.wait_outgoing_invite(timeout = out_timeout)
             if wait_out else None)

    def _codes(self, deadline = 2.5):
        """All SIP response codes seen on the client socket in the window."""
        from sippy.SipResponse import SipResponse
        codes = []
        end = time.monotonic() + deadline
        sock = self.env.client_sock
        while time.monotonic() < end:
            sock.settimeout(max(0.05, end - time.monotonic()))
            try:
                d, _a = sock.recvfrom(65536)
            except (socket.timeout, OSError):
                break
            if d.startswith(b'SIP/2.0 '):
                try:
                    codes.append(SipResponse(
                        d.decode('utf-8', errors = 'backslashreplace'))
                        .getSCode()[0])
                except Exception:
                    pass
        return codes

    def cleanup(self):
        self.env.cleanup()


# ---------------------------------------------------------------------------
# 1a. Client key rotation (real UDP, all 3 algorithms)
# ---------------------------------------------------------------------------
class TestClientKeyRotation(unittest.TestCase):

    def test_window_and_revoke(self):
        for i, algo in enumerate(ALGOS):
            with self.subTest(algo = algo):
                m = M6Env(algo)
                try:
                    base = 100 * i
                    # v1: only the old client key (the UASenv baseline).
                    codes, out = m._send_authed(m.client_secret,
                                                (m.server_pubkey,),
                                                'z9hG4bKm6a%d-0' % base,
                                                'm6a%d-0@127.0.0.1' % base)
                    self.assertIsNotNone(out,
                                         '%s: baseline must accept '
                                         '(O-leg); codes %r' % (algo, codes))
                    # v2: rotation window (old + new for 'alice').
                    cf2 = m.write_cfg(
                        'c2.cfg',
                        m.write_trust('t2.key', [
                            ('alice', m.client_pubkey),
                            ('alice', m.new_client_pubkey)]),
                        m.env.serverkey)
                    ok, msg = m.reload(cf2)
                    self.assertTrue(ok, msg)
                    _c, out = m._send_authed(m.client_secret,
                                             (m.server_pubkey,),
                                             'z9hG4bKm6a%d-1' % base,
                                             'm6a%d-1@127.0.0.1' % base)
                    self.assertIsNotNone(out,
                                         '%s: OLD key must authenticate '
                                         'during the window; got None' %
                                         algo)
                    _c, out = m._send_authed(m.new_client_secret,
                                             (m.server_pubkey,),
                                             'z9hG4bKm6a%d-2' % base,
                                             'm6a%d-2@127.0.0.1' % base)
                    self.assertIsNotNone(out,
                                         '%s: NEW key must authenticate '
                                         'during the window; got None' %
                                         algo)
                    # v3: old key revoked (trust holds only the new one).
                    cf3 = m.write_cfg(
                        'c3.cfg',
                        m.write_trust('t3.key',
                                      [('alice', m.new_client_pubkey)]),
                        m.env.serverkey)
                    ok, msg = m.reload(cf3)
                    self.assertTrue(ok, msg)
                    codes, out = m._send_authed(m.client_secret,
                                                (m.server_pubkey,),
                                                'z9hG4bKm6a%d-3' % base,
                                                'm6a%d-3@127.0.0.1' % base,
                                                wait_out = False,
                                                out_timeout = 1.0)
                    self.assertIsNone(out,
                                     '%s: revoked OLD key must NEVER '
                                     'accept (no O-leg); codes %r' %
                                     (algo, codes))
                    self.assertIn(401, codes,
                                  '%s: revoked OLD key must be rejected '
                                  'with a fresh challenge (401); got %r' %
                                  (algo, codes))
                    _c, out = m._send_authed(m.new_client_secret,
                                             (m.server_pubkey,),
                                             'z9hG4bKm6a%d-4' % base,
                                             'm6a%d-4@127.0.0.1' % base)
                    self.assertIsNotNone(out,
                                         '%s: NEW key must still '
                                         'authenticate after the window '
                                         'closed; got None' % algo)
                finally:
                    m.cleanup()


# ---------------------------------------------------------------------------
# 1b. Server key rotation on the UAC (pins), all 3 algorithms
# ---------------------------------------------------------------------------
class TestUacServerPinRotation(unittest.TestCase):

    def test_pins_window_and_revoke(self):
        for i, algo in enumerate(ALGOS):
            with self.subTest(algo = algo):
                rng = random.Random(SEED + 900 * (i + 1))
                reg = _registry(algo)
                client_secret = _secret(rng, algo)
                client_pubkey = _derive_pubkey(algo, client_secret)
                srv_old = _secret(rng, algo)
                srv_new = _secret(rng, algo)
                pub_old = _derive_pubkey(algo, srv_old)
                pub_new = _derive_pubkey(algo, srv_new)
                trust = PublicTrustStore()
                trust.add(TrustEntry(REALM, 'alice', client_pubkey, algo))
                if algo == R_ALGO:
                    cc = rng.randbytes(32)
                    authn_old = Sip25519Authenticator(
                        REALM, srv_old, reg, trust, NonceCodec(),
                        LiveNonceTable(), ReplayState(),
                        result_cache = TransactionResultCache(),
                        algorithm = algo)
                    authn_new = Sip25519Authenticator(
                        REALM, srv_new, reg, trust, NonceCodec(),
                        LiveNonceTable(), ReplayState(),
                        result_cache = TransactionResultCache(),
                        algorithm = algo)
                    ch_old, _t = authn_old.build_challenge('INVITE', URI, cc)
                    ch_new, _t = authn_new.build_challenge('INVITE', URI, cc)

                    def build(ch, uac):
                        srv = dict(ch.otherparams).get('server-response')
                        return uac.build_authorization_header(
                            ch, 'srv', REALM, 'INVITE', URI, BODY,
                            client_challenge = cc, server_response = srv,
                            qop_list = 'auth,auth-int')
                else:
                    authn_old = Sip25519Authenticator(
                        REALM, srv_old, reg, trust, NonceCodec(),
                        LiveNonceTable(), ReplayState(),
                        result_cache = TransactionResultCache(),
                        algorithm = algo)
                    authn_new = Sip25519Authenticator(
                        REALM, srv_new, reg, trust, NonceCodec(),
                        LiveNonceTable(), ReplayState(),
                        result_cache = TransactionResultCache(),
                        algorithm = algo)
                    ch_old, _t = authn_old.build_challenge()
                    ch_new, _t = authn_new.build_challenge()

                    def build(ch, uac):
                        return uac.build_authorization_header(
                            ch, 'srv', REALM, 'INVITE', URI, BODY)
                # Window: both server keys pinned -> both accepted.
                pins = PeerPins()
                pins.add_pin('srv', pub_old)
                pins.add_pin('srv', pub_new)
                uac = Sip25519UAC(reg, pins, client_secret, username = 'alice')
                a_old = build(ch_old, uac)
                self.assertIsNotNone(a_old,
                                     'old-key challenge must be accepted '
                                     'during the window')
                a_new = build(ch_new, uac)
                self.assertIsNotNone(a_new,
                                     'new-key challenge must be accepted '
                                     'during the window')
                # Revocation: old pin removed -> old-key challenge ABORTS
                # (no downgrade to classic, no client secret operation).
                pins2 = PeerPins()
                pins2.add_pin('srv', pub_new)
                uac2 = Sip25519UAC(reg, pins2, client_secret,
                                   username = 'alice')
                aborted = False
                try:
                    build(ch_old, uac2)
                except DowngradeAbortError:
                    aborted = True
                self.assertTrue(aborted,
                                'challenge from the OLD (unpinned) server '
                                'key must abort (DowngradeAbortError); no '
                                'downgrade, no secret op')
                # The new pin still works after the old one is gone.
                a2 = build(ch_new, uac2)
                self.assertIsNotNone(a2,
                                     'new-key challenge must still be '
                                     'accepted after old-pin revocation')


# ---------------------------------------------------------------------------
# 1c. Server key swap on the UAS (real UDP, all 3 algorithms)
# ---------------------------------------------------------------------------
class TestUasServerKeySwap(unittest.TestCase):

    def test_old_nonce_rejected_new_challenge_works(self):
        for i, algo in enumerate(ALGOS):
            with self.subTest(algo = algo):
                m = M6Env(algo)
                rng = random.Random(SEED + 300 * (i + 1))
                new_srv = _secret(rng, algo)
                new_pub = _derive_pubkey(algo, new_srv)
                pubs = (m.server_pubkey, new_pub)
                base = 200 * i
                try:
                    # Get a challenge minted under the OLD server key
                    # (client pins both keys).
                    ch_old, cc = m._first_invite(
                        m.client_secret, pubs,
                        'z9hG4bKm6c%d-0' % base,
                        'm6c%d-0@127.0.0.1' % base)
                    # Swap the server key + reload (trust unchanged).
                    cf2 = m.write_cfg(
                        'c2.cfg',
                        m.write_trust('t2.key',
                                      [('alice', m.client_pubkey)]),
                        m.write_serverkey('sk2.key', new_srv))
                    ok, msg = m.reload(cf2)
                    self.assertTrue(ok, msg)
                    # Respond to the OLD challenge: the old nonce was
                    # minted under the old key/MAC -- the swapped-in
                    # authenticator must reject it cleanly (never
                    # accept).
                    uac = m._uac(m.client_secret, pubs)
                    auth = m._build_auth(uac, ch_old, cc)
                    msg = make_invite(URI, 'm6c%d-0@127.0.0.1' % base,
                                      'z9hG4bKm6c%d-0' % base, 1,
                                      m.env.client_port, auth = auth)
                    m.env.client_sock.sendto(
                        msg, ('127.0.0.1', m.env.sip_port))
                    codes = m._codes(deadline = 1.5)
                    out = m.env.wait_outgoing_invite(timeout = 1.0)
                    self.assertIsNone(out,
                                     '%s: a challenge from the OLD server '
                                     'key must never be accepted after '
                                     'the swap (no O-leg); codes %r' %
                                     (algo, codes))
                    self.assertTrue(any(c in (401, 403) for c in codes),
                                    '%s: the old-key proof must be rejected '
                                    'cleanly (401 fresh challenge or 403); '
                                    'got %r' % (algo, codes))
                    # A fresh challenge from the NEW key works.
                    _c, out = m._send_authed(m.client_secret, pubs,
                                             'z9hG4bKm6c%d-1' % base,
                                             'm6c%d-1@127.0.0.1' % base)
                    self.assertIsNotNone(out,
                                         '%s: new-key challenge must '
                                         'complete (O-leg); got None' %
                                         algo)
                finally:
                    m.cleanup()


# ---------------------------------------------------------------------------
# 1d. Cached ACCEPT must not survive revocation via reload
# ---------------------------------------------------------------------------
class TestCachedAcceptDoesNotSurviveReloadRevocation(unittest.TestCase):

    def test_retransmit_rechecked_against_new_trust(self):
        for i, algo in enumerate(ALGOS):
            with self.subTest(algo = algo):
                m = M6Env(algo)
                try:
                    realms = m.env.cfg['_sip25519_realms']
                    authn = realms[REALM]['authenticators'][0]
                    # Real challenge from the running UAS.
                    ch, cc = m._first_invite(
                        m.client_secret, (m.server_pubkey,),
                        'z9hG4bKm6d%d-0' % i,
                        'm6d%d-0@127.0.0.1' % i)
                    uac = m._uac(m.client_secret, (m.server_pubkey,))
                    auth = m._build_auth(uac, ch, cc)
                    req = {
                        'authorization': auth,
                        'method': 'INVITE',
                        'request_uri': URI,
                        'body_octets': BODY,
                        'request_bytes': REQ_BYTES,
                        'transaction_id': 'm6d-%d' % i,
                    }
                    res1 = authn.verify(req)
                    self.assertEqual(res1.kind, 'accept',
                                     '%s: first proof must be accepted '
                                     '(and cached)' % algo)
                    # Revocation via reload: same server key (authenticator
                    # reused; trust store swapped in), client key removed
                    # (a second key keeps the local trust non-empty).
                    cf2 = m.write_cfg(
                        'c2.cfg',
                        m.write_trust(
                            't2.key',
                            [('account1', m.new_client_pubkey)]),
                        m.env.serverkey)
                    ok, msg = m.reload(cf2)
                    self.assertTrue(ok, msg)
                    # Same transaction again (retransmit: same octets,
                    # same proof, same transaction id): the cached ACCEPT
                    # must be re-checked against the NEW trust and
                    # dropped -- never served.
                    res2 = authn.verify(req)
                    self.assertNotEqual(res2.kind, 'accept',
                                        '%s: a cached ACCEPT must not '
                                        'survive revocation via reload '
                                        '(got %r)' % (algo, res2.kind))
                finally:
                    m.cleanup()


# ---------------------------------------------------------------------------
# 3. Config hardening (unit)
# ---------------------------------------------------------------------------
class TestConfigHardening(unittest.TestCase):

    def _keyfile_text(self, lines):
        return ''.join(l + '\n' for l in lines)

    def _entry(self, pubkey, algo, identity):
        return 'keyid=%s algo=%s pubkey=%s identity=%s' % (
            hashlib.sha256(pubkey).hexdigest(), algo, _b64(pubkey), identity)

    def test_conflicting_identity_same_keyid_rejected(self):
        rng = random.Random(SEED + 1)
        pub = x25519_algs.derive_public_key(rng.randbytes(32))
        text = self._keyfile_text([
            self._entry(pub, XHKDF, 'alice'),
            self._entry(pub, XHKDF, 'bob')])
        try:
            from sippy.Security.Sip25519 import trust as trust_mod
            trust_mod.parse_keyfile(text, REALM)
            self.fail('duplicate keyid with conflicting identities must '
                      'be rejected')
        except TrustError as e:
            self.assertIn('conflicting identities', str(e))
            self.assertNotIn(_b64(pub), str(e),
                             'error must be secret-free')

    def test_unknown_algorithm_rejected(self):
        rng = random.Random(SEED + 2)
        pub = x25519_algs.derive_public_key(rng.randbytes(32))
        text = self._keyfile_text([
            self._entry(pub, 'NOPE-9999', 'alice')])
        from sippy.Security.Sip25519 import trust as trust_mod
        try:
            trust_mod.parse_keyfile(text, REALM)
            self.fail('an unregistered algorithm token must be rejected')
        except TrustError as e:
            self.assertIn('unregistered algorithm', str(e))

    def test_private_key_files_must_be_0600(self):
        import tempfile
        import shutil
        tmpdir = tempfile.mkdtemp(prefix = 'sip25519-m6-perm-')
        try:
            rng = random.Random(SEED + 3)
            secret = rng.randbytes(32)
            for name in ('world-readable.key', 'group-readable.key'):
                path = os.path.join(tmpdir, name)
                with open(path, 'wb') as f:
                    f.write(secret)
                os.chmod(path, 0o644 if name.startswith('world') else 0o640)
                for loader in (load_server_secret, load_client_secret):
                    with self.assertRaises(Sip25519ConfigError) as cm:
                        loader(path)
                    self.assertNotIn(secret.hex(), str(cm.exception),
                                     'error must be secret-free')
            path = os.path.join(tmpdir, 'ok.key')
            with open(path, 'wb') as f:
                f.write(secret)
            os.chmod(path, 0o600)
            self.assertEqual(load_server_secret(path), secret)
            self.assertEqual(load_client_secret(path), secret)
        finally:
            shutil.rmtree(tmpdir, ignore_errors = True)

    def test_empty_trust_rejected_in_local_mode(self):
        import tempfile
        import shutil
        tmpdir = tempfile.mkdtemp(prefix = 'sip25519-m6-empty-')
        try:
            rng = random.Random(SEED + 4)
            secret = rng.randbytes(32)
            kf = os.path.join(tmpdir, 'empty.key')
            with open(kf, 'w') as f:
                f.write('# no trusted keys\n')
            sk = os.path.join(tmpdir, 'server.key')
            with open(sk, 'wb') as f:
                f.write(secret)
            os.chmod(sk, 0o600)
            for mode, ok in (('local', False), ('mixed', True)):
                cfg = MyConfigParser()
                cfg.add_section('sip25519')
                cfg.set('sip25519', 'realm', REALM)
                cfg.set('sip25519', 'mode', mode)
                cfg.set('sip25519', 'algos', XHKDF)
                cfg.set('sip25519', 'keyfile', kf)
                cfg.set('sip25519', 'serverkey', sk)
                if ok:
                    realms = sip25519_uas_realms(cfg)
                    self.assertIn(REALM, realms)
                else:
                    try:
                        sip25519_uas_realms(cfg)
                        self.fail('empty trust in LOCAL mode must be '
                                  'rejected on load')
                    except Sip25519ConfigError as e:
                        self.assertIn('empty', str(e))
        finally:
            shutil.rmtree(tmpdir, ignore_errors = True)

    def test_reload_failure_keeps_previous_config(self):
        m = M6Env(XHKDF)
        try:
            cf1 = m.write_cfg(
                'c1.cfg',
                m.write_trust('t1.key', [('alice', m.client_pubkey)]),
                m.env.serverkey)
            ok, msg = m.reload(cf1)
            self.assertTrue(ok, msg)
            old_realms = m.env.cfg['_sip25519_realms']
            old_authn = old_realms[REALM]['authenticators'][0]
            # The NEW file's serverkey is world-readable -> the load
            # must fail and the previous configuration must be kept
            # intact (same dict, same authenticator).
            badsk = m.write_serverkey('bad.key', m.server_secret)
            os.chmod(badsk, 0o644)
            cf2 = m.write_cfg(
                'c2.cfg',
                m.write_trust('t2.key', [('alice', m.client_pubkey)]),
                badsk)
            ok, msg = m.reload(cf2)
            self.assertFalse(ok, 'a bad new config must fail the reload')
            self.assertIn('keeping previous', msg)
            self.assertNotIn(m.server_secret.hex(), msg,
                             'the error must be secret-free')
            self.assertIs(m.env.cfg['_sip25519_realms'], old_realms,
                          'the previous realms dict must be untouched')
            self.assertIs(m.env.cfg['_sip25519_realms'][REALM]
                          ['authenticators'][0], old_authn,
                          'the previous authenticator must be untouched')
        finally:
            m.cleanup()

    def test_reload_same_key_reuses_authenticator_and_swaps_trust(self):
        m = M6Env(XHKDF)
        try:
            cf1 = m.write_cfg(
                'c1.cfg',
                m.write_trust('t1.key', [('alice', m.client_pubkey)]),
                m.env.serverkey)
            ok, _msg = m.reload(cf1)
            self.assertTrue(ok, _msg)
            old_authn = m.env.cfg['_sip25519_realms'][REALM] \
                ['authenticators'][0]
            cf2 = m.write_cfg(
                'c2.cfg',
                m.write_trust(
                    't2.key',
                    [('alice', m.client_pubkey),
                     ('alice', m.new_client_pubkey)]),
                m.env.serverkey)
            ok, _msg = m.reload(cf2)
            self.assertTrue(ok, _msg)
            rcfg = m.env.cfg['_sip25519_realms'][REALM]
            self.assertIs(rcfg['authenticators'][0], old_authn,
                          'same long-term key: the authenticator (nonce/'
                          'replay state) must be reused')
            self.assertEqual(len(rcfg['trust']), 2,
                             'the trust store must be the NEW one')
        finally:
            m.cleanup()

    def test_reload_new_key_builds_fresh_authenticator(self):
        m = M6Env(XHKDF)
        try:
            cf1 = m.write_cfg(
                'c1.cfg',
                m.write_trust('t1.key', [('alice', m.client_pubkey)]),
                m.env.serverkey)
            ok, _msg = m.reload(cf1)
            self.assertTrue(ok, _msg)
            old_authn = m.env.cfg['_sip25519_realms'][REALM] \
                ['authenticators'][0]
            rng = random.Random(SEED + 5)
            new_srv = rng.randbytes(32)
            cf2 = m.write_cfg(
                'c2.cfg',
                m.write_trust('t2.key', [('alice', m.client_pubkey)]),
                m.write_serverkey('sk2.key', new_srv))
            ok, _msg = m.reload(cf2)
            self.assertTrue(ok, _msg)
            rcfg = m.env.cfg['_sip25519_realms'][REALM]
            self.assertIsNot(rcfg['authenticators'][0], old_authn,
                             'a changed server key must get a rebuilt '
                             'authenticator (fresh nonce MAC key / '
                             'nonce table)')
        finally:
            m.cleanup()


class TestM6CliReload(unittest.TestCase):
    """Reload via the management CLI (SimpleAPI command
    'sip25519_reload'); SIGHUP keeps its historical disconnect-all."""

    class _FakeCLI(object):
        def __init__(self):
            self.out = []

        def send(self, data):
            self.out.append(data)

        def close(self):
            pass

    @staticmethod
    def _api(cfg):
        from sippy.B2B.SimpleAPI import B2BSimpleAPI
        api = B2BSimpleAPI.__new__(B2BSimpleAPI)  # no socket wiring
        api.global_config = cfg
        return api

    def test_cli_reload_success_and_failure(self):
        m = M6Env(XHKDF)
        try:
            m.env.cfg['_cmap'] = m.env.callmap  # real b2bua does this
            api = self._api(m.env.cfg)
            clim = self._FakeCLI()
            # 1) success: rotation window file -> swap observed.
            cf2 = m.write_cfg(
                'cli2.cfg',
                m.write_trust('ct2.key', [
                    ('alice', m.client_pubkey),
                    ('alice', m.new_client_pubkey)]),
                m.env.serverkey)
            m.env.cfg['_sip25519_cfg_file'] = cf2
            api.recvCommand(clim, 'sip25519_reload')
            self.assertTrue(any('sip25519 reload ok' in o for o in clim.out),
                            'CLI must report the secret-free success; %r'
                            % clim.out)
            self.assertEqual(
                len(m.env.cfg['_sip25519_realms'][REALM]['trust']), 2,
                'the rotation swap must be observed after the CLI reload')
            # 2) failure: bad new file (world-readable serverkey) ->
            #    error reported, old config kept, no exception.
            badsk = m.write_serverkey('badcli.key', m.server_secret)
            os.chmod(badsk, 0o644)
            cf3 = m.write_cfg(
                'cli3.cfg',
                m.write_trust('ct3.key', [('alice', m.client_pubkey)]),
                badsk)
            old_realms = m.env.cfg['_sip25519_realms']
            m.env.cfg['_sip25519_cfg_file'] = cf3
            clim2 = self._FakeCLI()
            api.recvCommand(clim2, 'sip25519_reload')
            self.assertTrue(
                any('sip25519 reload failed, keeping previous'
                    in o for o in clim2.out),
                'CLI must report the secret-free failure; %r' % clim2.out)
            self.assertNotIn(m.server_secret.hex(), ''.join(clim2.out))
            self.assertIs(m.env.cfg['_sip25519_realms'], old_realms,
                          'the previous configuration must be kept intact')
            # 3) no recorded config file -> clear error, no crash.
            m.env.cfg['_sip25519_cfg_file'] = None
            clim3 = self._FakeCLI()
            api.recvCommand(clim3, 'sip25519_reload')
            self.assertTrue(
                any('no sip25519 configuration file is recorded' in o
                    for o in clim3.out),
                'CLI must report the missing config file; %r'
                % clim3.out)
            # 4) SIGHUP is still the historical disconnect-all (the
            #    CallMap installed it in the main thread on startup; the
            #    registered handler is the Signal wrapper whose callback
            #    is CallMap.discAll).
            handler = signal.getsignal(signal.SIGHUP)
            self.assertIsNotNone(handler, 'SIGHUP handler missing')
            sigobj = getattr(handler, '__self__', None)
            self.assertIsNotNone(sigobj,
                                 'SIGHUP must be the b2bua Signal wrapper')
            self.assertIs(sigobj.callback.__func__, m.env.callmap.discAll.__func__,
                           'SIGHUP callback must be CallMap.discAll')
            self.assertIs(sigobj.callback.__self__, m.env.callmap)
        finally:
            m.cleanup()


if __name__ == '__main__':
    unittest.main()
