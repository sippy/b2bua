#
# Production REGISTER wiring.
#
# Real-UDP REGISTER through the production IoTUAS initialization path
# (IoTUAS.__init__ -> SipRegistrationAgent -> SipTransactionManager ->
# real UDP), answering challenges with the real sip25519 crypto/auth
# code (Sip25519Authenticator.verify over the exact wire octets).
#
# The ONLY stub is the missing rtpsynth hardware library (narrow
# sys.modules stub; it is the cause of the 4 known rtpsynth loader
# errors and is unrelated to the REGISTER path).  IoTUAS, RTPGen
# (imported but not exercised), the registration agent, the TM and the
# crypto all run for real.
#
# Covers (acceptance):
#   - REGISTER 401 success through the production IoTUAS init path
#   - 407 emits Proxy-Authorization
#   - pinned-key rejection (fail closed, no classic downgrade)
#   - classic-only challenge cannot downgrade
#   - retry bound (1 + 3 REGISTERs, then rfail_cb)
#   - no configured flag preserves classic registration behavior
#   - config entry point (temp 0600 credentials, secret-free errors,
#     no key logging)

import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..'))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
if os.path.join(REPO, 'apps', 'iot') not in sys.path:
    sys.path.insert(0, os.path.join(REPO, 'apps', 'iot'))

# The rtpsynth hardware library is absent in this environment (the known
# 4 rtpsynth loader errors).  When it is genuinely ABSENT, a minimal stub
# is installed ONLY for the duration of the IoTUAS/RTPGen/pel_collect
# imports below and removed again (scoped, not process-wide), so it can
# never shadow a real installed rtpsynth (checked via importlib.util.
# find_spec) or leak into later test modules.  If the real library is
# installed, nothing is stubbed.  Everything else is real code.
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
    # Temporary entries, removed right after the imports below.
    sys.modules['rtpsynth'] = _pkg
    sys.modules['rtpsynth.RtpSynth'] = _mod

from sippy.MyConfigParser import MyConfigParser
from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519.config import Sip25519ConfigError
from sippy.Security.Sip25519.auth_flow import (
    Sip25519Authenticator, ReplayState, TransactionResultCache)
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry
from sippy.SipHeader import SipHeader
from sippy.SipProxyAuthenticate import SipProxyAuthenticate
from sippy.SipRequest import SipRequest
from sippy.SipExpires import SipExpires

from tests.test_sip25519_uas import ALGO, free_port
from tests.test_sip25519_uac import (
    _ED2Runner, E2E_REALM, make_clientkey, make_peerkeyfile)

# Import the production caller path (IoTUAS -> RTPGen -> rtpsynth) with
# the temporary stub entries in place ONLY if we installed them (i.e.
# rtpsynth is not really installed); restore sys.modules right after so
# the stub cannot leak into later test modules or shadow a real library.
try:
    from IoTUAS import IoTUAS
    from pel_collect import load_sip25519_config
finally:
    if not _RTPSYNTH_INSTALLED:
        sys.modules.pop('rtpsynth', None)
        sys.modules.pop('rtpsynth.RtpSynth', None)

REALM = E2E_REALM


class _RecordingLogger(object):
    """Records every written chunk (for the no-key-logging check)."""
    def __init__(self):
        self.text = []
    def write(self, *a, **k):
        for x in a:
            if isinstance(x, str):
                self.text.append(x)
            elif isinstance(x, bytes):
                self.text.append(x.decode('utf-8', 'replace'))


class RegisterServer(object):
    """A real UDP REGISTER server driving REAL sip25519 authentication.

    Unauthenticated REGISTER -> 401 (or 407) with a fresh real
    sip25519 challenge (Sip25519Authenticator.build_challenge).
    REGISTER with Authorization -> full verify() over the exact wire
    octets; 200 OK only on ACCEPT, else 403.  ``always_challenge``
    keeps issuing fresh 401s (server that never accepts -- retry-bound
    test).  ``classic`` answers with a classic MD5 challenge only.
    """
    def __init__(self, authn, mode='401', always_challenge = False,
                 accept_on_any_auth = False):
        self.authn = authn
        self.mode = mode
        self.always_challenge = always_challenge
        # classic-only 401 (MD5) or, for the no-flag classic test,
        # accept any Authorization (classic Digest-style server).
        self.accept_on_any_auth = accept_on_any_auth
        self.skt = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.skt.bind(('127.0.0.1', 0))
        self.port = self.skt.getsockname()[1]
        self.count = 0
        self.accepted = None
        self.accepted_hf = None
        self._running = True
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self):
        while self._running:
            self.skt.settimeout(0.2)
            try:
                data, addr = self.skt.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                # Only expected during shutdown (stop() joins the loop
                # before closing the socket); any other OSError is a
                # real error and is surfaced.
                if not self._running:
                    return
                raise
            if not data.startswith(b'REGISTER '):
                continue
            self.count += 1
            req = SipRequest(data.decode('utf-8'))
            has_auth = req.countHFs('authorization') > 0 or \
                req.countHFs('proxy-authorization') > 0
            if not has_auth or self.always_challenge:
                self._send_challenge(req, addr)
                continue
            if self.accept_on_any_auth:
                hf = 'authorization' if req.countHFs('authorization') > 0 \
                    else 'proxy-authorization'
                resp = req.genResponse(200, 'OK')
                resp.appendHeader(SipHeader(name='expires', body=SipExpires(body='300')))
                self.skt.sendto(str(resp).encode('utf-8'), addr)
                self.accepted = data
                self.accepted_hf = hf
                self._running = False
                continue
            authz = req.getHFBody('authorization') if \
                req.countHFs('authorization') > 0 \
                else req.getHFBody('proxy-authorization')
            hdrs, body = data.split(b'\r\n\r\n', 1)
            result = self.authn.verify({
                'authorization': authz,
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
                resp.appendHeader(SipHeader(name='expires', body=SipExpires(body='300')))
                self.skt.sendto(str(resp).encode('utf-8'), addr)
                self.accepted = data
                self.accepted_hf = 'authorization' if \
                    req.countHFs('authorization') > 0 else 'proxy-authorization'
                self._running = False
            else:
                self.skt.sendto(
                    str(req.genResponse(403, 'Auth Failed')).encode('utf-8'),
                    addr)

    def _send_challenge(self, req, addr):
        if self.mode == 'classic':
            resp = req.genResponse(401, 'Unauthorized')
            # A properly constructed challenge header (a raw string body
            # would not serialize).
            resp.appendHeader(SipHeader(
                'WWW-Authenticate: Digest realm="%s",nonce="st4n1",'
                'qop="auth",algorithm=MD5' % REALM))
            self.skt.sendto(str(resp).encode('utf-8'), addr)
            return
        hdr, _tok = self.authn.build_challenge()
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
        self.skt.sendto(str(resp).encode('utf-8'), addr)

    def stop(self):
        # Deterministic shutdown: signal the loop, wait for it to exit
        # (poll interval <= 0.2 s), then close the socket — no
        # close-while-receiving BadFD race.
        self._running = False
        self._t.join(2.0)
        try:
            self.skt.close()
        except OSError:
            pass


def wait_for(pred, timeout=8.0, interval=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(interval)
    return False


def iotuas_cfg(nh_port, logger):
    # A plain dict, exactly like the production pel_collect.py global_config
    # (the TM needs only the underscore-prefixed private keys).
    return {
        'nh_addr': ('127.0.0.1', nh_port),
        '_sip_address': '127.0.0.1',
        '_sip_port': free_port(),
        '_sip_logger': logger,
    }


def write_sip25519_file(tmpdir, client_secret, peer, server_pubkey,
                        username=None, perms=0o600):
    ck = make_clientkey(tmpdir, client_secret)
    pk = make_peerkeyfile(tmpdir, peer, server_pubkey)
    path = os.path.join(tmpdir, 'sip25519.ini')
    with open(path, 'w') as f:
        f.write('[sip25519]\n')
        f.write('clientkey = %s\n' % ck)
        f.write('peerkeyfile = %s\n' % pk)
        if username:
            f.write('username = %s\n' % username)
    os.chmod(path, perms)
    return path


class TestRegisterWiring(unittest.TestCase):
    def setUp(self):
        _ED2Runner.start()
        self.cleanups = []
        self.tmpdir = tempfile.mkdtemp(prefix='sip25519-st4-')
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
            store.add(TrustEntry(REALM, ident, key, ALGO))
        return Sip25519Authenticator(REALM, server_secret,
            x25519_algs.make_registry(), store, NonceCodec(),
            LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache())

    # -- 1. 401 success through the production IoTUAS init path --------
    def test_register_401_success_via_iotuas_init(self):
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        authn = self._authn(server_secret, [
            ('alice', x25519_algs.derive_public_key(client_secret))])
        srv = RegisterServer(authn, mode='401')
        self.cleanups.append(srv.stop)
        cfgfile = write_sip25519_file(self.tmpdir, client_secret,
            '127.0.0.1',
            x25519_algs.derive_public_key(server_secret), 'alice')
        logger = _RecordingLogger()
        iua = IoTUAS(iotuas_cfg(srv.port, logger),
                     authname='alice', authpass='pw',
                     sip25519_config=load_sip25519_config(cfgfile))
        # The production init path attached the adapter to the agent.
        self.assertIsNotNone(iua.ragent.sip25519_uac)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'real REGISTER 401->200 did not complete')
        # The accepted REGISTER carried a REAL sip25519 Authorization
        # (the server only ACCEPTs after full crypto verify).
        self.assertIn(b'Authorization:', srv.accepted)
        auth = SipRequest(srv.accepted.decode('utf-8')).getHFBody(
            'authorization')
        self.assertEqual(auth.algorithm, ALGO)
        self.assertEqual(auth.username, 'alice')
        # No key material in the logs (secret-free operation).
        logtext = ''.join(logger.text)
        self.assertNotIn(client_secret.hex(), logtext)
        self.assertNotIn(client_secret.hex().upper(), logtext)

    # -- 2. 407 emits Proxy-Authorization ---------------------------------
    def test_register_407_proxy_authorization(self):
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        authn = self._authn(server_secret, [
            ('alice', x25519_algs.derive_public_key(client_secret))])
        srv = RegisterServer(authn, mode='407')
        self.cleanups.append(srv.stop)
        cfgfile = write_sip25519_file(self.tmpdir, client_secret,
            '127.0.0.1',
            x25519_algs.derive_public_key(server_secret), 'alice')
        iua = IoTUAS(iotuas_cfg(srv.port, _RecordingLogger()),
                     authname='alice', authpass='pw',
                     sip25519_config=load_sip25519_config(cfgfile))
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, '407 REGISTER did not complete')
        # The accepted retry carried Proxy-Authorization (407 path) and
        # no standalone Authorization.
        self.assertEqual(srv.accepted_hf, 'proxy-authorization')
        self.assertIn(b'Proxy-Authorization:', srv.accepted)
        self.assertIsNone(_find_hf(srv.accepted, b'Authorization:'))
        auth = SipRequest(srv.accepted.decode('utf-8')).getHFBody(
            'proxy-authorization')
        self.assertEqual(auth.algorithm, ALGO)

    # -- 3. pinned-key rejection: fail closed, no downgrade --------------
    def test_register_pinned_key_rejection(self):
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        authn = self._authn(server_secret, [
            ('alice', x25519_algs.derive_public_key(client_secret))])
        srv = RegisterServer(authn, mode='401')
        self.cleanups.append(srv.stop)
        # Pin a DIFFERENT server key for the next hop: the challenge key
        # is untrusted -> the adapter must refuse (no secret operation),
        # the agent must fail via rfail_cb, and never downgrade to
        # classic.
        wrong_pub = x25519_algs.derive_public_key(os.urandom(32))
        cfgfile = write_sip25519_file(self.tmpdir, client_secret,
            '127.0.0.1', wrong_pub, 'alice')
        fails = []
        iua = IoTUAS(iotuas_cfg(srv.port, _RecordingLogger()),
                     authname='alice', authpass='pw',
                     sip25519_config=load_sip25519_config(cfgfile))
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        got = wait_for(lambda: len(fails) >= 1, 8.0)
        self.assertTrue(got, 'untrusted challenge key did not fail')
        time.sleep(0.5)
        self.assertEqual(srv.count, 1,
                         'a retry was sent for an untrusted challenge')
        self.assertIsNone(srv.accepted)
        iua.ragent.stopregister()

    # -- 4. classic-only challenge cannot downgrade ----------------------
    def test_register_classic_only_no_downgrade(self):
        srv = RegisterServer(None, mode='classic')
        self.cleanups.append(srv.stop)
        client_secret = os.urandom(32)
        cfgfile = write_sip25519_file(self.tmpdir, client_secret,
            '127.0.0.1', os.urandom(32), 'alice')
        fails = []
        iua = IoTUAS(iotuas_cfg(srv.port, _RecordingLogger()),
                     authname='alice', authpass='pw',
                     sip25519_config=load_sip25519_config(cfgfile))
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        got = wait_for(lambda: len(fails) >= 1, 8.0)
        self.assertTrue(got, 'classic-only challenge did not fail')
        time.sleep(0.5)
        self.assertEqual(srv.count, 1,
                         'a retry was sent for a classic-only challenge')
        self.assertIsNone(srv.accepted)
        iua.ragent.stopregister()

    # -- 5. retry bound (1 + 3, then fail) --------------------------------
    def test_register_retry_bound(self):
        server_secret = os.urandom(32)
        client_secret = os.urandom(32)
        # Trust store does NOT contain the client key: every challenge
        # is answered, every verification fails -> the server keeps
        # challenging until the agent's bound is reached.
        authn = self._authn(server_secret, [])
        srv = RegisterServer(authn, mode='401', always_challenge=True)
        self.cleanups.append(srv.stop)
        cfgfile = write_sip25519_file(self.tmpdir, client_secret,
            '127.0.0.1',
            x25519_algs.derive_public_key(server_secret), 'alice')
        fails = []
        iua = IoTUAS(iotuas_cfg(srv.port, _RecordingLogger()),
                     authname='alice', authpass='pw',
                     sip25519_config=load_sip25519_config(cfgfile))
        iua.ragent.rfail_cb = lambda sl, arg: fails.append(sl)
        got = wait_for(lambda: len(fails) >= 1 and srv.count >= 4, 10.0)
        self.assertTrue(got, 'bound was not reached')
        # Exactly the initial REGISTER plus 3 retries (the bound), then
        # the failure callback.
        self.assertEqual(srv.count, 4,
                         'expected 1 + 3 REGISTERs, saw %d' % srv.count)
        self.assertEqual(len(fails), 1)
        iua.ragent.stopregister()

    # -- 6. no configured flag -> exactly classic behavior ---------------
    def test_no_flag_classic_behavior(self):
        # A classic Digest-style server: 401 MD5 challenge; accepts any
        # Authorization (the production path must answer with classic
        # MD5 when no sip25519 flag is given).
        srv = RegisterServer(None, mode='classic', accept_on_any_auth=True)
        self.cleanups.append(srv.stop)
        iua = IoTUAS(iotuas_cfg(srv.port, _RecordingLogger()),
                     authname='u1', authpass='p1')
        # No flag: the agent has no sip25519 adapter at all.
        self.assertIsNone(iua.ragent.sip25519_uac)
        got = wait_for(lambda: srv.accepted is not None, 8.0)
        self.assertTrue(got, 'classic registration did not complete')
        self.assertIn(b'Authorization:', srv.accepted)
        auth = SipRequest(srv.accepted.decode('utf-8')).getHFBody(
            'authorization')
        self.assertEqual(auth.algorithm, 'MD5')
        self.assertEqual(auth.username, 'u1')
        iua.ragent.stopregister()

    # -- 7. config entry point (0600 creds, secret-free errors) ----------
    def test_config_entry_point(self):
        client_secret = os.urandom(32)
        server_pubkey = x25519_algs.derive_public_key(os.urandom(32))
        # Valid 0600 credentials load through the shared parser/helper.
        cfgfile = write_sip25519_file(self.tmpdir, client_secret,
            '127.0.0.1', server_pubkey, 'alice')
        cfg = load_sip25519_config(cfgfile)
        self.assertTrue(cfg.has_section('sip25519'))
        adapter = IoTUAS.build_sip25519_uac(cfg, '127.0.0.1')
        self.assertIsNotNone(adapter)
        self.assertEqual(adapter.peer, '127.0.0.1')
        self.assertEqual(adapter.username, 'alice')
        # 0644 clientkey -> fail closed, secret-free error.
        bad_ck = make_clientkey(self.tmpdir, client_secret)
        os.chmod(bad_ck, 0o644)
        badfile = os.path.join(self.tmpdir, 'bad.ini')
        with open(badfile, 'w') as f:
            f.write('[sip25519]\nclientkey = %s\n' % bad_ck)
        badcfg = load_sip25519_config(badfile)
        try:
            IoTUAS.build_sip25519_uac(badcfg, '127.0.0.1')
            self.fail('0644 clientkey must be rejected (fail closed)')
        except Sip25519ConfigError as e:
            msg = str(e)
            self.assertNotIn(client_secret.hex(), msg,
                             'error message leaked key material')
        # File without a [sip25519] section.
        nosec = os.path.join(self.tmpdir, 'nosec.ini')
        with open(nosec, 'w') as f:
            f.write('[other]\nx = 1\n')
        with self.assertRaises(Sip25519ConfigError):
            load_sip25519_config(nosec)
        # Missing file.
        with self.assertRaises(Sip25519ConfigError):
            load_sip25519_config(os.path.join(self.tmpdir, 'nope.ini'))
        # A configured file without a clientkey refuses to fall back to
        # classic.
        nock = os.path.join(self.tmpdir, 'nock.ini')
        with open(nock, 'w') as f:
            f.write('[sip25519]\nusername = alice\n')
        try:
            IoTUAS.build_sip25519_uac(
                load_sip25519_config(nock), '127.0.0.1')
            self.fail('clientkey-less config must fail closed')
        except Sip25519ConfigError:
            pass
        # A typo'd option fails closed (parser validation) without
        # echoing the untrusted option name in the error message.
        typo = os.path.join(self.tmpdir, 'typo.ini')
        with open(typo, 'w') as f:
            f.write('[sip25519]\nclientkeyy = /nonexistent\n')
        try:
            load_sip25519_config(typo)
            self.fail('unknown option must fail closed')
        except Sip25519ConfigError as e:
            self.assertNotIn('clientkeyy', str(e),
                             'error message echoed untrusted option name')

    # -- 8. rtpsynth stub scoping ---------------------------------
    def test_rtpsynth_stub_scoping(self):
        # The narrow rtpsynth stub (installed only when the real
        # library is absent, via importlib.util.find_spec) must not
        # leave a module-global sys.modules entry behind (no leak into
        # later test modules) and must not shadow a real installed
        # library.
        if _RTPSYNTH_INSTALLED:
            # Real library present: nothing was stubbed; it imports.
            import rtpsynth.RtpSynth  # noqa: F401
        else:
            self.assertNotIn('rtpsynth', sys.modules,
                             'rtpsynth stub leaked into sys.modules')
            self.assertNotIn('rtpsynth.RtpSynth', sys.modules,
                             'rtpsynth.RtpSynth stub leaked into sys.modules')


def _find_hf(data, name):
    """Find a top-level header line (name at line start)."""
    for line in data.split(b'\r\n'):
        if line.startswith(name):
            return line
    return None


if __name__ == '__main__':
    unittest.main()
