#
# Tests for the sip25519-key CLI (sippy.Security.Sip25519.cli) against
# the shipped specification (documentation/sip25519-key-cli.md):
#   - generate: atomic no-clobber 0600 (umask-proof), no destination
#     symlink following, private staging + cleanup, no stdout;
#   - public: canonical unpadded base64url one-line output, type
#     inference from the envelope, --type required for legacy raw and
#     must match armored files, runtime round-trip (generated secrets
#     load via the runtime loaders and derive the same public bytes as
#     the algorithm APIs);
#   - trust-entry / peer-pin: public input only, keyid = SHA-256 of the
#     decoded public bytes, lines round-trip through the ACTUAL
#     loaders (trust keyfile / peer-pin keyfile), single-token identity
#     and peer validation, supported-algorithm tokens only;
#   - exit codes (0 / 2 / 1), secret-free stderr, no partial output.
#

import base64
import hashlib
import io
import os
import re
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from sippy.MyConfigParser import MyConfigParser
from sippy.Security.Sip25519 import cli, keyfile, trust
from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519.config import (
    load_server_secret, sip25519_uac_config)
from sippy.Security.Sip25519.digest_ext import (
    b64url_decode_canonical, b64url_encode_canonical)
from tests.sip25519_test_support import RISTRETTO_AVAILABLE, \
    skipUnlessRistretto

X_ALGO = 'X25519-HKDF-SHA256'
XHMAC_ALGO = 'X25519-HMAC-SHA256'
R_ALGO = 'R25519-SCHNORR-SHA256'
REALM = 'cli.example.net'
SECRET = bytes(range(1, 33))
PUB = x25519_algs.derive_public_key(SECRET)
PUB_B64 = b64url_encode_canonical(PUB)
KEYID = hashlib.sha256(PUB).hexdigest()

ENV_RE = re.compile(
    r'^-----BEGIN SIPPY (%s) PRIVATE KEY V1-----\n'
    r'[A-Za-z0-9+/]{43}=\n'
    r'-----END SIPPY (%s) PRIVATE KEY V1-----\n$' % (r'[A-Z0-9]+', r'[A-Z0-9]+'))


def run_cli(argv):
    """Run the CLI in-process; return (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix='sip25519-cli-')

    def tearDown(self):
        for f in os.listdir(self._tmp):
            p = os.path.join(self._tmp, f)
            if os.path.islink(p) or os.path.isfile(p):
                os.unlink(p)
        os.rmdir(self._tmp)

    def path(self, name):
        return os.path.join(self._tmp, name)

    def write_raw(self, name, secret=SECRET, mode=0o600):
        path = self.path(name)
        with open(path, 'wb') as f:
            f.write(secret)
        os.chmod(path, mode)
        return path

    def generate(self, name, key_type):
        return run_cli(['generate', '--type', key_type,
                        '--out', self.path(name)])

    def secret_of(self, path):
        with open(path, 'rb') as f:
            data = f.read()
        return keyfile.decode_private(data)[1]


class TestGenerate(CliBase):
    def test_x25519_typed_envelope_0600_no_stdout(self):
        old_umask = os.umask(0)
        try:
            code, out, err = self.generate('k.key', 'x25519')
        finally:
            os.umask(old_umask)
        self.assertEqual(code, 0)
        self.assertEqual(out, '')            # no stdout
        path = self.path('k.key')
        st = os.stat(path)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        with open(path, 'rb') as f:
            data = f.read()
        m = ENV_RE.match(data.decode('ascii'))
        self.assertIsNotNone(m, data)
        self.assertEqual(m.group(1), 'X25519')

    @skipUnlessRistretto
    def test_ristretto255_canonical_nonzero_scalar(self):
        from sippy.Security.Sip25519 import ristretto_schnorr
        code, out, _ = self.generate('rk.key', 'ristretto255')
        self.assertEqual(code, 0)
        self.assertEqual(out, '')
        secret = self.secret_of(self.path('rk.key'))
        ristretto_schnorr.validate_secret(secret)
        self.assertNotEqual(secret, b'\0' * 32)

    def test_refuses_existing_path_original_untouched(self):
        path = self.write_raw('old.key')
        code, out, err = self.generate('old.key', 'x25519')
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertNotEqual(err, '')
        self.assertEqual(self.secret_of(path), SECRET)   # unchanged
        self.assertNotIn('staging', os.listdir(self._tmp))

    def test_refuses_destination_symlink(self):
        link = self.path('link.key')
        target = self.path('target.key')
        os.symlink(target, link)
        code, out, err = run_cli(['generate', '--type', 'x25519',
                                  '--out', link])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertNotEqual(err, '')
        self.assertFalse(os.path.exists(target))   # never followed
        self.assertTrue(os.path.islink(link))

    def test_generate_failure_leaves_no_partial(self):
        # CLI boundary: a write failure publishes nothing, leaves no
        # staging, and the destination never exists.
        import errno as _errno
        import unittest.mock as mock
        path = self.path('k.key')
        before = os.listdir(self._tmp)
        def boom(fd):
            raise OSError(_errno.EIO, 'I/O error')
        with mock.patch('sippy.Security.Sip25519.keyfile.os.fsync',
                        side_effect=boom):
            code, out, err = self.generate('k.key', 'x25519')
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertNotEqual(err, '')
        self.assertFalse(os.path.exists(path))
        self.assertEqual(os.listdir(self._tmp), before)

    def test_failure_leaves_no_leftovers(self):
        code, _, err = run_cli(['generate', '--type', 'x25519',
                                '--out',
                                os.path.join(self._tmp, 'no-such-dir',
                                             'k.key')])
        self.assertEqual(code, 1)
        self.assertNotEqual(err, '')
        self.assertEqual(os.listdir(self._tmp), [])

    def test_generated_loads_in_runtime_loaders(self):
        code, _, _ = self.generate('k.key', 'x25519')
        self.assertEqual(code, 0)
        path = self.path('k.key')
        secret = self.secret_of(path)
        self.assertEqual(load_server_secret(path), secret)
        # same bytes as the algorithm API derives the public key from
        pub = x25519_algs.derive_public_key(secret)
        code, out, _ = run_cli(['public', '--private', path])
        self.assertEqual(code, 0)
        self.assertEqual(out, b64url_encode_canonical(pub) + '\n')


class TestPublic(CliBase):
    def test_roundtrip_matches_algorithm_api(self):
        self.write_raw('k.key')
        code, out, _ = run_cli(['public', '--private', self.path('k.key'),
                                '--type', 'x25519'])
        self.assertEqual(code, 0)
        self.assertEqual(out, PUB_B64 + '\n')
        self.assertEqual(len(out.splitlines()), 1)

    def test_armored_type_inference_and_conflict(self):
        import sippy.Security.Sip25519.keyfile as kf
        path = self.path('a.key')
        with open(path, 'wb') as f:
            f.write(kf.encode_private(kf.KEY_TYPE_X25519, SECRET).encode())
        os.chmod(path, 0o600)
        # inferred: no --type needed
        code, out, _ = run_cli(['public', '--private', path])
        self.assertEqual(code, 0)
        self.assertEqual(out, PUB_B64 + '\n')
        # matching explicit type
        code, out, _ = run_cli(['public', '--private', path,
                                '--type', 'x25519'])
        self.assertEqual(code, 0)
        # conflicting explicit type -> rejected, no output
        code, out, err = run_cli(['public', '--private', path,
                                  '--type', 'ristretto255'])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertNotEqual(err, '')

    def test_raw_requires_explicit_type(self):
        self.write_raw('k.key')
        code, out, err = run_cli(['public', '--private', self.path('k.key')])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertIn('--type', err)
        self.assertNotIn(SECRET, err.encode())

    @skipUnlessRistretto
    def test_invalid_r_scalar_rejected(self):
        # 0xff*32 is >= L: not a valid canonical scalar.
        self.write_raw('bad.key', b'\xff' * 32)
        code, out, err = run_cli(['public', '--private', self.path('bad.key'),
                                  '--type', 'ristretto255'])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertNotEqual(err, '')
        self.assertNotIn(b'\xff' * 32, err.encode())

    def test_permissions_and_format_failures(self):
        for mode, name in ((0o644, 'world.key'), (0o604, 'group.key')):
            p = self.write_raw(name, mode=mode)
            code, out, err = run_cli(['public', '--private', p])
            self.assertEqual(code, 1)
            self.assertEqual(out, '')
            self.assertIn('0600', err)
        # garbage (non-raw length, no envelope)
        p = self.write_raw('garbage.key', b'not a key')
        code, out, err = run_cli(['public', '--private', p,
                                  '--type', 'x25519'])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        # missing file
        code, out, err = run_cli(['public', '--private',
                                  self.path('missing.key')])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')

    def test_usage_errors_exit_2(self):
        for argv in ([],
                     ['public'],
                     ['generate', '--type', 'x25519'],
                     ['generate', '--type', 'ed25519',
                      '--out', self.path('x.key')],
                     ['trust-entry'],
                     ['bogus']):
            with self.subTest(argv):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 2, (argv, out, err))
                self.assertEqual(out, '')

    def test_help_exits_0(self):
        code, out, _ = run_cli(['--help'])
        self.assertEqual(code, 0)
        self.assertIn('sip25519-key', out)


class TestEntryCommands(CliBase):
    def _trust_entry(self, identity, algo=X_ALGO, pubkey=PUB_B64):
        return run_cli(['trust-entry', '--algo', algo, '--pubkey', pubkey,
                        '--identity', identity])

    def _peer_pin(self, peer, algo=X_ALGO, pubkey=PUB_B64):
        return run_cli(['peer-pin', '--algo', algo, '--pubkey', pubkey,
                        '--peer', peer])

    def test_trust_entry_roundtrip_through_loader(self):
        code, out, err = self._trust_entry('alice@example.net')
        self.assertEqual(code, 0, err)
        line = out.rstrip('\n')
        self.assertEqual(out, line + '\n')     # exactly one line
        self.assertEqual(line,
                         'keyid=%s algo=%s pubkey=%s identity=%s'
                         % (KEYID, X_ALGO, PUB_B64, 'alice@example.net'))
        # round-trip through the ACTUAL trust keyfile loader
        kf = self.path('trust.key')
        with open(kf, 'w') as f:
            f.write(line + '\n')
        with open(kf) as f:
            store = trust.parse_keyfile(f.read(), REALM)
        self.assertTrue(store.verify_username(REALM, 'alice@example.net',
                                              PUB))
        self.assertEqual(store.identities_for(REALM, 'alice@example.net'),
                         [KEYID])

    def test_trust_entry_hmac_token(self):
        code, out, _ = self._trust_entry('bob', algo=XHMAC_ALGO)
        self.assertEqual(code, 0)
        self.assertIn('algo=%s ' % XHMAC_ALGO, out)

    @skipUnlessRistretto
    def test_trust_entry_r25519_point(self):
        from sippy.Security.Sip25519 import ristretto_schnorr
        code, _, _ = self.generate('rk.key', 'ristretto255')
        self.assertEqual(code, 0)
        code, out, _ = run_cli(['public', '--private',
                                self.path('rk.key')])
        self.assertEqual(code, 0)
        rpub = out.rstrip('\n')
        code, out, err = self._trust_entry('carol', algo=R_ALGO,
                                           pubkey=rpub)
        self.assertEqual(code, 0, err)
        raw = b64url_decode_canonical(rpub)
        self.assertEqual(out.rstrip('\n'),
                         'keyid=%s algo=%s pubkey=%s identity=carol'
                         % (hashlib.sha256(raw).hexdigest(), R_ALGO, rpub))

    @skipUnlessRistretto
    def test_trust_entry_r25519_rejects_non_point(self):
        from eddsa import schnorr_validate_public_key
        import secrets
        # find a 32-octet value that is NOT a valid Ristretto point
        for _ in range(10000):
            cand = secrets.token_bytes(32)
            try:
                schnorr_validate_public_key(cand)
            except ValueError:
                break
        else:
            self.skipTest('no invalid point found (should be impossible)')
        code, out, err = self._trust_entry('carol', algo=R_ALGO,
                                           pubkey=b64url_encode_canonical(cand))
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertNotEqual(err, '')

    def test_entry_commands_reject_bad_input(self):
        bad_pubkeys = {
            'padded': PUB_B64 + '=',
            'wrong length': b64url_encode_canonical(SECRET[:31]),
            'noncanonical': 'A' * 42 + 'N',   # unused pad bits set (0b01)
            'non-alphabet char': PUB_B64 + '!',
        }
        for name, pk in bad_pubkeys.items():
            with self.subTest(name):
                code, out, err = self._trust_entry('alice', pubkey=pk)
                self.assertEqual(code, 1, (name, out))
                self.assertEqual(out, '')
                self.assertNotEqual(err, '')
        for algo in ('ECDSA-P256', 'x25519-hkdf-sha256', ''):
            with self.subTest(algo):
                code, out, _ = self._trust_entry('alice', algo=algo)
                self.assertEqual(code, 1)
                self.assertEqual(out, '')
        for identity in ('a b', 'a\nb', 'a\n', ' a', 'a\tb', ''):
            with self.subTest(identity):
                code, out, _ = self._trust_entry(identity)
                self.assertEqual(code, 1)
                self.assertEqual(out, '')
                self.assertNotIn(SECRET, out.encode())
        # two distinct keys for the same identity coexist (rotation)
        secret2 = bytes(range(2, 34))
        pub2 = x25519_algs.derive_public_key(secret2)
        b64_2 = b64url_encode_canonical(pub2)
        code, out1, _ = self._trust_entry('alice', pubkey=PUB_B64)
        code, out2, _ = self._trust_entry('alice', pubkey=b64_2)
        self.assertEqual((code, code), (0, 0))
        kf = self.path('trust.key')
        with open(kf, 'w') as f:
            f.write(out1 + out2)
        with open(kf) as f:
            store = trust.parse_keyfile(f.read(), REALM)
        self.assertEqual(len(store.identities_for(REALM, 'alice')), 2)

    def test_peer_pin_roundtrip_through_uac_loader(self):
        code, out, err = self._peer_pin('example.net')
        self.assertEqual(code, 0, err)
        line = out.rstrip('\n')
        self.assertEqual(line,
                         'peer=example.net keyid=%s algo=%s pubkey=%s'
                         % (KEYID, X_ALGO, PUB_B64))
        # round-trip through the ACTUAL peerkeyfile loader (UAC config)
        ck = self.write_raw('ck.key')
        pf = self.path('pins.key')
        with open(pf, 'w') as f:
            f.write(line + '\n')
        os.chmod(pf, 0o600)
        cfg_text = '[sip25519]\nclientkey=%s\npeerkeyfile=%s\n' % (ck, pf)
        conf = self.path('b2bua.conf')
        with open(conf, 'w') as f:
            f.write(cfg_text)
        m = MyConfigParser()
        m.read(conf)
        cfg = sip25519_uac_config(m)
        self.assertTrue(cfg['pins'].verify('example.net', PUB))
        self.assertFalse(cfg['pins'].verify('other.example.net', PUB))

    def test_peer_pin_rejects_bad_input(self):
        for peer in ('a b', 'a\nb', 'a=b', 'a/b', ''):
            with self.subTest(peer):
                code, out, _ = self._peer_pin(peer)
                self.assertEqual(code, 1)
                self.assertEqual(out, '')
        code, out, _ = self._peer_pin('example.net', algo='BOGUS-ALG')
        self.assertEqual(code, 1)
        self.assertEqual(out, '')

    def test_no_partial_output_on_failure(self):
        # a failing command must not emit a usable-looking partial record
        code, out, _ = self._trust_entry('bad identity',
                                         pubkey=PUB_B64 + '=')
        self.assertEqual(code, 1)
        self.assertEqual(out, '')

    def test_console_script_registered(self):
        # The sip25519-key console script is provided by the
        # sip25519-km package (the shared offline key-management
        # library); sippy must pin it and register NO competing
        # entry point of its own.
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, 'requirements.txt')) as f:
            self.assertIn('sip25519-km==0.1.0', f.read())
        from importlib.metadata import distribution, entry_points
        # sippy itself must not register a competing entry point.
        sippy_scripts = [e.name for e in
                         distribution('sippy').entry_points
                         if e.group == 'console_scripts']
        self.assertNotIn('sip25519-key', sippy_scripts)
        eps = entry_points()
        scripts = eps.select(group='console_scripts') if hasattr(eps, 'select') \
            else eps.get('console_scripts', [])
        owners = sorted(dist.name for dist in
                        (e.dist for e in scripts if e.name == 'sip25519-key'))
        self.assertEqual(owners, ['sip25519-km'])


if __name__ == '__main__':
    unittest.main()
