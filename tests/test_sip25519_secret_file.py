#
# Tests for the shared SIP25519 private-key file codec
# (sippy.Security.Sip25519.keyfile) and the runtime key-form policy
# (clientkey / serverkey via sippy.Security.Sip25519.config):
#   - typed v1 Sippy envelope (writer layout, LF/CRLF, strict reader,
#     no raw fallback for '-----BEGIN ' input, non-canonical base64
#     rejection);
#   - legacy raw 32-octet files (no type metadata);
#   - opened-file checks (regular file, 0600-or-stricter via fstat of
#     the fd), bounded input;
#   - secret-free errors;
#   - runtime expected-form policy: from the configured algorithms for
#     both clientkey and serverkey (typed mismatch fails, legacy raw
#     still loads).
#

import base64
import os
import stat
import tempfile
import unittest

from sippy.MyConfigParser import MyConfigParser
from sippy.Security.Sip25519 import keyfile
from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519.config import (
    Sip25519ConfigError, load_client_secret, load_server_secret,
    sip25519_uac_config, sip25519_uas_realms)
from sippy.Security.Sip25519.digest_ext import b64url_encode_canonical
from sippy.Security.Sip25519.trust import keyid_of
from tests.sip25519_test_support import skipUnlessRistretto

X_LABEL = 'SIPPY X25519 PRIVATE KEY V1'
R_LABEL = 'SIPPY RISTRETTO255 PRIVATE KEY V1'
X_ALGO = 'X25519-HKDF-SHA256'
XHMAC_ALGO = 'X25519-HMAC-SHA256'
R_ALGO = 'R25519-SCHNORR-SHA256'
REALM = 'sf.example.net'
SECRET = bytes(range(1, 33))
R_SECRET = bytes((i * 7 + 1) % 256 for i in range(32))


def _envelope(label, secret, eol='\n', final=True):
    body = base64.b64encode(secret).decode('ascii')
    text = ('-----BEGIN %s-----' % label + eol + body + eol +
            '-----END %s-----' % label)
    if final:
        text += eol
    return text.encode('ascii')


def _r_scalar():
    """A canonical nonzero Ristretto scalar (test fixture)."""
    from eddsa import scalar_reduce_wide
    import secrets
    while True:
        s = scalar_reduce_wide(secrets.token_bytes(64))
        if s != b'\0' * 32:
            return s


class TestEncodeDecode(unittest.TestCase):
    def test_roundtrip_both_types(self):
        for key_type, label in ((keyfile.KEY_TYPE_X25519, X_LABEL),
                                (keyfile.KEY_TYPE_RISTRETTO255, R_LABEL)):
            text = keyfile.encode_private(key_type, SECRET)
            self.assertIn('-----BEGIN %s-----' % label, text)
            got_type, got_secret = keyfile.decode_private(text.encode('ascii'))
            self.assertEqual(got_type, key_type)
            self.assertEqual(got_secret, SECRET)

    def test_writer_layout_exact(self):
        text = keyfile.encode_private(keyfile.KEY_TYPE_X25519, SECRET)
        lines = text.split('\n')
        self.assertEqual(len(lines), 4)          # 3 lines + final LF
        self.assertEqual(lines[0], '-----BEGIN %s-----' % X_LABEL)
        self.assertEqual(lines[2], '-----END %s-----' % X_LABEL)
        body = lines[1]
        self.assertEqual(len(body), 44)
        self.assertEqual(body[-1], '=')
        self.assertNotIn('\r', text)
        self.assertEqual(body, base64.b64encode(SECRET).decode('ascii'))

    def test_readers_accept_crlf_and_missing_final_newline(self):
        for eol, final in (('\n', True), ('\r\n', True),
                           ('\n', False), ('\r\n', False)):
            data = _envelope(X_LABEL, SECRET, eol=eol, final=final)
            key_type, secret = keyfile.decode_private(data)
            self.assertEqual(key_type, keyfile.KEY_TYPE_X25519)
            self.assertEqual(secret, SECRET)

    def test_raw_returns_none_type(self):
        self.assertEqual(keyfile.decode_private(SECRET), (None, SECRET))

    def test_envelope_prefix_never_falls_back_to_raw(self):
        # 32 bytes beginning with the envelope prefix: MUST be parsed
        # as an envelope and rejected -- never retried as raw.
        data = b'-----BEGIN ' + b'X' * 21
        self.assertEqual(len(data), 32)
        with self.assertRaises(keyfile.SecretFileError):
            keyfile.decode_private(data)

    def _reject(self, data, why):
        with self.assertRaises(keyfile.SecretFileError) as ctx:
            keyfile.decode_private(data)
        # secret-free: no key bytes and no base64 body in the message
        self.assertNotIn(SECRET, str(ctx.exception).encode())
        self.assertNotIn(base64.b64encode(SECRET).decode(),
                         str(ctx.exception))
        self.assertNotIn(b64url_encode_canonical(SECRET), str(ctx.exception))

    def test_malformed_envelopes_rejected(self):
        def env(body):
            return (b'-----BEGIN %s-----\n%s\n-----END %s-----\n'
                    % (X_LABEL.encode(), body, X_LABEL.encode()))
        ok = _envelope(X_LABEL, SECRET)
        body = base64.b64encode(SECRET)
        cases = {
            'unknown version V2': ok.replace(b'PRIVATE KEY V1',
                                             b'PRIVATE KEY V2'),
            'unknown type': ok.replace(b'X25519', b'ED25519'),
            'lowercase label': ok.lower(),
            'mismatched begin/end': ok.replace(
                b'-----END ' + X_LABEL.encode() + b'-----',
                b'-----END ' + R_LABEL.encode() + b'-----'),
            'extra text after END': ok + b'trailer\n',
            'extra text before BEGIN': b'comment\n' + ok,
            'multiple blocks': ok + ok,
            'missing END line': (b'-----BEGIN %s-----\n%s'
                                 % (X_LABEL.encode(), body)),
            'body 43 chars (no padding)': env(body[:-1]),
            'body 45 chars': env(body + b'A'),
            'body with space': env(body[:4] + b' ' + body[5:]),
            'noncanonical pad bits': env(body[:-2] + b'B='),
            'wrong padding position': env(body[:-2] + b'=='),
            'urlsafe alphabet char': env(b'-' + body[1:]),
            'empty': b'',
            'non-ascii': ok.replace(b'AQID', b'\xff\xfe\xfd'),
            'over bound': b'x' * 513,
            'raw 31 octets': SECRET[:31],
            'raw 33 octets': SECRET + b'\x00',
        }
        for name, data in cases.items():
            with self.subTest(name):
                self._reject(data, name)

    def test_encode_rejects_bad_input(self):
        with self.assertRaises(keyfile.SecretFileError):
            keyfile.encode_private('ed25519', SECRET)
        with self.assertRaises(keyfile.SecretFileError):
            keyfile.encode_private(keyfile.KEY_TYPE_X25519, SECRET[:31])


class TestLoadFileBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix='sip25519-keyfile-')

    def tearDown(self):
        for f in os.listdir(self._tmp):
            os.unlink(os.path.join(self._tmp, f))
        os.rmdir(self._tmp)

    def write(self, name, data, mode=0o600):
        path = os.path.join(self._tmp, name)
        with open(path, 'wb') as f:
            f.write(data)
        os.chmod(path, mode)
        return path


class TestLoadFile(TestLoadFileBase):
    def test_raw_and_typed_load(self):
        raw = self.write('raw.key', SECRET)
        self.assertEqual(keyfile.load_private_file(raw), (SECRET, None))
        for key_type, label in ((keyfile.KEY_TYPE_X25519, X_LABEL),
                                (keyfile.KEY_TYPE_RISTRETTO255, R_LABEL)):
            typed = self.write('typed.key', _envelope(label, SECRET))
            self.assertEqual(keyfile.load_private_file(typed),
                             (SECRET, key_type))

    def test_expected_type_enforcement(self):
        xt = self.write('xt.key', _envelope(X_LABEL, SECRET))
        rt = self.write('rt.key', _envelope(R_LABEL, SECRET))
        self.assertEqual(
            keyfile.load_private_file(xt, keyfile.KEY_TYPE_X25519),
            (SECRET, keyfile.KEY_TYPE_X25519))
        for path, expected in ((xt, keyfile.KEY_TYPE_RISTRETTO255),
                               (rt, keyfile.KEY_TYPE_X25519)):
            with self.assertRaises(keyfile.SecretFileError) as ctx:
                keyfile.load_private_file(path, expected)
            self.assertIn('mismatch', str(ctx.exception))
        # expected None: no check (type inferred)
        self.assertEqual(keyfile.load_private_file(xt),
                         (SECRET, keyfile.KEY_TYPE_X25519))
        # raw + expected: accepted as the caller's form
        raw = self.write('raw.key', SECRET)
        self.assertEqual(
            keyfile.load_private_file(raw, keyfile.KEY_TYPE_RISTRETTO255),
            (SECRET, None))
        with self.assertRaises(keyfile.SecretFileError):
            keyfile.load_private_file(xt, 'bogus')

    def test_permissions_checked_on_opened_file(self):
        for mode in (0o644, 0o604, 0o640, 0o755):
            path = self.write('perm.key', SECRET, mode)
            with self.assertRaises(keyfile.SecretFileError) as ctx:
                keyfile.load_private_file(path)
            self.assertIn('0600 or stricter', str(ctx.exception))
        ok = self.write('ok600.key', SECRET, 0o600)
        self.assertEqual(keyfile.load_private_file(ok)[0], SECRET)
        strict = self.write('ok400.key', SECRET, 0o400)  # stricter
        self.assertEqual(keyfile.load_private_file(strict)[0], SECRET)

    def test_non_regular_rejected(self):
        fifo = os.path.join(self._tmp, 'fifo')
        os.mkfifo(fifo)
        with self.assertRaises(keyfile.SecretFileError) as ctx:
            keyfile.load_private_file(fifo)
        self.assertIn('not a regular file', str(ctx.exception))
        with self.assertRaises(keyfile.SecretFileError):
            keyfile.load_private_file(self._tmp)   # a directory

    def test_missing_file(self):
        with self.assertRaises(keyfile.SecretFileError) as ctx:
            keyfile.load_private_file(os.path.join(self._tmp, 'nope'))
        self.assertIn('cannot open', str(ctx.exception))

    def test_bounded_input(self):
        path = self.write('big.key', b'x' * 513)
        with self.assertRaises(keyfile.SecretFileError) as ctx:
            keyfile.load_private_file(path)
        self.assertIn('input bound', str(ctx.exception))

    def test_errors_secret_free(self):
        body = base64.b64encode(SECRET)
        bad = _envelope(X_LABEL, SECRET).replace(body, body + b'x')
        path = self.write('bad.key', bad)
        with self.assertRaises(keyfile.SecretFileError) as ctx:
            keyfile.load_private_file(path)
        self.assertNotIn(SECRET, str(ctx.exception).encode())
        self.assertNotIn(body.decode(), str(ctx.exception))
        self.assertNotIn(b64url_encode_canonical(SECRET), str(ctx.exception))

    def test_fstat_and_read_oserrors_normalized_to_secretfileerror(self):
        # The runtime maps SecretFileError -> Sip25519ConfigError; an
        # escaped raw OSError would break the config-error contract.
        import errno as _errno
        import unittest.mock as mock
        path = self.write('k.key', SECRET)
        def boom_fstat(fd):
            raise OSError(_errno.EIO, 'I/O error')
        with mock.patch('sippy.Security.Sip25519.keyfile.os.fstat',
                        side_effect=boom_fstat):
            with self.assertRaises(keyfile.SecretFileError) as ctx:
                keyfile.load_private_file(path)
        self.assertIn('fstat failed', str(ctx.exception))
        self.assertNotIn(SECRET, str(ctx.exception).encode())
        def boom_read(fd, n):
            raise OSError(_errno.EIO, 'I/O error')
        with mock.patch('sippy.Security.Sip25519.keyfile.os.read',
                        side_effect=boom_read):
            with self.assertRaises(keyfile.SecretFileError) as ctx:
                keyfile.load_private_file(path)
        self.assertIn('read failed', str(ctx.exception))
        self.assertNotIn(SECRET, str(ctx.exception).encode())


class TestWriteFile(TestLoadFileBase):
    def test_atomic_write_no_clobber_0600(self):
        old_umask = os.umask(0)
        try:
            path = os.path.join(self._tmp, 'new.key')
            keyfile.write_private_file(path, keyfile.KEY_TYPE_X25519,
                                       SECRET)
            st = os.stat(path)
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
            with open(path, 'rb') as f:
                data = f.read()
            self.assertEqual(data, keyfile.encode_private(
                keyfile.KEY_TYPE_X25519, SECRET).encode('ascii'))
            self.assertEqual(keyfile.load_private_file(path),
                             (SECRET, keyfile.KEY_TYPE_X25519))
        finally:
            os.umask(old_umask)

    def test_refuses_existing_path(self):
        path = self.write('old.key', SECRET)
        with open(path, 'rb') as f:
            before = f.read()
        with self.assertRaises(keyfile.SecretFileError) as ctx:
            keyfile.write_private_file(path, keyfile.KEY_TYPE_X25519,
                                       R_SECRET)
        self.assertIn('overwrite', str(ctx.exception))
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), before)

    def test_refuses_destination_symlink(self):
        link = os.path.join(self._tmp, 'link.key')
        target = os.path.join(self._tmp, 'target.key')
        os.symlink(target, link)
        with self.assertRaises(keyfile.SecretFileError):
            keyfile.write_private_file(link, keyfile.KEY_TYPE_X25519,
                                       SECRET)
        self.assertFalse(os.path.exists(target))   # never followed
        self.assertTrue(os.path.islink(link))

    def test_write_failure_leaves_no_partial(self):
        # A mid-write failure must not publish anything and must not
        # leave a staging file; the destination is never pre-created,
        # so it simply does not exist afterwards.
        import errno as _errno
        import unittest.mock as mock
        path = os.path.join(self._tmp, 'k.key')
        before = os.listdir(self._tmp)
        def boom(fd):
            raise OSError(_errno.EIO, 'I/O error')
        with mock.patch('sippy.Security.Sip25519.keyfile.os.fsync',
                        side_effect=boom):
            with self.assertRaises(keyfile.SecretFileError) as ctx:
                keyfile.write_private_file(path, keyfile.KEY_TYPE_X25519,
                                           SECRET)
        self.assertIn('cannot write', str(ctx.exception))
        self.assertFalse(os.path.exists(path))   # never published
        self.assertEqual(os.listdir(self._tmp), before)  # no staging left

    def test_competing_destination_preserved_absent_until_publication(self):
        # A competing writer publishing the destination between our
        # staging and publication must win: the destination never
        # existed before the competitor (no pre-created guard), our
        # publish fails with EEXIST, the competitor's file is preserved,
        # and no staging is left.
        import unittest.mock as mock
        path = os.path.join(self._tmp, 'race.key')
        observed = {}
        real_link = os.link
        def racing_link(src, dst):
            observed['existed_before_competitor'] = os.path.exists(dst)
            with open(dst, 'wb') as f:
                f.write(b'competitor')
            return real_link(src, dst)   # -> EEXIST: our publish fails
        with mock.patch('sippy.Security.Sip25519.keyfile.os.link',
                        side_effect=racing_link):
            with self.assertRaises(keyfile.SecretFileError) as ctx:
                keyfile.write_private_file(path, keyfile.KEY_TYPE_X25519,
                                           SECRET)
        self.assertFalse(observed['existed_before_competitor'])
        self.assertIn('overwrite', str(ctx.exception))
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), b'competitor')  # preserved
        self.assertEqual([f for f in os.listdir(self._tmp)
                          if f != 'race.key'], [])

    def test_failure_in_missing_dir(self):
        with self.assertRaises(keyfile.SecretFileError):
            keyfile.write_private_file(
                os.path.join(self._tmp, 'no-such-dir', 'k.key'),
                keyfile.KEY_TYPE_X25519, SECRET)
        self.assertEqual(os.listdir(self._tmp), [])


class TestRuntimePolicy(TestLoadFileBase):
    """The runtime (config) takes the expected key form from the
    configured algorithms, for BOTH clientkey and serverkey; legacy raw
    files still load; typed mismatches fail."""

    def _keyfile(self, secret=SECRET, algo=X_ALGO):
        pub = x25519_algs.derive_public_key(secret)
        return self.write('trust.key',
                          ('keyid=%s algo=%s pubkey=%s identity=alice\n'
                           % (keyid_of(pub), algo,
                              b64url_encode_canonical(pub))).encode(),
                          0o644)   # public file: world-readable is fine

    def _uas(self, serverkey, algos=None):
        text = ('[sip25519]\nrealm=%s\nmode=local\nkeyfile=%s\n'
                'serverkey=%s\n' % (REALM, self._keyfile(), serverkey))
        if algos:
            text += 'algos=%s\n' % algos
        m = MyConfigParser()
        conf = self.write('b2bua.conf', text.encode())
        m.read(conf)
        return sip25519_uas_realms(m)

    def _uac(self, clientkey, algos=None):
        text = '[sip25519]\nclientkey=%s\n' % clientkey
        if algos:
            text += 'algos=%s\n' % algos
        m = MyConfigParser()
        m.read(self.write('b2bua.conf', text.encode()))
        return sip25519_uac_config(m)

    def test_uas_legacy_raw_still_loads_default_algos(self):
        sk = self.write('sk.key', SECRET)
        realms = self._uas(sk)
        self.assertEqual(realms[REALM]['server_secret'], SECRET)

    def test_uas_typed_x25519_loads_default_algos(self):
        sk = self.write('sk.key', _envelope(X_LABEL, SECRET))
        realms = self._uas(sk)
        self.assertEqual(realms[REALM]['server_secret'], SECRET)

    def test_uas_armored_wrong_type_rejected(self):
        sk = self.write('sk.key', _envelope(R_LABEL, SECRET))
        with self.assertRaises(Sip25519ConfigError) as ctx:
            self._uas(sk)
        self.assertIn('mismatch', str(ctx.exception))
        self.assertNotIn(SECRET, str(ctx.exception).encode())

    def test_uac_legacy_raw_still_loads_default(self):
        ck = self.write('ck.key', SECRET)
        cfg = self._uac(ck)
        self.assertEqual(cfg['client_secret'], SECRET)

    def test_uac_typed_x25519_loads_default(self):
        ck = self.write('ck.key', _envelope(X_LABEL, SECRET))
        cfg = self._uac(ck)
        self.assertEqual(cfg['client_secret'], SECRET)

    def test_uac_armored_wrong_type_rejected(self):
        ck = self.write('ck.key', _envelope(R_LABEL, SECRET))
        with self.assertRaises(Sip25519ConfigError):
            self._uac(ck)

    @skipUnlessRistretto
    def test_uas_r_realm_forms(self):
        rs = _r_scalar()
        # legacy raw scalar still loads under R algos
        sk = self.write('sk.key', rs)
        realms = self._uas(sk, algos=R_ALGO)
        self.assertEqual(realms[REALM]['server_secret'], rs)
        # typed R loads
        sk = self.write('sk.key', _envelope(R_LABEL, rs))
        realms = self._uas(sk, algos=R_ALGO)
        self.assertEqual(realms[REALM]['server_secret'], rs)
        # armored X25519 under R algos -> rejected
        sk = self.write('sk.key', _envelope(X_LABEL, SECRET))
        with self.assertRaises(Sip25519ConfigError):
            self._uas(sk, algos=R_ALGO)

    @skipUnlessRistretto
    def test_uac_r_algo_forms(self):
        rs = _r_scalar()
        ck = self.write('ck.key', rs)
        cfg = self._uac(ck, algos=R_ALGO)
        self.assertEqual(cfg['client_secret'], rs)
        ck = self.write('ck.key', _envelope(R_LABEL, rs))
        cfg = self._uac(ck, algos=R_ALGO)
        self.assertEqual(cfg['client_secret'], rs)
        # armored X25519 under R algos -> rejected
        ck = self.write('ck.key', _envelope(X_LABEL, SECRET))
        with self.assertRaises(Sip25519ConfigError):
            self._uac(ck, algos=R_ALGO)

    def test_uac_armored_r_under_x_algos_rejected(self):
        # No Ristretto crypto involved: the type mismatch is rejected
        # before any secret validation.
        ck = self.write('ck.key', _envelope(R_LABEL, SECRET))
        with self.assertRaises(Sip25519ConfigError) as ctx:
            self._uac(ck, algos=XHMAC_ALGO)
        self.assertIn('mismatch', str(ctx.exception))

    def test_uas_armored_r_under_x_algos_rejected(self):
        sk = self.write('sk.key', _envelope(R_LABEL, SECRET))
        with self.assertRaises(Sip25519ConfigError) as ctx:
            self._uas(sk, algos=XHMAC_ALGO)
        self.assertIn('mismatch', str(ctx.exception))

    def test_direct_loaders_still_take_plain_path(self):
        raw = self.write('a.key', SECRET)
        typed = self.write('b.key', _envelope(X_LABEL, SECRET))
        for loader in (load_server_secret, load_client_secret):
            self.assertEqual(loader(raw), SECRET)
            self.assertEqual(loader(typed), SECRET)

    def test_world_readable_typed_file_rejected(self):
        sk = self.write('sk.key', _envelope(X_LABEL, SECRET), 0o644)
        with self.assertRaises(Sip25519ConfigError):
            load_server_secret(sk)


if __name__ == '__main__':
    unittest.main()
