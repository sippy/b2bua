#
# Tests for sippy.Security.Sip25519.config: opt-in configuration plumbing,
# default 'radius' (classic behavior unchanged), keyfile/peerkeyfile wiring,
# and MyConfigParser [sip25519] section handling.
#

import os
import tempfile
import unittest

from sippy.MyConfigParser import MyConfigParser
from sippy.Security.Sip25519 import config
from sippy.Security.Sip25519.config import Sip25519ConfigError

ALGO = 'X25519-HKDF-SHA256'
PK1 = bytes(range(1, 33))
KID1 = 'ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9'
B64_1 = 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA'
PK2 = bytes(range(2, 34))
KID2 = '6f103f3d9ba4c7e4d49642fb221098b83bcf07ac955063cb28f093eab38c5444'
B64_2 = 'AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE'

KEYFILE = '\n'.join([
    'keyid=%s algo=%s pubkey=%s identity=alice' % (KID1, ALGO, B64_1),
    'keyid=%s algo=%s pubkey=%s identity=bob' % (KID2, ALGO, B64_2),
])
PEERKEYFILE = '\n'.join([
    'peer=sip.example.net keyid=%s pubkey=%s' % (KID1, B64_1),
])


class ConfigBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix='sip25519-cfg-')

    def tearDown(self):
        for f in os.listdir(self._tmp):
            os.unlink(os.path.join(self._tmp, f))
        os.rmdir(self._tmp)

    def write(self, name, content):
        path = os.path.join(self._tmp, name)
        with open(path, 'w') as f:
            f.write(content)
        return path

    def make_parser(self, section_text = None):
        m = MyConfigParser()
        text = '[general]\nauth_enable = False\n'
        if section_text is not None:
            text += '\n' + section_text
        path = self.write('b2bua.conf', text)
        m.read(path)
        return m


class TestConfigDefaults(ConfigBase):
    def test_no_section_default_radius(self):
        cfg = self.make_parser()
        c = config.sip25519_config(cfg)
        self.assertEqual(c['mode'], config.MODE_RADIUS)
        self.assertFalse(c['active'])
        self.assertIsNone(c['store'])
        self.assertIsNone(c['peers'])
        self.assertIsNone(c['realm'])

    def test_empty_section_default_radius(self):
        cfg = self.make_parser('[sip25519]\n')
        c = config.sip25519_config(cfg)
        self.assertEqual(c['mode'], config.MODE_RADIUS)
        self.assertFalse(c['active'])


class TestConfigOptIn(ConfigBase):
    def test_local_mode_active(self):
        kf = self.write('keys', KEYFILE)
        cfg = self.make_parser(
            '[sip25519]\nmode = local\nrealm = sip.example.net\nkeyfile = %s\n' % kf)
        c = config.sip25519_config(cfg)
        self.assertEqual(c['mode'], config.MODE_LOCAL)
        self.assertTrue(c['active'])
        self.assertEqual(c['realm'], 'sip.example.net')
        self.assertTrue(c['store'].verify_username('sip.example.net', 'alice', PK1))
        self.assertTrue(c['store'].verify_username('sip.example.net', 'bob', PK2))

    def test_mixed_mode_with_peer_pins(self):
        kf = self.write('keys', KEYFILE)
        pf = self.write('pins', PEERKEYFILE)
        cfg = self.make_parser(
            '[sip25519]\nmode = mixed\nrealm = sip.example.net\n'
            'keyfile = %s\npeerkeyfile = %s\n' % (kf, pf))
        c = config.sip25519_config(cfg)
        self.assertEqual(c['mode'], config.MODE_MIXED)
        self.assertTrue(c['active'])
        self.assertTrue(c['peers'].verify('sip.example.net', PK1))
        self.assertFalse(c['peers'].verify('sip.example.net', PK2))

    def test_bad_mode_rejected(self):
        cfg = self.make_parser('[sip25519]\nmode = bogus\n')
        with self.assertRaises(Sip25519ConfigError):
            config.sip25519_config(cfg)

    def test_local_without_realm_rejected(self):
        cfg = self.make_parser('[sip25519]\nmode = local\n')
        with self.assertRaises(Sip25519ConfigError):
            config.sip25519_config(cfg)

    def test_local_without_keyfile_rejected(self):
        cfg = self.make_parser('[sip25519]\nmode = local\nrealm = r\n')
        with self.assertRaises(Sip25519ConfigError):
            config.sip25519_config(cfg)

    def test_keyfile_missing_rejected(self):
        cfg = self.make_parser(
            '[sip25519]\nmode = local\nrealm = r\n'
            'keyfile = /nonexistent/path/keys\n')
        with self.assertRaises(Sip25519ConfigError):
            config.sip25519_config(cfg)

    def test_keyfile_bad_content_rejected(self):
        kf = self.write('keys', 'keyid=%s algo=%s pubkey=QQ== identity=alice'
                        % (KID1, ALGO))
        cfg = self.make_parser(
            '[sip25519]\nmode = local\nrealm = r\nkeyfile = %s\n' % kf)
        with self.assertRaises(Sip25519ConfigError):
            config.sip25519_config(cfg)

    def test_peerkeyfile_keyid_mismatch_rejected(self):
        kf = self.write('keys', KEYFILE)
        pf = self.write('pins',
                        'peer=x keyid=%s pubkey=%s' % (KID2, B64_1))
        cfg = self.make_parser(
            '[sip25519]\nmode = local\nrealm = r\nkeyfile = %s\n'
            'peerkeyfile = %s\n' % (kf, pf))
        with self.assertRaises(Sip25519ConfigError):
            config.sip25519_config(cfg)


class TestConfigParserSection(ConfigBase):
    def test_unknown_section_option_rejected(self):
        path = self.write('b2bua.conf',
                          '[general]\nauth_enable = False\n'
                          '[sip25519]\nmode = local\nbogus = 1\n')
        m = MyConfigParser()
        with self.assertRaises(ValueError):
            m.read(path)

    def test_section_getdefault(self):
        m = self.make_parser('[sip25519]\nmode = local\n')
        self.assertEqual(m.get_sectiondefault('sip25519', 'mode'), 'local')
        self.assertEqual(m.get_sectiondefault('sip25519', 'realm', ''), '')
        self.assertEqual(m.get_sectiondefault('nope', 'mode', 'd'), 'd')

    def test_classic_options_still_work(self):
        m = self.make_parser()
        self.assertFalse(m.get('auth_enable'))
        self.assertTrue(m.has_section('general'))


class TestMyConfigParserSelfTest(ConfigBase):
    """The MyConfigParser module self-test must still pass after the
    section-handling change (classic regression)."""

    def test_module_selftest(self):
        import subprocess
        import sys
        r = subprocess.run(
            [sys.executable, '-m', 'sippy.MyConfigParser'],
            capture_output=True, cwd=os.getcwd())
        self.assertEqual(r.returncode, 0, r.stderr.decode())


if __name__ == '__main__':
    unittest.main()
