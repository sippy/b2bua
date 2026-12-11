#
# Historical import-compatibility tests for the sip25519-km migration.
#
# The offline key-management modules moved to the standalone
# sip25519-km package; sippy.Security.Sip25519 must keep the historical
# import surface (both `from ... import <name>` and bare
# `import sippy.Security.Sip25519.<name>`) while staying LAZY:
#   - importing the package loads nothing from sip25519_km (no eddsa),
#   - `import sippy.UA` loads only the X25519 side (no Ristretto255,
#     no CLI, no keygen/multiprocessing).

import importlib
import os
import subprocess
import sys
import unittest

from sip25519_km import (
    cli, config, digest_ext, hkdf, keyfile, keygen, registry,
    ristretto_schnorr, transcript, trust, wire,
    x25519_algs, x25519_hmac_algs)

_HISTORICAL = {
    'cli': ('main',),
    'config': ('R25519_ALGO',),
    'digest_ext': ('PUBKEY_LEN',),
    'hkdf': ('hkdf',),
    'keyfile': ('SECRET_LEN',),
    'keygen': ('target_id_from_public',),
    'registry': ('STATUS_IMPLEMENTED',),
    'ristretto_schnorr': ('ALGORITHM',),
    'transcript': ('Transcript',),
    'trust': ('keyid_of',),
    'wire': ('HEADER_TERMINATOR',),
    'x25519_algs': ('ALGORITHM',),
    'x25519_hmac_algs': ('ALGORITHM',),
}


class TestFromImportNames(unittest.TestCase):
    """`from sippy.Security.Sip25519 import <name>` must yield the
    corresponding sip25519_km module object (stable identity)."""

    def test_all_historical_names(self):
        import sippy.Security.Sip25519 as pkg
        for name, (probe,) in _HISTORICAL.items():
            mod = importlib.import_module('sip25519_km.' + name)
            got = getattr(pkg, name)
            self.assertIs(got, mod, name)
            # and the probe attribute is the real one
            self.assertEqual(getattr(got, probe), getattr(mod, probe))


class TestBareSubmoduleImports(unittest.TestCase):
    """`import sippy.Security.Sip25519.<name>` (and
    `from sippy.Security.Sip25519.<name> import X`) must resolve through
    the lazy shim to the real sip25519_km module."""

    def test_bare_import_probe(self):
        import sippy.Security.Sip25519.keyfile as kf
        real = importlib.import_module('sip25519_km.keyfile')
        self.assertEqual(kf.SECRET_LEN, real.SECRET_LEN)
        # After first attribute access the sys.modules alias IS the real
        # module (stable identity for subsequent imports).
        self.assertIs(sys.modules['sippy.Security.Sip25519.keyfile'], real)

    def test_from_submodule_import(self):
        from sippy.Security.Sip25519.trust import keyid_of
        from sippy.Security.Sip25519.ristretto_schnorr import ALGORITHM
        self.assertEqual(keyid_of, importlib.import_module(
            'sip25519_km.trust').keyid_of)
        self.assertEqual(ALGORITHM, 'R25519-SCHNORR-SHA256')

    def test_all_names_resolvable(self):
        for name in _HISTORICAL:
            m = importlib.import_module('sippy.Security.Sip25519.' + name)
            probe = _HISTORICAL[name][0]
            real = importlib.import_module('sip25519_km.' + name)
            self.assertEqual(getattr(m, probe), getattr(real, probe))
            # the sys.modules alias converges on the real module
            self.assertIs(sys.modules['sippy.Security.Sip25519.' + name], real)


class TestLazyStartup(unittest.TestCase):
    """Fresh-interpreter checks (subprocesses): the shim must not load
    Ristretto/CLI/multiprocessing on a plain sippy import."""

    @classmethod
    def _run(cls, code):
        env = dict(os.environ)
        return subprocess.run(
            [sys.executable, '-c', code],
            capture_output=True, env=env, cwd=os.getcwd())

    def test_package_import_loads_nothing(self):
        r = self._run(
            "import sippy.Security.Sip25519, sys; "
            "bad = [m for m in sys.modules if m.startswith('sip25519_km')]; "
            "assert 'eddsa' not in sys.modules; "
            "assert not bad, bad; "
            "print('ok')")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertIn('ok', r.stdout.decode())

    def test_sippy_ua_import_is_x_only(self):
        # import sippy.UA pulls in auth_flow -> x25519_algs (eddsa X25519:
        # the X-only side).  It must NOT pull in the Ristretto255 core,
        # the CLI, or keygen (multiprocessing).
        r = self._run(
            "import sippy.UA, sys; "
            "bad = [m for m in ('sip25519_km.ristretto_schnorr', "
            "'sip25519_km.cli', 'sip25519_km.keygen') if m in sys.modules]; "
            "assert not bad, bad; "
            "print('ok')")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertIn('ok', r.stdout.decode())

    def test_ristretto_loaded_only_on_demand(self):
        r = self._run(
            "import sippy.Security.Sip25519, sys; "
            "assert 'sip25519_km.ristretto_schnorr' not in sys.modules; "
            "from sippy.Security.Sip25519 import ristretto_schnorr; "
            "assert ristretto_schnorr.ALGORITHM == 'R25519-SCHNORR-SHA256'; "
            "print('ok')")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertIn('ok', r.stdout.decode())


if __name__ == '__main__':
    unittest.main()
