#
# Tests for sippy.Security.Sip25519.hkdf (RFC 5869, SHA-256 + SHA-1).
#
# Test vectors transcribed from RFC 5869 (rfc-editor.org,
# "HKDF: Extract and Expand", May 2010).
# Appendix A.1-A.3 are SHA-256 cases; A.4 is a SHA-1 case (executed through
# the existing generic hashfunc parameter; no API expansion).
#
# The custom prefix-property case tests RFC 5869 section 2.3; it is not
# an Appendix A vector.
#

import hashlib
import unittest

from sippy.Security.Sip25519 import hkdf

# --- RFC 5869 Appendix A.1 (SHA-256, L=42) --------------------------------
A1_IKM  = bytes.fromhex('0b' * 22)
A1_SALT = bytes.fromhex('000102030405060708090a0b0c')
A1_INFO = bytes.fromhex('f0f1f2f3f4f5f6f7f8f9')
A1_L    = 42
A1_PRK  = '077709362c2e32df0ddc3f0dc47bba63' \
          '90b6c73bb50f9c3122ec844ad7c2b3e5'
A1_OKM  = '3cb25f25faacd57a90434f64d0362f2a' \
          '2d2d0a90cf1a5a4c5db02d56ecc4c5bf' \
          '34007208d5b887185865'

# --- RFC 5869 Appendix A.2 (SHA-256, 80-octet inputs, L=82) ---------------
A2_IKM  = bytes.fromhex(
    '000102030405060708090a0b0c0d0e0f'
    '101112131415161718191a1b1c1d1e1f'
    '202122232425262728292a2b2c2d2e2f'
    '303132333435363738393a3b3c3d3e3f'
    '404142434445464748494a4b4c4d4e4f')
A2_SALT = bytes.fromhex(
    '606162636465666768696a6b6c6d6e6f'
    '707172737475767778797a7b7c7d7e7f'
    '808182838485868788898a8b8c8d8e8f'
    '909192939495969798999a9b9c9d9e9f'
    'a0a1a2a3a4a5a6a7a8a9aaabacadaeaf')
A2_INFO = bytes.fromhex(
    'b0b1b2b3b4b5b6b7b8b9babbbcbdbebf'
    'c0c1c2c3c4c5c6c7c8c9cacbcccdcecf'
    'd0d1d2d3d4d5d6d7d8d9dadbdcdddedf'
    'e0e1e2e3e4e5e6e7e8e9eaebecedeeef'
    'f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff')
A2_L    = 82
A2_PRK  = '06a6b88c5853361a06104c9ceb35b45c' \
          'ef760014904671014a193f40c15fc244'
A2_OKM  = 'b11e398dc80327a1c8e7f78c596a4934' \
          '4f012eda2d4efad8a050cc4c19afa97c' \
          '59045a99cac7827271cb41c65e590e09' \
          'da3275600c2f09b8367793a9aca3db71' \
          'cc30c58179ec3e87c14c01d5c1f3434f' \
          '1d87'

# --- RFC 5869 Appendix A.3 (SHA-256, zero-length salt/info, L=42) ---------
A3_IKM  = bytes.fromhex('0b' * 22)
A3_L    = 42
A3_PRK  = '19ef24a32c717b167f33a91d6f648bdf' \
          '96596776afdb6377ac434c1c293ccb04'
A3_OKM  = '8da4e775a563c18f715f802a063c5a31' \
          'b8a11f5c5ee1879ec3454e5f3c738d2d' \
          '9d201395faa4b61a96c8'

# --- RFC 5869 Appendix A.4 (SHA-1, L=42) ----------------------------------
A4_L    = 42
A4_IKM  = bytes.fromhex('0b' * 11)
A4_PRK  = '9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243'
A4_OKM  = '085a01ea1b10f36933068b56efa5ad81' \
          'a4f14b822f5b091568a9cdd4f155fda2' \
          'c22e422478d305f3f896'


class TestRfc5869Vectors(unittest.TestCase):
    """Appendix A vectors, transcribed from the pinned RFC text."""

    def test_a1_sha256_prk_and_okm(self):
        self.assertEqual(
            hkdf.extract(A1_SALT, A1_IKM).hex(), A1_PRK)
        self.assertEqual(
            hkdf.hkdf(A1_IKM, A1_SALT, A1_INFO, A1_L).hex(), A1_OKM)

    def test_a2_sha256_long_prk_and_okm(self):
        self.assertEqual(
            hkdf.extract(A2_SALT, A2_IKM).hex(), A2_PRK)
        self.assertEqual(
            hkdf.hkdf(A2_IKM, A2_SALT, A2_INFO, A2_L).hex(), A2_OKM)

    def test_a3_sha256_zero_length_salt_info(self):
        # Zero-length salt/info: extract over the zero key (RFC 2.2).
        self.assertEqual(
            hkdf.extract(b'', A3_IKM).hex(), A3_PRK)
        self.assertEqual(
            hkdf.hkdf(A3_IKM, b'', b'', A3_L).hex(), A3_OKM)

    def test_a4_sha1_via_existing_generic_hashfunc(self):
        # SHA-1 through the existing hashfunc parameter (no API expansion).
        self.assertEqual(
            hkdf.extract(A1_SALT, A4_IKM, hashlib.sha1).hex(), A4_PRK)
        self.assertEqual(
            hkdf.hkdf(A4_IKM, A1_SALT, A1_INFO, A4_L, hashlib.sha1).hex(),
            A4_OKM)


class TestCustomProperties(unittest.TestCase):
    """Not Appendix A vectors; documented properties of the implementation."""

    def test_expand_prefix_property_rfc_2_3(self):
        # RFC 5869 section 2.3: OKM is a prefix stream, so a longer output
        # begins with the shorter one.  Custom property test (A.1 inputs);
        # only the first 42 octets are pinned (by A.1 itself).
        short32 = hkdf.hkdf(A1_IKM, A1_SALT, A1_INFO, 32)
        mid42 = hkdf.hkdf(A1_IKM, A1_SALT, A1_INFO, 42)
        long84 = hkdf.hkdf(A1_IKM, A1_SALT, A1_INFO, 84)
        self.assertEqual(mid42[:32], short32)
        self.assertEqual(long84[:42], mid42)
        self.assertEqual(len(long84), 84)
        self.assertNotEqual(long84[42:64], b'\x00' * 22)

    def test_extract_expand_equals_hkdf(self):
        prk = hkdf.extract(A1_SALT, A1_IKM)
        self.assertEqual(hkdf.expand(prk, A1_INFO, A1_L),
                         hkdf.hkdf(A1_IKM, A1_SALT, A1_INFO, A1_L))

    def test_none_and_empty_salt_equivalent(self):
        a = hkdf.hkdf(A3_IKM, None, b'', A3_L)
        b = hkdf.hkdf(A3_IKM, b'', b'', A3_L)
        self.assertEqual(a, b)

    def test_zero_length(self):
        self.assertEqual(hkdf.hkdf(A1_IKM, A1_SALT, A1_INFO, 0), b'')

    def test_errors(self):
        with self.assertRaises(hkdf.HKDFError):
            hkdf.extract(A1_SALT, 'not-bytes')
        with self.assertRaises(hkdf.HKDFError):
            hkdf.expand('not-bytes', b'', 1)
        with self.assertRaises(hkdf.HKDFError):
            hkdf.hkdf(A1_IKM, A1_SALT, A1_INFO, -1)
        with self.assertRaises(hkdf.HKDFError):
            hkdf.hkdf(A1_IKM, A1_SALT, A1_INFO, 8193)   # > 255*32 max


if __name__ == '__main__':
    unittest.main()
