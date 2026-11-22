#
# HKDF (RFC 5869) for SHA-256 (and other hashes via hashfunc), stdlib-only
# (hmac, hashlib).
#
# Used by the X25519-HKDF-SHA256 scheme (draft section 7) as:
#   K = HKDF-SHA256(IKM = Z, salt = ..., info = ..., L = 32)
#
# Implemented per RFC 5869 sections 2.2-2.3:
#   PRK  = HMAC-Hash(salt, IKM)                     (Extract)
#   T(1) = HMAC-Hash(PRK, info || 0x01)
#   T(i) = HMAC-Hash(PRK, T(i-1) || info || 0x0i)
#   OKM  = first L octets of T(1) | T(2) | ...
#
# Verified against RFC 5869 Appendix A vectors (A.1-A.3 SHA-256,
# A.4 SHA-1) in tests/test_sip25519_hkdf.py.
#

import hashlib
import hmac

DEFAULT_HASH = hashlib.sha256
MAX_MAC_INFO_LEN = 255 * 32   # RFC 5869 section 5.6

class HKDFError(Exception):
    pass

def extract(salt, ikm, hashfunc = DEFAULT_HASH):
    """HMAC-Extract (RFC 5869 section 2.2)."""
    if not isinstance(ikm, (bytes, bytearray)):
        raise HKDFError('ikm must be bytes')
    if salt is None or len(salt) == 0:
        salt = b'\x00' * hashfunc().digest_size
    elif not isinstance(salt, (bytes, bytearray)):
        raise HKDFError('salt must be bytes')
    return hmac.new(bytes(salt), bytes(ikm), hashfunc).digest()

def expand(prk, info, length, hashfunc = DEFAULT_HASH):
    """HMAC-Expand (RFC 5869 section 2.3)."""
    if not isinstance(prk, (bytes, bytearray)):
        raise HKDFError('prk must be bytes')
    if info is None or len(info) == 0:
        info = b''
    elif not isinstance(info, (bytes, bytearray)):
        raise HKDFError('info must be bytes')
    if length < 0:
        raise HKDFError('length must be non-negative')
    if length > MAX_MAC_INFO_LEN:
        raise HKDFError('length exceeds the maximum allowed for the hash')
    digest_size = hashfunc().digest_size
    if length == 0:
        return b''
    n = (length + digest_size - 1) // digest_size
    out = b''
    prev = b''
    for i in range(1, n + 1):
        prev = hmac.new(bytes(prk), bytes(prev) + bytes(info) + bytes([i]), hashfunc).digest()
        out += prev
    return out[:length]

def hkdf(ikm, salt, info, length, hashfunc = DEFAULT_HASH):
    """Full HKDF = Extract + Expand (RFC 5869 section 2)."""
    prk = extract(salt, ikm, hashfunc)
    return expand(prk, info, length, hashfunc)
