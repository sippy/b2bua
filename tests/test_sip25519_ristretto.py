#
# Tests for sippy.Security.Sip25519.ristretto_schnorr (draft section 9).
#
# Independent verification:
#   - A test-only Ristretto255 group reference is validated against RFC 9496
#     Appendix A.1/A.2/A.4 and the eddsa Ristretto C APIs.
#   - Transcript framing, draft labels, and little-endian SHA-256 challenge
#     reduction are implemented independently using hashlib and that group.
#     Neither production Transcript nor eddsa generates expected proofs.
#   - Fixed server/authorization proofs are pinned as hex constants, with
#     randomized cross-checks in both directions and rejection checks for
#     tampering, wrong keys, unbound proofs, non-canonical points/scalars,
#     identity keys, zero ephemerals, body changes, and malformed inputs.
#   - Registries remain fresh/frozen without changing HKDF/HMAC defaults.
#
# Protocol assumptions: field names are the draft-formula identifiers;
# challenge reduction is little-endian; qop-list is the raw challenge string;
# server-proof policy is a core-adapter input. Production R25519_PROTOCOL_TEXTS
# and this reference pin these independently. External interop is not verified.

import base64
import hashlib
import os
import random
import sys
import unittest
from unittest.mock import patch
from tests.sip25519_test_support import (
    skipUnlessRistretto, require_ristretto)

require_ristretto()

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from eddsa import (
    ristretto255_base,
    ristretto255_is_canonical,
    ristretto255_verify,
)

from sippy.Security.Sip25519 import ristretto_schnorr as R
from sippy.Security.Sip25519.registry import (
    default_registry,
    AuthStrategyRegistry,
    X25519_HKDF_SHA256,
    X25519_HMAC_SHA256,
)
from sippy.Security.Sip25519.x25519_algs import make_registry as hkdf_registry
from sippy.Security.Sip25519.x25519_hmac_algs import make_hmac_registry

# ===========================================================================
# Test-only independent group reference, validated against
# RFC 9496 Appendix A.1/A.2/A.4 vectors.
# ===========================================================================

P = 2**255 - 19
D = 37095705934669439343138083508754565189542113879843219016388785533085940283555

def le32(n):
    return n.to_bytes(32, 'little')

L = 2**252 + 27742317777372353535851937790883648493

# --- Independent constants, computed then checked ---
SQRT_M1 = pow(2, (P - 1) // 4, P)          # sqrt(-1): P % 8 == 5
assert SQRT_M1 * SQRT_M1 % P == P - 1
A_MINUS_D = (-1 - D) % P                   # ed25519 a = -1
INV_A_MINUS_D = pow(A_MINUS_D, P - 2, P)   # 1/(a-d)
_r1 = pow(INV_A_MINUS_D, (P + 3) // 8, P)
_z = pow(INV_A_MINUS_D, (P - 5) // 8, P)
if (_r1 * _r1 - INV_A_MINUS_D) * _z % P == 0:
    INVSQRT_A_MINUS_D = _r1
else:
    INVSQRT_A_MINUS_D = _r1 * SQRT_M1 % P
assert INVSQRT_A_MINUS_D * INVSQRT_A_MINUS_D % P == INV_A_MINUS_D

# --- Independent group operations and encoding ---
def is_neg(a):
    return a & 1  # RFC 9496 2.1: IS_NEGATIVE = odd

def sqrt_ratio_m1(u, v):
    """RFC 9496 4.2. Returns (was_square, r)."""
    u, v = u % P, v % P
    r = (u * pow(v, 3, P)) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    check = v * r * r % P
    correct = (check == u)
    flipped = (check == (-u) % P)
    flipped_i = (check == (-u * SQRT_M1) % P)
    if flipped or flipped_i:
        r = r * SQRT_M1 % P
    if is_neg(r):
        r = -r % P
    return (correct or flipped), r

def add_pt(P1, P2):
    """Edwards complete addition, affine (x, y) -> (x, y).
    Curve: -x^2 + y^2 = 1 + d x^2 y^2 (validated: self-consistent, L*B == O)."""
    x1, y1 = P1
    x2, y2 = P2
    x3 = (x1 * y2 + y1 * x2) * pow(1 + D * x1 * x2 * y1 * y2, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - D * x1 * x2 * y1 * y2, P - 2, P) % P
    return (x3, y3)

def basepoint():
    """ed25519 base point (verified against the C library oracle and the
    canonical compression 58 66 66 ... 66): y = 4/5, x = even sqrt((y^2-1)/(1+d y^2))."""
    y = 4 * pow(5, -1, P) % P
    x2 = (y * y - 1) * pow(1 + D * y * y, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        x = x * SQRT_M1 % P
    if x % 2 != 0:
        x = -x % P
    return (x, y)

def on_curve(pt):
    """Curve equation -x^2 + y^2 = 1 + d x^2 y^2 (independent check)."""
    x, y = pt
    return (-x * x + y * y) % P == (1 + D * x * x * y * y) % P

def decode(enc):
    """RFC 9496 4.3.1. Returns affine (x, y, t) or None."""
    s = int.from_bytes(enc, 'little')
    if s >= P:
        return None
    if is_neg(s):
        return None
    ss = s * s % P
    u1 = (1 - ss) % P
    u2 = (1 + ss) % P
    u2_sqr = u2 * u2 % P
    v = (-(D * u1 * u1) - u2_sqr) % P
    was_square, invsqrt = sqrt_ratio_m1(1, v * u2_sqr % P)
    den_x = invsqrt * u2 % P
    den_y = invsqrt * den_x * v % P
    x = 2 * s * den_x % P
    if is_neg(x):
        x = -x % P
    y = u1 * den_y % P
    t = x * y % P
    if not was_square or is_neg(t) or y == 0:
        return None
    return (x, y, t)

def encode(pt):
    """RFC 9496 4.3.2. pt affine (x, y)."""
    x0, y0 = pt
    z0, t0 = 1, x0 * y0 % P
    u1 = (z0 + y0) * (z0 - y0) % P
    u2 = x0 * y0 % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * u2 * u2 % P)
    den1 = invsqrt * u1 % P
    den2 = invsqrt * u2 % P
    z_inv = den1 * den2 * t0 % P
    ix0 = x0 * SQRT_M1 % P
    iy0 = y0 * SQRT_M1 % P
    ench = den1 * INVSQRT_A_MINUS_D % P
    rotate = is_neg(t0 * z_inv % P)
    x = iy0 if rotate else x0
    y = ix0 if rotate else y0
    den_inv = ench if rotate else den2
    if is_neg(x * z_inv % P):
        y = -y % P
    # RFC 4.3.2 step 1: s = CT_ABS(den_inv * (z - y)).  CT_ABS is the
    # parity conditional field negation (RFC 2.1 IS_NEGATIVE = odd),
    # NOT Python abs().
    s = den_inv * (z0 - y) % P
    if is_neg(s):
        s = -s % P
    return le32(s)

_B = basepoint()

def ref_mul(n, pt=None):
    """Double-and-add (test-only, variable time)."""
    if pt is None:
        pt = _B
    acc = (0, 1)
    n %= L
    while n:
        if n & 1:
            acc = add_pt(acc, pt)
        pt = add_pt(pt, pt)
        n >>= 1
    return acc

def ref_encode_pt(pt):
    return encode(pt)

def ref_encode_le32(n):
    return le32(n)

def ref_point_from_enc(enc):
    d = decode(enc)
    if d is None:
        return None
    return (d[0], d[1])

# RFC 9496 Appendix A.1 first 16 multiples (independent vectors, parsed
# from the RFC text; checked here against the group reference).
A1 = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
    "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919",
    "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259",
    "da80862773358b466ffadfe0b3293ab3d9fd53c5ea6c955358f568322daf6a57",
    "e882b131016b52c1d3337080187cf768423efccbb517bb495ab812c4160ff44e",
    "f64746d3c92b13050ed8d80236a7f0007c3b3f962f5ba793d19a601ebb1df403",
    "44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d",
    "903293d8f2287ebe10e2374dc1a53e0bc887e592699f02d077d5263cdd55601c",
    "02622ace8f7303a31cafc63f8fc48fdc16e1c8c8d234b2f0d6685282a9076031",
    "20706fd788b2720a1ed2a5dad4952b01f413bcf0e7564de8cdc816689e2db95f",
    "bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42",
    "e4549ee16b9aa03099ca208c67adafcafa4c3f3e4e5303de6026e3ca8ff84460",
    "aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f",
    "46376b80f409b29dc2b5f6f0c52591990896e5716f41477cd30085ab7f10301e",
    "e0c418f7c8d9c4cdd7395b93ea124f3ad99021bb681dfc3302a9d99a2e53e64e",
]
# RFC 9496 Appendix A.2 invalid encodings (first 10).
A2 = [
    "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ed57ffd8c914fb201471d1c3d245ce3c746fcbe63a3679d51b6a516ebebe0e20",
    "c34c4e1826e5d403b78e246e88aa051c36ccf0aafebffe137d148a2bf9104562",
    "c940e5a4404157cfb1628b108db051a8d439e1a421394ec4ebccb9ec92a8ac78",
    "47cfc5497c53dc8e61c91d17fd626ffb1c49e2bca94eed052281b510b1117a24",
]

# ===========================================================================
# TEST-ONLY independent section-9 reference (from scratch; does NOT call
# the production module, Transcript, or eddsa).
# ===========================================================================

ALG = 'R25519-SCHNORR-SHA256'

def ref_transcript(label, fields):
    """Draft section 5 framing, independent implementation."""
    out = bytearray(label.encode('ascii'))
    out.append(0x0A)
    for name, value in fields:
        out += name.encode('ascii')
        out.append(0x3A)
        out += str(len(value)).encode('ascii')
        out.append(0x3A)
        out += value
        out.append(0x0A)
    return bytes(out)

def ref_b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')

def _reduce_hash(b32):
    """Q2: 32-byte hash read little-endian, reduced mod L."""
    return int.from_bytes(b32, 'little') % L

def _ref_c(t_bytes, label, tname, rname, r_enc):
    ct = ref_transcript(label, [(tname, t_bytes), (rname, r_enc)])
    return _reduce_hash(hashlib.sha256(ct).digest())

def ref_server_transcript(algorithm, method, digest_uri, realm, nonce,
                          qop_list, A_s, cc):
    return ref_transcript(
        'SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-v1',
        [('algorithm', algorithm.encode()),
         ('method', method.encode()),
         ('digest-uri', digest_uri.encode()),
         ('realm', realm.encode()),
         ('nonce', nonce.encode()),
         ('qop-list', qop_list.encode()),
         ('server-pubkey', A_s),
         ('client-challenge', cc)])

def ref_uac_transcript(algorithm, username, realm, nonce, nc, cnonce, qop,
                       method, digest_uri, body_hash, A_s, A_c):
    return ref_transcript(
        'SIP-Digest-R25519-SCHNORR-SHA256-UAC-v1',
        [('algorithm', algorithm.encode()),
         ('username', username.encode()),
         ('realm', realm.encode()),
         ('nonce', nonce.encode()),
         ('nc', nc.encode()),
         ('cnonce', cnonce.encode()),
         ('qop', qop.encode()),
         ('method', method.encode()),
         ('digest-uri', digest_uri.encode()),
         ('body-hash', body_hash),
         ('server-pubkey', A_s),
         ('client-pubkey', A_c)])

def ref_derive(secret_le32):
    x = int.from_bytes(secret_le32, 'little')
    return ref_encode_pt(ref_mul(x))

def ref_make_server_proof(secret_le32, r_le32, cc, algorithm, method,
                          digest_uri, realm, nonce, qop_list):
    x = int.from_bytes(secret_le32, 'little')
    r = int.from_bytes(r_le32, 'little')
    A_s = ref_derive(secret_le32)
    t = ref_server_transcript(algorithm, method, digest_uri, realm, nonce,
                              qop_list, A_s, cc)
    R_s = ref_encode_pt(ref_mul(r))
    c_s = _ref_c(t,
                 'SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-c-v1',
                 'T_srv_chal', 'R_s', R_s)
    s_s = (r + c_s * x) % L
    return A_s, R_s + le32(s_s)

def ref_verify_server_proof(A_s, proof64, cc, algorithm, method, digest_uri,
                            realm, nonce, qop_list):
    if len(proof64) != 64:
        return False
    R_s, s_s_le = proof64[:32], proof64[32:]
    if decode(R_s) is None:
        return False
    s_s = int.from_bytes(s_s_le, 'little')
    if s_s >= L:
        return False
    t = ref_server_transcript(algorithm, method, digest_uri, realm, nonce,
                              qop_list, A_s, cc)
    c_s = _ref_c(t,
                 'SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-c-v1',
                 'T_srv_chal', 'R_s', R_s)
    lhs = ref_mul(s_s)
    rhs = add_pt(ref_point_from_enc(R_s), ref_mul(c_s, ref_point_from_enc(A_s)))
    return ref_encode_pt(lhs) == ref_encode_pt(rhs)

def ref_make_uac_proof(secret_le32, r_le32, algorithm, username, realm,
                       nonce, nc, cnonce, qop, method, digest_uri, body,
                       A_s):
    x = int.from_bytes(secret_le32, 'little')
    r = int.from_bytes(r_le32, 'little')
    A_c = ref_derive(secret_le32)
    bh = b'' if qop == 'auth' else hashlib.sha256(body).digest()
    t = ref_uac_transcript(algorithm, username, realm, nonce, nc, cnonce,
                           qop, method, digest_uri, bh, A_s, A_c)
    R_c = ref_encode_pt(ref_mul(r))
    c_c = _ref_c(t, 'SIP-Digest-R25519-SCHNORR-SHA256-UAC-c-v1',
                 'T_uac', 'R_c', R_c)
    s_c = (r + c_c * x) % L
    return A_c, R_c + le32(s_c)

def ref_verify_uac_proof(A_c, resp64, algorithm, username, realm, nonce, nc,
                         cnonce, qop, method, digest_uri, body, A_s):
    if len(resp64) != 64:
        return False
    R_c, s_c_le = resp64[:32], resp64[32:]
    if decode(R_c) is None:
        return False
    s_c = int.from_bytes(s_c_le, 'little')
    if s_c >= L:
        return False
    bh = b'' if qop == 'auth' else hashlib.sha256(body).digest()
    t = ref_uac_transcript(algorithm, username, realm, nonce, nc, cnonce,
                           qop, method, digest_uri, bh, A_s, A_c)
    c_c = _ref_c(t, 'SIP-Digest-R25519-SCHNORR-SHA256-UAC-c-v1',
                 'T_uac', 'R_c', R_c)
    lhs = ref_mul(s_c)
    rhs = add_pt(ref_point_from_enc(R_c),
                 ref_mul(c_c, ref_point_from_enc(A_c)))
    return ref_encode_pt(lhs) == ref_encode_pt(rhs)


# ===========================================================================
# Fixed inputs for the pinned vectors (documented; deterministic).
# Private scalars: documented seeds (bytes 1..32 / 33..64, LE) reduced
# mod L -> canonical 32-byte scalars (value < L); the reference and the
# production module both operate on these exact 32 bytes.
# ===========================================================================

_SEED_S = int.from_bytes(bytes(range(1, 33)), 'little')
_SEED_C = int.from_bytes(bytes(range(33, 65)), 'little')
SS = (_SEED_S % L).to_bytes(32, 'little')     # server private scalar (canon)
CS = (_SEED_C % L).to_bytes(32, 'little')     # client private scalar (canon)
CC = bytes(range(24))                            # client challenge (24 B)
REALM = 'sip.example.net'
NONCE = 'NQ7x0vR3VnP0aK9fW6tDHA'
URI = 'sip:bob@sip.example.net'
QOPL = 'auth,auth-int'
METHOD = 'INVITE'
CNONCE = '0a1b2c3d4e5f6789'
NC = '00000001'
BODY_NONASCII = ('v=0\r\no=alice 1 1 IN IP4 1.2.3.4\r\n'
                 'm=audio 49170 RTP/AVP 0 8\r\n').encode() + b'\xc3\xa9\xff'

# Pinned (independent-reference computed, hex):
A_S_HEX = '5c5591cf52971590320f7e9f6da33cff9fa3fea7ad079096f4d36ea691487f36'
A_C_HEX = 'ac4de9720c9642796b3897b38967837dfa007dd69d19ad94b018cb92a7d4e53e'
SRV_HEX = ('44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d'
           '6dc5821ec2c24414ee041259a1b16948d5b00ea096b118e33aee5b92cad8b300')
UAC1_HEX = ('bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42'
            '774342d0dbd74b2a7d92e9cc9c791b9da31862fa05ad8de3dddc0e1ade7ada0a')
UAC2_HEX = ('aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f'
            '40e718151c11d54a346d91fab0abad09d159d5d6483477640484ce522613c800')
UAC3_HEX = ('682802b3c90112e0f4e7d985e423cd2b16c5bfa63d9c967c52bb6cb7fea7ea7e'
            '1b2e6bd3eb64ca32db8656201b7823bfada0adab8627dea7bc465cab4f89ae0f')


def _rand_scalar(rng):
    """Random canonical nonzero scalar (32 B LE)."""
    while True:
        s = int.from_bytes(rng.randbytes(64), 'little') % L
        if s:
            return le32(s)


@skipUnlessRistretto
class TestGroupReference(unittest.TestCase):
    """The independent group reference is validated here
    (RFC 9496 A.1 vectors + wheel cross-check), so the pinned values
    below are built on a known-good group."""

    def test_rfc9496_a1_multiples(self):
        for k in range(16):
            self.assertEqual(ref_encode_pt(ref_mul(k)).hex(), A1[k],
                             'multiple %d' % k)

    def test_identity_and_on_curve(self):
        self.assertEqual(ref_encode_pt((0, 1)), bytes(32))
        self.assertTrue(on_curve(basepoint()))
        self.assertTrue(on_curve(ref_point_from_enc(bytes.fromhex(A1[7]))))

    def test_a2_invalid_rejected(self):
        for h in A2:
            self.assertIsNone(decode(bytes.fromhex(h)), 'A.2 %s' % h[:16])

    def test_decode_roundtrip(self):
        rng = random.Random(20261121)
        for _ in range(64):
            k = rng.randrange(1, L)
            enc = ref_encode_pt(ref_mul(k))
            pt = ref_point_from_enc(enc)
            self.assertIsNotNone(pt)
            self.assertEqual(ref_encode_pt(pt), enc)


@skipUnlessRistretto
class TestGroupReferenceVsWheel(unittest.TestCase):
    """The test-only group agrees with the eddsa C APIs
    (eddsa.ristretto255_base / _is_canonical / _verify)."""

    def test_base_multiples(self):
        for k in range(40):
            self.assertEqual(ref_encode_pt(ref_mul(k)),
                             ristretto255_base(le32(k)), 'k=%d' % k)

    def test_canonical_agreement(self):
        corpus = [ref_encode_pt(ref_mul(k)) for k in (0, 1, 2, 3, 7, 8, 13)]
        for h in A2:
            corpus.append(bytes.fromhex(h))
        rng = random.Random(7)
        for _ in range(128):
            corpus.append(rng.randbytes(32))
        for enc in corpus:
            self.assertEqual(ristretto255_is_canonical(enc),
                             decode(enc) is not None,
                             'canonicality %s' % enc.hex()[:16])

    def test_verify_relation_agreement(self):
        rng = random.Random(99)
        for _ in range(24):
            x = rng.randrange(1, L)
            c = rng.randrange(0, L)
            r = rng.randrange(0, L)
            A = ref_encode_pt(ref_mul(x))
            R = ref_encode_pt(ref_mul(r))
            s = (r + c * x) % L
            mine = (ref_encode_pt(ref_mul(s))
                    == ref_encode_pt(add_pt(ref_point_from_enc(R),
                                            ref_mul(c, ref_point_from_enc(A)))))
            theirs = ristretto255_verify(A, R, le32(s), le32(c))
            self.assertEqual(mine, theirs, 'k=(%d)' % x)
        # negative: s off by one must fail both
        x, c, r = (rng.randrange(1, L) for _ in range(3))
        A = ref_encode_pt(ref_mul(x))
        R = ref_encode_pt(ref_mul(r))
        s = (r + c * x + 1) % L
        self.assertFalse(ristretto255_verify(A, R, le32(s), le32(c)))
        self.assertFalse(
            ref_encode_pt(ref_mul(s))
            == ref_encode_pt(add_pt(ref_point_from_enc(R),
                                    ref_mul(c, ref_point_from_enc(A)))))


@skipUnlessRistretto
class TestPinnedVectors(unittest.TestCase):
    """Full server-proof and authorization values, pinned from the
    independent reference for the fixed inputs above."""

    def test_public_keys(self):
        self.assertEqual(ref_derive(SS).hex(), A_S_HEX)
        self.assertEqual(ref_derive(CS).hex(), A_C_HEX)

    def test_server_proof_pinned(self):
        A_s, proof = ref_make_server_proof(SS, le32(7), CC, ALG, METHOD,
                                           URI, REALM, NONCE, QOPL)
        self.assertEqual(A_s.hex(), A_S_HEX)
        self.assertEqual(proof.hex(), SRV_HEX)
        self.assertTrue(ref_verify_server_proof(A_s, proof, CC, ALG, METHOD,
                                                URI, REALM, NONCE, QOPL))

    def test_uac_proof_pinned(self):
        A_s = bytes.fromhex(A_S_HEX)
        A_c, p1 = ref_make_uac_proof(CS, le32(11), ALG, 'alice', REALM,
                                     NONCE, NC, CNONCE, 'auth', METHOD, URI,
                                     b'', A_s)
        self.assertEqual(A_c.hex(), A_C_HEX)
        self.assertEqual(p1.hex(), UAC1_HEX)
        _, p2 = ref_make_uac_proof(CS, le32(13), ALG, '', REALM, NONCE, NC,
                                   CNONCE, 'auth', METHOD, URI, b'', A_s)
        self.assertEqual(p2.hex(), UAC2_HEX)
        _, p3 = ref_make_uac_proof(CS, le32(17), ALG, 'alice', REALM, NONCE,
                                   NC, CNONCE, 'auth-int', METHOD, URI,
                                   BODY_NONASCII, A_s)
        self.assertEqual(p3.hex(), UAC3_HEX)
        for un, qop, body, p in (('alice', 'auth', b'', p1),
                                 ('', 'auth', b'', p2),
                                 ('alice', 'auth-int', BODY_NONASCII, p3)):
            self.assertTrue(ref_verify_uac_proof(
                A_c, p, ALG, un, REALM, NONCE, NC, CNONCE, qop, METHOD, URI,
                body, A_s), 'verify %r' % un)

    def test_production_matches_pinned(self):
        """The production module reproduces the pinned reference values
        exactly (byte-exact interop on fixed inputs)."""
        A_s = bytes.fromhex(A_S_HEX)
        with patch('eddsa._schnorr.token_bytes', side_effect=[
                k.to_bytes(64, 'little') for k in (7, 11, 13, 17)]):
            got = R.make_server_proof(SS, ALG, METHOD, URI, REALM, NONCE,
                                      QOPL, A_s, CC)
            self.assertEqual(got, ref_b64url(bytes.fromhex(SRV_HEX)))
            for username, qop, body, expected in (
                    ('alice', 'auth', b'', UAC1_HEX),
                    ('', 'auth', b'', UAC2_HEX),
                    ('alice', 'auth-int', BODY_NONASCII, UAC3_HEX)):
                got = R.make_uac_proof(CS, ALG, username, REALM, NONCE, NC,
                                       CNONCE, qop, METHOD, URI, body, A_s)
                self.assertEqual(got, ref_b64url(bytes.fromhex(expected)))


@skipUnlessRistretto
class TestInterop(unittest.TestCase):
    """Randomized production <-> reference interop, both directions."""

    def _fields(self, rng):
        realm = 'realm-%d.example' % rng.randrange(1, 100)
        nonce = 'n%08x' % rng.getrandbits(32)
        uri = 'sip:user%d@host%d.example' % (rng.randrange(1, 99),
                                             rng.randrange(1, 99))
        method = rng.choice(['INVITE', 'REGISTER', 'MESSAGE'])
        qop = rng.choice(['auth', 'auth-int'])
        qopl = rng.choice(['auth', 'auth-int', 'auth,auth-int',
                           'auth-int,auth'])
        nc = '%08x' % rng.randrange(1, 1 << 32)
        cnonce = '%016x' % rng.getrandbits(64)
        username = rng.choice(['', 'alice', 'user-1', 'us\xc3\xa9r'])
        body = b'' if qop == 'auth' else bytes(rng.getrandbits(8)
                                               for _ in range(rng.randrange(0, 120)))
        cc = bytes(rng.getrandbits(8) for _ in range(rng.randrange(16, 65)))
        return (realm, nonce, uri, method, qop, qopl, nc, cnonce, username,
                body, cc)

    def _run(self, n):
        rng = random.Random(20261122)
        for i in range(n):
            f = self._fields(rng)
            (realm, nonce, uri, method, qop, qopl, nc, cnonce, username,
             body, cc) = f
            ss = _rand_scalar(rng)
            cs = _rand_scalar(rng)
            rs = _rand_scalar(rng)
            rc = _rand_scalar(rng)
            A_s_ref, proof_ref = ref_make_server_proof(
                ss, rs, cc, ALG, method, uri, realm, nonce, qopl)
            A_s = R.derive_public_key(ss)
            self.assertEqual(A_s, A_s_ref, 'server key i=%d' % i)
            # ref verifies production server proof
            got_srv = R.make_server_proof(ss, ALG, method, uri, realm, nonce,
                                          qopl, A_s, cc)
            self.assertTrue(
                ref_verify_server_proof(
                    A_s, base64.urlsafe_b64decode(
                        got_srv + '=' * (-len(got_srv) % 4)),
                    cc, ALG, method, uri, realm, nonce, qopl),
                    'srv prod->ref i=%d' % i)
            # production verifies ref server proof
            ok, reason = R.verify_server_proof(
                ref_b64url(proof_ref), ALG, method, uri, realm, nonce, qopl,
                A_s, cc)
            self.assertTrue(ok, 'srv ref->prod i=%d: %s' % (i, reason))
            # UAC proofs
            A_c_ref, resp_ref = ref_make_uac_proof(
                cs, rc, ALG, username, realm, nonce, nc, cnonce, qop, method,
                uri, body, A_s)
            A_c = R.derive_public_key(cs)
            self.assertEqual(A_c, A_c_ref, 'client key i=%d' % i)
            got_uac = R.make_uac_proof(cs, ALG, username, realm, nonce, nc,
                                       cnonce, qop, method, uri, body, A_s)
            self.assertTrue(
                ref_verify_uac_proof(
                    A_c, base64.urlsafe_b64decode(
                        got_uac + '=' * (-len(got_uac) % 4)),
                    ALG, username, realm, nonce, nc, cnonce, qop, method,
                    uri, body, A_s),
                'uac prod->ref i=%d' % i)
            ok, reason = R.verify_uac_proof(
                ref_b64url(resp_ref), A_c, ALG, username, realm, nonce, nc,
                cnonce, qop, method, uri, body, A_s)
            self.assertTrue(ok, 'uac ref->prod i=%d: %s' % (i, reason))

    def test_interop_30(self):
        self._run(30)


@skipUnlessRistretto
class TestServerProofBoundary(unittest.TestCase):
    """Q8 / draft 9.3 core adapter boundary: provided server proofs are
    verified before client secret operations; unverifiable is fail-closed."""

    def _challenge(self, A_s, cc, **extra):
        ch = {'realm': REALM, 'nonce': NONCE, 'algorithm': ALG,
              'server_pubkey': A_s, 'qops': ('auth', 'auth-int'),
              'username': 'alice'}
        ch.update(extra)
        return ch

    def _secret_spy(self):
        """Record secret calls and mark completion of server-proof verification."""
        import sippy.Security.Sip25519.ristretto_schnorr as mod
        counts = {}
        events = []
        names = ['schnorr_public_key',
                 'schnorr_prove', 'derive_public_key',
                 'make_uac_proof', 'verify_server_proof']
        old = {n: getattr(mod, n) for n in names}
        for n in names:
            fn = old[n]

            def w(*a, _n=n, _fn=fn, **k):
                if _n == 'verify_server_proof':
                    r = _fn(*a, **k)
                    events.append('verify-done')
                    return r
                counts[_n] = counts.get(_n, 0) + 1
                events.append('secret:' + _n)
                return _fn(*a, **k)

            setattr(mod, n, w)
        return counts, events, old, mod

    @staticmethod
    def _nsecret(counts):
        return sum(counts.values())

    def test_secret_ops_only_after_proof_gate(self):
        """ALL client-secret operations (derive / C secret
        base mult / fresh nonce scalar / proof construction) run only
        after the server-proof gate.  Invalid / missing-required /
        unbound proofs: zero client-secret operations.  Public-input
        verifier calls are not secret operations."""
        rng = random.Random(5)
        ss = _rand_scalar(rng)
        cs = _rand_scalar(rng)
        A_s = R.derive_public_key(ss)
        cc = rng.randbytes(24)
        good = R.make_server_proof(ss, ALG, METHOD, URI, REALM, NONCE, QOPL,
                                   A_s, cc)
        raw = base64.urlsafe_b64decode(good + '=' * (-len(good) % 4))
        bad = R.encode_b64url(raw[:63] + bytes([raw[63] ^ 1]))

        def run(ch, expect_error=None):
            counts, events, old, mod = self._secret_spy()
            err = None
            try:
                R.strategy().response_gen(ch, cs, METHOD, URI, 'auth', b'')
            except R.R25519Error as e:
                err = e
            finally:
                for n, f in old.items():
                    setattr(mod, n, f)
            if expect_error is not None:
                self.assertIsInstance(err, R.R25519Error)
                self.assertIn(expect_error, str(err))
            else:
                self.assertIsNone(err)
            return counts, events

        # 1) valid proof: verifier completes BEFORE the first client-
        #    secret operation; secret ops do occur
        counts, events = run(self._challenge(A_s, cc, server_response=good,
                                             client_challenge=cc, qop_list=QOPL))
        self.assertGreater(self._nsecret(counts), 0)
        self.assertIn('verify-done', events)
        first_sec = min(i for i, e in enumerate(events)
                        if e.startswith('secret:'))
        self.assertLess(events.index('verify-done'), first_sec,
                        'client secret op ran before proof verification')

        # 2) invalid proof: raise, ZERO client-secret operations
        counts, events = run(self._challenge(A_s, cc, server_response=bad,
                                             client_challenge=cc, qop_list=QOPL),
                             expect_error='server challenge proof rejected')
        self.assertEqual(self._nsecret(counts), 0,
                         'invalid server proof must not touch client secrets')
        self.assertIn('verify-done', events)  # public-input verify ran

        # 3) missing required proof (local policy): raise, zero secret ops
        counts, events = run(self._challenge(A_s, cc, require_server_proof=True,
                                             qop_list=QOPL),
                             expect_error='requires a server challenge proof')
        self.assertEqual(self._nsecret(counts), 0)
        self.assertNotIn('verify-done', events)

        # 4) unbound proof (server_response present, no locally
        #    remembered client_challenge): raise, zero secret ops
        counts, events = run(self._challenge(A_s, cc, server_response=good,
                                             qop_list=QOPL),
                             expect_error='cannot verify, failing closed')
        self.assertEqual(self._nsecret(counts), 0)

        # 5) wrong remembered challenge: raise, zero secret ops
        counts, events = run(self._challenge(A_s, cc, server_response=good,
                                             client_challenge=bytes(24),
                                             qop_list=QOPL),
                             expect_error='server challenge proof rejected')
        self.assertEqual(self._nsecret(counts), 0)

    def test_server_proof_without_remembered_challenge_fails_closed(self):
        rng = random.Random(6)
        ss = _rand_scalar(rng)
        cs = _rand_scalar(rng)
        A_s = R.derive_public_key(ss)
        cc = rng.randbytes(24)
        good = R.make_server_proof(ss, ALG, METHOD, URI, REALM, NONCE, QOPL,
                                   A_s, cc)
        ch = self._challenge(A_s, cc, server_response=good, qop_list=QOPL)
        # no client_challenge: cannot verify -> fail closed
        with self.assertRaises(R.R25519Error):
            R.strategy().response_gen(ch, cs, METHOD, URI, 'auth', b'')
        # wrong remembered challenge (e.g. a reflected/old value)
        ch['client_challenge'] = bytes(24)
        with self.assertRaises(R.R25519Error):
            R.strategy().response_gen(ch, cs, METHOD, URI, 'auth', b'')

    def test_require_server_proof_policy(self):
        rng = random.Random(7)
        ss = _rand_scalar(rng)
        cs = _rand_scalar(rng)
        A_s = R.derive_public_key(ss)
        cc = rng.randbytes(24)
        # policy requires a proof; challenge carries none -> fail closed
        ch = self._challenge(A_s, cc, require_server_proof=True,
                             qop_list=QOPL)
        with self.assertRaises(R.R25519Error):
            R.strategy().response_gen(ch, cs, METHOD, URI, 'auth', b'')
        # policy set, proof provided and valid -> proceeds
        good = R.make_server_proof(ss, ALG, METHOD, URI, REALM, NONCE, QOPL,
                                   A_s, cc)
        ch = self._challenge(A_s, cc, require_server_proof=True,
                             server_response=good, client_challenge=cc,
                             qop_list=QOPL)
        out = R.strategy().response_gen(ch, cs, METHOD, URI, 'auth', b'')
        decoded = base64.urlsafe_b64decode(
            out['response'] + '=' * (-len(out['response']) % 4))
        self.assertEqual(len(decoded), 64)

    def test_no_server_proof_means_no_server_binding_needed(self):
        rng = random.Random(8)
        ss = _rand_scalar(rng)
        cs = _rand_scalar(rng)
        A_s = R.derive_public_key(ss)
        ch = self._challenge(A_s, rng.randbytes(24))
        out = R.strategy().response_gen(ch, cs, METHOD, URI, 'auth', b'')
        ok, reason = R.verify_uac_proof(
            out['response'], out['client_pubkey'], ALG, 'alice', REALM,
            NONCE, out['nc'], out['cnonce'], 'auth', METHOD, URI, b'', A_s)
        self.assertTrue(ok, reason)


@skipUnlessRistretto
class TestProductionRejections(unittest.TestCase):
    """All reject rules: transcript binding, malformed proofs, canonicality,
    identity keys, algorithm, lengths, body exactness."""

    @classmethod
    def setUpClass(cls):
        rng = random.Random(31)
        cls.ss = _rand_scalar(rng)
        cls.cs = _rand_scalar(rng)
        cls.A_s = R.derive_public_key(cls.ss)
        cls.A_c = R.derive_public_key(cls.cs)
        cls.cc = rng.randbytes(24)
        cls.srv = R.make_server_proof(cls.ss, ALG, METHOD, URI, REALM,
                                      NONCE, QOPL, cls.A_s, cls.cc)
        cls.body = b'sdp-body-\x01\x02\xff'
        cls.uac = R.make_uac_proof(cls.cs, ALG, 'alice', REALM, NONCE, NC,
                                   CNONCE, 'auth-int', METHOD, URI,
                                   cls.body, cls.A_s)
        cls.f = dict(username='alice', realm=REALM, nonce=NONCE, nc=NC,
                     cnonce=CNONCE, qop='auth-int', method=METHOD,
                     uri=URI, body=cls.body)

    def _v_srv(self, **kw):
        base = dict(algorithm=ALG, method=METHOD, digest_uri=URI,
                    realm=REALM, nonce=NONCE, qop_list=QOPL,
                    server_pubkey=self.A_s, client_challenge=self.cc)
        base.update(kw)
        return R.verify_server_proof(self.srv, **base)

    def _v_uac(self, response=None, **kw):
        base = dict(client_pubkey=self.A_c, algorithm=ALG,
                    username=self.f['username'], realm=self.f['realm'],
                    nonce=self.f['nonce'], nc=self.f['nc'],
                    cnonce=self.f['cnonce'], qop=self.f['qop'],
                    method=self.f['method'], digest_uri=self.f['uri'],
                    body=self.f['body'], server_pubkey=self.A_s)
        base.update(kw)
        return R.verify_uac_proof(
            response if response is not None else self.uac, **base)

    def test_server_proof_all_field_tamper(self):
        self.assertTrue(self._v_srv()[0])
        for kw in (dict(algorithm='X25519-HKDF-SHA256'),
                   dict(method='REGISTER'),
                   dict(digest_uri='sip:other@example.net'),
                   dict(realm='other.example'),
                   dict(nonce='different-nonce'),
                   dict(qop_list='auth'),
                   dict(qop_list='auth-int,auth'),
                   dict(server_pubkey=ref_encode_pt(ref_mul(3))),
                   dict(client_challenge=self.cc[:-1] + b'\xff'),
                   dict(client_challenge=bytes(24))):
            ok, reason = self._v_srv(**kw)
            self.assertFalse(ok, 'server tamper %r accepted' % kw)
            self.assertIsNotNone(reason)

    def test_uac_proof_all_field_tamper(self):
        self.assertTrue(self._v_uac()[0])
        for kw in (dict(algorithm='X25519-HMAC-SHA256'),
                   dict(username='bob'),
                   dict(username=''),            # absent != present
                   dict(realm='other.example'),
                   dict(nonce='x' * 20),
                   dict(nc='00000002'),
                   dict(cnonce='f' * 16),
                   dict(qop='auth'),
                   dict(method='REGISTER'),
                   dict(digest_uri='sip:other@example.net'),
                   dict(server_pubkey=ref_encode_pt(ref_mul(5))),
                   dict(client_pubkey=ref_encode_pt(ref_mul(6)))):
            ok, reason = self._v_uac(**kw)
            self.assertFalse(ok, 'uac tamper %r accepted' % kw)
            self.assertIsNotNone(reason)
        # body exactness (auth-int): one octet differs -> reject
        ok, reason = self._v_uac(body=self.body + b'\x00')
        self.assertFalse(ok, 'body+1 accepted')
        ok, reason = self._v_uac(body=b'')
        self.assertFalse(ok, 'empty body accepted for auth-int')

    def test_non_ascii_body_exact_octets(self):
        # non-ASCII exact octets: verify accepts the exact bytes and
        # rejects any other byte string with the same length
        rng = random.Random(42)
        cs = _rand_scalar(rng)
        A_c = R.derive_public_key(cs)
        body = 'v=0 \u00e9'.encode('utf-8') + b'\xff\xfe'
        resp = R.make_uac_proof(cs, ALG, 'u', REALM, NONCE, NC, CNONCE,
                                'auth-int', METHOD, URI, body, self.A_s)
        ok, reason = R.verify_uac_proof(resp, A_c, ALG, 'u', REALM, NONCE,
                                        NC, CNONCE, 'auth-int', METHOD, URI,
                                        body, self.A_s)
        self.assertTrue(ok, reason)
        ok, reason = R.verify_uac_proof(
            resp, A_c, ALG, 'u', REALM, NONCE, NC, CNONCE, 'auth-int',
            METHOD, URI, body[:-1] + bytes([body[-1] ^ 1]), self.A_s)
        self.assertFalse(ok, 'non-ASCII body flip accepted')

    def test_noncanonical_and_malformed_proof(self):
        raw = base64.urlsafe_b64decode(
            self.uac + '=' * (-len(self.uac) % 4))
        self.assertEqual(len(raw), 64)
        # non-canonical proof scalar (value >= L)
        bad = raw[:32] + le32(L)
        ok, reason = self._v_uac(response=R.encode_b64url(bad))
        self.assertFalse(ok, 'non-canonical scalar accepted')
        self.assertEqual(reason, 'proof verification failed')
        # non-canonical commitment (invalid Ristretto encoding from A.2)
        bad = bytes.fromhex(A2[0]) + raw[32:]
        ok, reason = self._v_uac(response=R.encode_b64url(bad))
        self.assertFalse(ok, 'invalid R encoding accepted')
        # wrong lengths / padded / bad alphabet
        for v in (self.uac[:-1], self.uac + 'A', self.uac + '=',
                  self.uac + '_='):
            ok, reason = self._v_uac(response=v)
            self.assertFalse(ok, 'malformed b64url %r accepted' % v)
        # oversized proof (65 octets)
        ok, reason = self._v_uac(response=R.encode_b64url(raw + b'\x01'))
        self.assertFalse(ok, '65-octet proof accepted')

    def test_identity_keys_rejected(self):
        ID = bytes(32)
        # identity client key
        ok, reason = self._v_uac(client_pubkey=ID)
        self.assertFalse(ok, 'identity client key accepted')
        # identity server key in server proof
        ok, reason = R.verify_server_proof(
            self.srv, ALG, METHOD, URI, REALM, NONCE, QOPL, ID, self.cc)
        self.assertFalse(ok, 'identity server key accepted')
        # zero / non-canonical private scalar provisioning
        for secret in (b'\x00' * 32, le32(L)):
            with self.assertRaises(R.R25519Error):
                R.make_uac_proof(secret, ALG, 'alice', REALM, NONCE, NC,
                                 CNONCE, 'auth', METHOD, URI, b'',
                                 self.A_s)
            with self.assertRaises(R.R25519Error):
                R.make_server_proof(secret, ALG, METHOD, URI, REALM, NONCE,
                                    QOPL, self.A_s, self.cc)
        # server key/secret mismatch at generation
        with self.assertRaises(R.R25519Error):
            R.make_server_proof(self.ss, ALG, METHOD, URI, REALM, NONCE,
                                QOPL, ref_encode_pt(ref_mul(11)), self.cc)

    def test_wrong_algorithm_claim_strategy(self):
        ok, reason = R.strategy().verify({
            'algorithm': 'X25519-HMAC-SHA256',
            'realm': REALM, 'username': 'alice', 'nonce': NONCE, 'nc': NC,
            'cnonce': CNONCE, 'qop': 'auth-int', 'response': self.uac,
            'client_pubkey': self.A_c, 'server_pubkey': self.A_s,
            'request_facts': {'method': METHOD, 'digest_uri': URI,
                              'body_octets': self.body}}, None, None)
        self.assertFalse(ok)
        self.assertEqual(reason, 'algorithm-mismatch')
        # response_gen also rejects a wrong-algorithm challenge
        with self.assertRaises(R.R25519Error):
            R.strategy().response_gen(
                {'realm': REALM, 'nonce': NONCE,
                 'algorithm': 'X25519-HKDF-SHA256', 'server_pubkey': self.A_s,
                 'qops': ('auth',)}, self.cs, METHOD, URI, 'auth', b'')

    def test_mistyped_string_fields_reject_cleanly(self):
        """A mistyped (non-str/bytes) transcript string field is a
        clean (False, reason) reject at BOTH verifiers and through
        strategy.verify — never an exception at the boundary."""
        # server proof: mistyped realm (int 42)
        ok, reason = self._v_srv(realm=42)
        self.assertFalse(ok, 'mistyped realm accepted (server proof)')
        self.assertIn('str or bytes', reason)
        # uac proof: mistyped realm and cnonce
        ok, reason = self._v_uac(realm=42)
        self.assertFalse(ok, 'mistyped realm accepted (uac proof)')
        self.assertIn('str or bytes', reason)
        ok, reason = self._v_uac(cnonce=7)
        self.assertFalse(ok, 'mistyped cnonce accepted (uac proof)')
        # through strategy.verify: mistyped request_facts field
        ok, reason = R.strategy().verify({
            'realm': REALM, 'username': 'alice', 'nonce': NONCE, 'nc': NC,
            'cnonce': CNONCE, 'qop': 'auth-int', 'response': self.uac,
            'client_pubkey': self.A_c, 'server_pubkey': self.A_s,
            'request_facts': {'method': 42, 'digest_uri': URI,
                              'body_octets': self.body}}, None, None)
        self.assertFalse(ok, 'mistyped request_facts accepted')
        self.assertIn('str or bytes', reason)

    def test_strategy_verify_missing_fields(self):
        """Every missing required Authorization field (and each
        request_facts sub-field) is a clean (False, reason) reject —
        never a KeyError."""
        full = {
            'realm': REALM, 'username': 'alice', 'nonce': NONCE, 'nc': NC,
            'cnonce': CNONCE, 'qop': 'auth-int', 'response': self.uac,
            'client_pubkey': self.A_c, 'server_pubkey': self.A_s,
            'request_facts': {'method': METHOD, 'digest_uri': URI,
                              'body_octets': self.body}}
        # sanity: the full dict verifies
        self.assertTrue(R.strategy().verify(full, None, None)[0])
        for key in ('response', 'client_pubkey', 'realm', 'nonce', 'nc',
                    'cnonce', 'qop', 'request_facts', 'server_pubkey'):
            auth = dict(full)
            del auth[key]
            ok, reason = R.strategy().verify(auth, None, None)
            self.assertFalse(ok, 'missing %r accepted' % key)
            self.assertIn(key, reason, reason)
        for fact in ('method', 'digest_uri', 'body_octets'):
            auth = dict(full)
            auth['request_facts'] = dict(full['request_facts'])
            del auth['request_facts'][fact]
            ok, reason = R.strategy().verify(auth, None, None)
            self.assertFalse(ok, 'missing request_facts.%r accepted' % fact)
            self.assertIn(fact, reason, reason)
        # non-dict authorization: clean reject, not AttributeError
        ok, reason = R.strategy().verify(None, None, None)
        self.assertFalse(ok)
        self.assertIn('dict', reason)

    def test_qop_list_and_challenge_length_rules(self):
        for good in ('auth', 'auth-int', 'auth,auth-int', 'auth-int,auth'):
            s = R.make_server_proof(self.ss, ALG, METHOD, URI, REALM, NONCE,
                                    good, self.A_s, self.cc)
            self.assertTrue(R.verify_server_proof(
                s, ALG, METHOD, URI, REALM, NONCE, good, self.A_s, self.cc)[0])
        for bad in ('auth,auth,auth', 'auth ', 'auth, x', 'p', '', 'AUTH'):
            with self.assertRaises(R.R25519Error):
                R.make_server_proof(self.ss, ALG, METHOD, URI, REALM, NONCE,
                                    bad, self.A_s, self.cc)
        for badlen in (15, 65):
            with self.assertRaises(R.R25519Error):
                R.make_server_proof(self.ss, ALG, METHOD, URI, REALM, NONCE,
                                    QOPL, self.A_s, bytes(badlen))
        # 16 and 64 are accepted
        for goodlen in (16, 64):
            s = R.make_server_proof(self.ss, ALG, METHOD, URI, REALM, NONCE,
                                    QOPL, self.A_s, bytes(goodlen))
            self.assertTrue(R.verify_server_proof(
                s, ALG, METHOD, URI, REALM, NONCE, QOPL, self.A_s,
                bytes(goodlen))[0])

    def test_nc_validation(self):
        for bad in ('0000001', '000000011', 'zz000001', '', '0000000g'):
            with self.assertRaises(R.R25519Error):
                R.make_uac_proof(self.cs, ALG, 'alice', REALM, NONCE, bad,
                                 CNONCE, 'auth', METHOD, URI, b'', self.A_s)
        # uppercase hex is accepted (digest nc form)
        r = R.make_uac_proof(self.cs, ALG, 'alice', REALM, NONCE, '0000000A',
                             CNONCE, 'auth', METHOD, URI, b'', self.A_s)
        ok, _ = R.verify_uac_proof(r, self.A_c, ALG, 'alice', REALM, NONCE,
                                   '0000000A', CNONCE, 'auth', METHOD, URI,
                                   b'', self.A_s)
        self.assertTrue(ok)


@skipUnlessRistretto
class TestRegistryContract(unittest.TestCase):
    """make_r25519_registry edges; default and HKDF/HMAC
    registries unchanged."""

    def test_fresh_registry(self):
        reg = R.make_r25519_registry()
        self.assertTrue(reg.frozen)
        self.assertTrue(reg.is_supported(ALG))
        self.assertEqual(reg.tokens(), (ALG,))
        st = reg.get(ALG)
        self.assertEqual(st.challenge_fields, ('server-pubkey',
                                               'server-response'))
        self.assertEqual(st.nonce_version, 1)

    def test_extensible_registry_preserves_entries(self):
        base = AuthStrategyRegistry()
        base.register(R.strategy())
        reg = R.make_r25519_registry(base)
        self.assertIs(reg, base)
        self.assertTrue(reg.frozen)
        self.assertTrue(reg.is_supported(ALG))

    def test_frozen_foreign_registry_replaced(self):
        # a frozen registry WITHOUT the token -> fresh frozen with token
        empty_frozen = AuthStrategyRegistry(frozen=True)
        reg3 = R.make_r25519_registry(empty_frozen)
        self.assertIsNot(reg3, empty_frozen)
        self.assertTrue(reg3.frozen)
        self.assertTrue(reg3.is_supported(ALG))
        # a frozen registry WITH the token -> returned as-is (frozen)
        withr = R.make_r25519_registry()
        reg4 = R.make_r25519_registry(withr)
        self.assertIs(reg4, withr)
        self.assertTrue(reg4.frozen)

    def test_default_registries_unchanged(self):
        d = default_registry()
        self.assertTrue(d.frozen)
        for t in (X25519_HKDF_SHA256, X25519_HMAC_SHA256, ALG):
            self.assertTrue(d.is_known(t))
            self.assertFalse(d.is_supported(t), 'M1 default must not '
                               'implement %s' % t)
        # accepted HKDF default registry: HKDF implemented, others absent
        hkdf = hkdf_registry()
        self.assertTrue(hkdf.frozen)
        self.assertTrue(hkdf.is_supported(X25519_HKDF_SHA256))
        self.assertFalse(hkdf.is_known(ALG))
        # accepted HMAC registry: HMAC implemented, R25519 absent
        hmacr = make_hmac_registry()
        self.assertTrue(hmacr.frozen)
        self.assertTrue(hmacr.is_supported(X25519_HMAC_SHA256))
        self.assertFalse(hmacr.is_known(ALG))
        # the two registries are independent
        self.assertIsNot(hkdf.get(X25519_HKDF_SHA256),
                         hmacr.get(X25519_HMAC_SHA256))

    def test_strategy_instances_independent(self):
        a = R.strategy()
        b = R.strategy()
        self.assertIsNot(a, b)
        # registry copy semantics: independent strategy objects
        reg = R.make_r25519_registry()
        reg2 = reg.copy()
        self.assertIsNot(reg.get(ALG), reg2.get(ALG))

    def test_protocol_texts_frozen(self):
        with self.assertRaises(AttributeError):
            R.T.srv_label = 'x'
        with self.assertRaises(AttributeError):
            del R.T.uac_label
        self.assertEqual(R.T.srv_label,
                         'SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-v1')
        self.assertEqual(R.T.uac_fields, (
            'algorithm', 'username', 'realm', 'nonce', 'nc', 'cnonce', 'qop',
            'method', 'digest-uri', 'body-hash', 'server-pubkey',
            'client-pubkey'))


if __name__ == '__main__':
    unittest.main()
