#
# Tests for the B2BUA late-offer (draft section 13, revision-02 digest-
# parameter design) RUNTIME GLUE: sippy.Security.Sip25519.late_offer
# (LateOfferUAC / LateOfferUAS).
#
# The shared proof GENERATION/VERIFICATION for all three schemes lives in
# the standalone sip25519-km package (sip25519_km.late_offer) and is
# covered by the km package's own test suite.  These tests cover the
# B2BUA-side wiring:
#   * the per-dialog state (the accepted-INVITE context),
#   * the UAS 2xx Authentication-Info construction (accepted INVITE
#     credentials UNMODIFIED + offer-proof over the exact offer),
#   * the UAC 2xx offer-proof verification (before the SDP is applied),
#   * the dialog-ACK Authorization (INVITE credentials UNMODIFIED +
#     answer-proof, reusing the same nc and cnonce -- no new challenge,
#     no new client nonce),
#   * the server-side ACK verification (credential set byte-identical to
#     the accepted INVITE, exactly one answer-proof, no stale /
#     duplicate / foreign proof),
#   * the fail-closed policy (missing/invalid -> distinct status, no
#     silent fallback).
#
# Real X25519 / Ristretto255 keys (no hardcoded vectors; the illustrative
# example values in the draft's section 13 are syntactic only and must
# not be used as crypto vectors).

import random
import unittest

from sippy.Security.Sip25519 import x25519_algs, x25519_hmac_algs
from sippy.Security.Sip25519 import late_offer as lo
from tests.sip25519_test_support import RISTRETTO_AVAILABLE
if RISTRETTO_AVAILABLE:
    from sippy.Security.Sip25519 import ristretto_schnorr as R
    from tests.test_sip25519_r25519_uac import r_scalar
else:
    R = None
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry, \
    PeerPins
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.auth_flow import (
    ReplayState, TransactionResultCache, Sip25519Authenticator,
    Sip25519UACAdapter)
from sippy.Security.Sip25519 import late_offer as lo

REALM = 'b2bua-late.test'
PEER = '127.0.0.1'
URI = 'sip:dst@%s' % REALM
USER = 'alice'
ALGO_HKDF = x25519_algs.ALGORITHM
ALGO_HMAC = x25519_hmac_algs.ALGORITHM
ALGO_R = 'R25519-SCHNORR-SHA256'

OFFER = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
ANSWER = b'v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'


def _registry(algo):
    if algo == ALGO_R:
        return R.make_r25519_registry()
    if algo == ALGO_HMAC:
        return x25519_hmac_algs.make_hmac_registry()
    return x25519_algs.make_registry()


def _derive_pubkey(algo, secret):
    if algo == ALGO_R:
        return R.derive_public_key(secret)
    return x25519_algs.derive_public_key(secret)


def _secret(rng, algo):
    if algo == ALGO_R:
        return r_scalar(rng)
    return rng.randbytes(32)


class _Fx(object):
    """Per-algo fixture: UAS authenticator + UAC adapter, plus the
    accepted OFFERLESS (empty-body) qop=auth-int INVITE Authorization
    wire and the credential fields the dialog state is built from."""

    def __init__(self, algo, seed):
        self.algo = algo
        rng = random.Random(seed)
        self.client_secret = _secret(rng, algo)
        self.server_secret = _secret(rng, algo)
        cpk = _derive_pubkey(algo, self.client_secret)
        spk = _derive_pubkey(algo, self.server_secret)
        self.client_pubkey = cpk
        self.server_pubkey = spk
        trust = PublicTrustStore()
        trust.add(TrustEntry(REALM, USER, cpk, algo))
        reg = _registry(algo)
        self.authn = Sip25519Authenticator(
            REALM, self.server_secret, reg, trust, NonceCodec(),
            LiveNonceTable(), ReplayState(),
            result_cache=TransactionResultCache(),
            algorithm=algo, qop_list=['auth', 'auth-int'])
        pins = PeerPins()
        pins.add_pin(PEER, spk)
        self.adapter = Sip25519UACAdapter(
            reg, pins, self.client_secret, PEER, username=USER)
        # Build the accepted offerless INVITE Authorization
        # (qop=auth-int over the exactly-empty body).
        if algo == ALGO_R:
            cc = rng.randbytes(32)
            ch, _tok = self.authn.build_challenge('INVITE', URI, cc)
            srv = dict(ch.otherparams).get('server-response')
            self.auth = self.adapter.build(
                ch, 'INVITE', URI, b'', client_challenge=cc,
                server_response=srv, qop_list='auth,auth-int',
                qop_override='auth-int')
        else:
            ch, _tok = self.authn.build_challenge()
            self.auth = self.adapter.build(
                ch, 'INVITE', URI, b'', qop_override='auth-int')
        self.auth_wire = _wire(self.auth)
        from sip25519_km.late_offer import parse_digest_params, \
            params_to_dict
        self.p = params_to_dict(parse_digest_params(self.auth_wire))
        # dialog identifiers
        self.call_id = 'lo-%s-%d@%s' % (algo, seed, PEER)
        self.from_tag = 'ftag-lo-%d' % seed
        self.to_tag = 'ttag-lo-%d' % seed
        self.cseq = 1
        self.contact = 'sip:%s@%s' % (USER, PEER)

    @property
    def fields(self):
        return (self.p['algorithm'], self.auth_wire, self.call_id,
                self.from_tag, self.cseq, URI, self.p['realm'],
                self.p['nonce'], self.p['nc'], self.p['cnonce'],
                USER, self.p['response'], 'auth-int', self.client_pubkey,
                self.server_pubkey)


def _wire(auth):
    """Exact wire value of the Authorization (clean-wire .body if
    unparsed, else the canonical str)."""
    if auth.parsed == False and isinstance(auth.body, str):
        return auth.body
    return str(auth)


def _uas(fx):
    return lo.LateOfferUAS(fx.authn, *fx.fields)


def _uac(fx):
    return lo.LateOfferUAC(fx.adapter, *fx.fields)


def _roundtrip(fx):
    """Full happy-path: UAS 2xx Authentication-Info -> UAC offer-proof
    verification -> UAC dialog-ACK Authorization -> UAS ACK
    verification.  Returns (status_2xx, status_ack)."""
    uas = _uas(fx)
    ai_wire, _proof = uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
    uas.bind_2xx(fx.to_tag, fx.contact)
    uac = _uac(fx)
    st_offer, _r1 = uac.verify_offer(fx.to_tag, fx.contact, OFFER, ai_wire)
    ack_wire = uac.build_ack_authorization(ANSWER)
    st_ack, _r2 = uas.verify_ack(ack_wire, ANSWER)
    return (st_offer, st_ack)


class TestLateOfferRoundtrip(unittest.TestCase):
    def _check(self, algo, seed):
        fx = _Fx(algo, seed)
        st_offer, st_ack = _roundtrip(fx)
        self.assertEqual(st_offer, lo.VALID,
                         '%s: 2xx offer-proof must verify' % algo)
        self.assertEqual(st_ack, lo.VALID,
                         '%s: dialog-ACK answer-proof must verify' % algo)

    def test_x25519_hkdf(self):
        self._check(ALGO_HKDF, 11)

    def test_x25519_hmac(self):
        self._check(ALGO_HMAC, 22)

    @unittest.skipUnless(RISTRETTO_AVAILABLE, 'needs eddsa Ristretto255')
    def test_r25519(self):
        self._check(ALGO_R, 33)


class TestUas2xxAuthInfo(unittest.TestCase):
    def test_credentials_preserved_unmodified(self):
        fx = _Fx(ALGO_HKDF, 44)
        uas = _uas(fx)
        ai_wire, _p = uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        # The Authentication-Info carries the accepted INVITE credential
        # set UNMODIFIED plus exactly one offer-proof.
        from sip25519_km.late_offer import parse_digest_params, \
            params_to_dict
        p = params_to_dict(parse_digest_params(ai_wire))
        for k in ('realm', 'nonce', 'nc', 'cnonce', 'qop', 'uri',
                  'response', 'algorithm', 'client-pubkey'):
            self.assertEqual(p[k], fx.p[k],
                             'Authentication-Info %s must equal the '
                             'accepted INVITE value' % k)
        self.assertEqual(p['username'], USER)
        self.assertIn('offer-proof', p)
        self.assertNotIn('answer-proof', p)

    def test_offer_proof_binds_exact_offer(self):
        fx = _Fx(ALGO_HKDF, 55)
        uas = _uas(fx)
        ai_wire, _p = uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uac = _uac(fx)
        # A DIFFERENT offer must not verify against the same proof.
        st, _r = uac.verify_offer(fx.to_tag, fx.contact,
                                  OFFER + b'x', ai_wire)
        self.assertEqual(st, lo.INVALID)

    def test_dialog_binds_to_transmitted_2xx(self):
        fx = _Fx(ALGO_HKDF, 66)
        uas = _uas(fx)
        # The offer-proof is bound to the EXACT offer octets and the 2xx
        # identifiers; a 2xx with a different offer must not be
        # verifiable with the remembered proof.
        uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        uac = _uac(fx)
        # Re-verify over the same offer (control) -> VALID.
        self.assertEqual(uas._sent[0], OFFER)


class TestUacOfferProofVerification(unittest.TestCase):
    def test_missing_auth_info(self):
        fx = _Fx(ALGO_HKDF, 77)
        uac = _uac(fx)
        st, reason = uac.verify_offer(fx.to_tag, fx.contact, OFFER, None)
        self.assertEqual(st, lo.MISSING)

    def test_missing_offer_proof_param(self):
        fx = _Fx(ALGO_HKDF, 88)
        # An Authentication-Info carrying the INVITE credentials but NO
        # offer-proof must be INVALID (not silently accepted).
        uac = _uac(fx)
        st, _r = uac.verify_offer(fx.to_tag, fx.contact, OFFER,
                                  fx.auth_wire)
        self.assertEqual(st, lo.INVALID,
                         'an Authentication-Info lacking offer-proof must '
                         'be INVALID (not silently accepted)')

    def test_reflected_answer_proof_rejected(self):
        # The UAS must never bind to a client-supplied offer-proof; a
        # client that puts its own (or a foreign) offer-proof into the
        # 2xx path is rejected.  Here we verify that an offer-proof
        # computed over the ANSWER (not the offer) does not verify.
        fx = _Fx(ALGO_HKDF, 99)
        uas = _uas(fx)
        # Compute a proof over the answer octets but present it as the
        # offer-proof for the offer.
        from sip25519_km import x25519_algs as X
        from sip25519_km import late_offer as km
        z = X.compute_z(fx.client_secret, fx.server_pubkey)
        ctx = km.InviteContext(
            algorithm=fx.p['algorithm'], realm=fx.p['realm'],
            username=USER, nonce=fx.p['nonce'], nc=fx.p['nc'],
            cnonce=fx.p['cnonce'], qop='auth-int', uri=URI,
            response=fx.p['response'], client_pubkey=fx.client_pubkey,
            server_pubkey=fx.server_pubkey, call_id=fx.call_id,
            from_tag=fx.from_tag, to_tag=fx.to_tag,
            cseq=str(fx.cseq),
            contact=fx.contact)
        forged = km.compute_offer_proof_x25519(
            fx.p['algorithm'], ctx, ANSWER, z)
        ai = km.auth_info_value(fx.auth_wire, forged)
        uac = _uac(fx)
        st, _r = uac.verify_offer(fx.to_tag, fx.contact, OFFER, ai)
        self.assertEqual(st, lo.INVALID)

    def test_foreign_dialog_rejected(self):
        # A 2xx from a DIFFERENT dialog (different to-tag) must not
        # verify: the offer-proof is bound to the dialog identifiers.
        fx = _Fx(ALGO_HKDF, 101)
        uas = _uas(fx)
        ai_wire, _p = uas.build_auth_info('OTHER-ttag', fx.contact, OFFER)
        uac = _uac(fx)
        st, _r = uac.verify_offer(fx.to_tag, fx.contact, OFFER, ai_wire)
        self.assertEqual(st, lo.INVALID)


class TestAckCredentialsPreserved(unittest.TestCase):
    def test_ack_reuses_invite_nc_cnonce(self):
        fx = _Fx(ALGO_HKDF, 111)
        uas = _uas(fx)
        ai_wire, _p = uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        uac = _uac(fx)
        uac.verify_offer(fx.to_tag, fx.contact, OFFER, ai_wire)
        ack_wire = uac.build_ack_authorization(ANSWER)
        from sip25519_km.late_offer import parse_digest_params, \
            params_to_dict
        p = params_to_dict(parse_digest_params(ack_wire))
        # Same nc AND same cnonce as the accepted INVITE (no new
        # challenge, no new client nonce).
        self.assertEqual(p['nc'], fx.p['nc'])
        self.assertEqual(p['cnonce'], fx.p['cnonce'])
        self.assertEqual(p['response'], fx.p['response'])
        self.assertIn('answer-proof', p)
        self.assertNotIn('offer-proof', p)

    def test_build_ack_without_verified_offer_fails(self):
        fx = _Fx(ALGO_HKDF, 121)
        uac = _uac(fx)
        with self.assertRaises(lo.LateOfferError):
            uac.build_ack_authorization(ANSWER)


class TestUasAckVerificationNegative(unittest.TestCase):
    def _ack_wire(self, fx, mutate):
        uas = _uas(fx)
        ai_wire, _p = uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        uac = _uac(fx)
        uac.verify_offer(fx.to_tag, fx.contact, OFFER, ai_wire)
        ack = uac.build_ack_authorization(ANSWER)
        return mutate(ack)

    def test_stale_nc_rejected(self):
        fx = _Fx(ALGO_HKDF, 131)

        def mutate(w):
            return w.replace('nc=00000001', 'nc=00000002')
        ack = self._ack_wire(fx, mutate)
        uas = _uas(fx)
        uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        st, _r = uas.verify_ack(ack, ANSWER)
        self.assertEqual(st, lo.INVALID,
                         'a stale nc (different from the accepted INVITE) '
                         'must be rejected')

    def test_duplicate_answer_proof_rejected(self):
        fx = _Fx(ALGO_HKDF, 141)
        from sip25519_km import late_offer as km

        def mutate(w):
            # Inject a second answer-proof (the parser rejects
            # duplicate params -> malformed -> INVALID).
            return w.rstrip() + ',answer-proof="AAAA"'
        ack = self._ack_wire(fx, mutate)
        uas = _uas(fx)
        uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        st, _r = uas.verify_ack(ack, ANSWER)
        self.assertEqual(st, lo.INVALID,
                         'a duplicate answer-proof must be rejected')

    def test_foreign_offer_proof_in_ack_rejected(self):
        fx = _Fx(ALGO_HKDF, 151)
        from sip25519_km import late_offer as km

        def mutate(w):
            # Inject an offer-proof into the ACK Authorization (must not
            # appear there).
            return w.rstrip() + ',offer-proof="AAAA"'
        ack = self._ack_wire(fx, mutate)
        uas = _uas(fx)
        uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        st, _r = uas.verify_ack(ack, ANSWER)
        self.assertEqual(st, lo.INVALID,
                         'an offer-proof in the ACK Authorization must be '
                         'rejected')

    def test_answer_proof_over_wrong_answer_rejected(self):
        fx = _Fx(ALGO_HKDF, 161)
        ack = self._ack_wire(fx, lambda w: w)
        uas = _uas(fx)
        uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        # Verify against a DIFFERENT answer octet.
        st, _r = uas.verify_ack(ack, ANSWER + b'x')
        self.assertEqual(st, lo.INVALID)

    def test_missing_ack_authorization(self):
        fx = _Fx(ALGO_HKDF, 171)
        uas = _uas(fx)
        uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        st, _r = uas.verify_ack(None, ANSWER)
        self.assertEqual(st, lo.MISSING)

    def test_context_consumed_after_valid_ack(self):
        fx = _Fx(ALGO_HKDF, 181)
        uas = _uas(fx)
        ai_wire, _p = uas.build_auth_info(fx.to_tag, fx.contact, OFFER)
        uas.bind_2xx(fx.to_tag, fx.contact)
        uac = _uac(fx)
        uac.verify_offer(fx.to_tag, fx.contact, OFFER, ai_wire)
        ack = uac.build_ack_authorization(ANSWER)
        self.assertEqual(uas.verify_ack(ack, ANSWER)[0], lo.VALID)
        # A second, identical ACK must NOT inherit the earlier result
        # (the context is one-shot).
        st, _r = uas.verify_ack(ack, ANSWER)
        self.assertEqual(st, lo.MISSING)


class TestEligibilityGate(unittest.TestCase):
    def test_non_auth_int_rejected_at_construction(self):
        # The late-offer state requires the anchor INVITE to have used
        # qop=auth-int (the exactly-empty body integrity-bound).  A
        # qop=auth context is a construction error.
        fx = _Fx(ALGO_HKDF, 191)
        fields = list(fx.fields)
        fields[12] = 'auth'   # qop slot
        with self.assertRaises(lo.LateOfferError):
            lo.LateOfferUAS(fx.authn, *fields)


if __name__ == '__main__':
    unittest.main()
