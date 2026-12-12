#
# Sip25519 late offer (draft section 13, revision-02 digest-parameter
# design) -- B2BUA runtime glue.
#
# The SHARED proof generation/verification for all three schemes lives in
# the standalone sip25519-km package (sip25519_km.late_offer).  This
# module wraps it for the sippy SIP runtimes:
#
#   UAC side (LateOfferUAC):  remembers the accepted-INVITE context of an
#         offerless (qop=auth-int over the exactly-empty body) sip25519
#         INVITE, verifies the 2xx Authentication-Info offer-proof BEFORE
#         the SDP is applied (distinct missing/invalid statuses), and
#         builds the dialog-ACK Authorization that PRESERVES THE INVITE
#         CREDENTIALS UNMODIFIED (the same nc and the same cnonce are
#         reused -- no new challenge, no new client nonce) plus the
#         answer-proof parameter.
#
#   UAS side (LateOfferUAS):  remembers the accepted offerless INVITE
#         context, builds the 2xx Authentication-Info (accepted INVITE
#         credentials unmodified + offer-proof over the exact offer
#         octets), and verifies the dialog-ACK Authorization (credential
#         set byte-identical to the accepted INVITE, exactly one
#         answer-proof, no stale/duplicate/foreign proof) with the
#         answer-proof verified over the UAS's own transmitted
#         offer-proof, its exact offer, and the exact received answer.
#
# Policy (fail closed, no silent fallback): a REQUIRED-policy UAC ACKs the
# 2xx, rejects the media (no SDP applied), then BYE; a UAS that sees a
# missing/invalid answer proof discards the answer, NEVER responds to the
# ACK, and BYE.  A UAS that does not support the extension simply never
# attaches the parameters (baseline RFC 3261 late offer).
#

from sip25519_km import late_offer as _km_lo
from sip25519_km import x25519_algs as _x25519
from sip25519_km.late_offer import (
    INVALID, MISSING, VALID,
    OFFER_PROOF_PARAM, ANSWER_PROOF_PARAM,
    CREDENTIAL_PARAMS, EXT_CREDENTIAL_PARAMS,
    parse_digest_params, params_to_dict, append_proof_param,
    auth_info_value, LateOfferError,
)

__all__ = ('LateOfferUAC', 'LateOfferUAS', 'LateOfferError', 'VALID',
           'MISSING', 'INVALID')

_X25519_ALGOS = (_x25519.ALGORITHM, 'X25519-HMAC-SHA256')


def _digest_value(header):
    """The exact wire value of a Digest header body (a sippy header
    object or a raw string).  The raw received wire (``.body``) is used
    when available so copies are byte-identical to the wire."""
    if header is None:
        return None
    if isinstance(header, str):
        return header
    body = getattr(header, 'body', None)
    if isinstance(body, str) and body:
        return body
    return str(header)


class _LateOfferState(object):
    """Shared shape for the UAC/UAS per-dialog late-offer state."""

    def __init__(self, algorithm, auth_wire, call_id, from_tag, cseq,
                 uri, realm, nonce, nc, cnonce, username, response,
                 qop, client_pubkey, server_pubkey):
        if qop != 'auth-int':
            raise LateOfferError(
                'late offer requires the anchor INVITE to use qop=auth-int '
                '(got %r)' % (qop,))
        self.algorithm = algorithm
        # The EXACT INVITE Authorization wire value (byte-identical copy
        # source for the 2xx Authentication-Info and the ACK
        # Authorization).
        self.auth_wire = auth_wire
        self.params = params_to_dict(parse_digest_params(auth_wire))
        self.call_id = call_id
        self.from_tag = from_tag
        self.cseq = cseq
        self.uri = uri
        self.realm = realm
        self.nonce = nonce
        self.nc = nc
        self.cnonce = cnonce
        self.username = username if (isinstance(username, str) and username) else ''
        self.response = response
        self.qop = qop
        self.client_pubkey = bytes(client_pubkey)
        self.server_pubkey = bytes(server_pubkey)
        # Set by verify/compute steps (offer octets, the transmitted
        # offer-proof, to-tag, contact).
        self.pending = None
        # The exact INVITE credential set (for unmodified-copy checks).
        self._cred = {}
        for p in CREDENTIAL_PARAMS + EXT_CREDENTIAL_PARAMS:
            if p == 'username':
                continue
            if p not in self.params:
                raise LateOfferError(
                    'accepted INVITE Authorization is missing %s' % p)
            self._cred[p] = self.params[p]
        if 'username' in self.params:
            if not self.params['username']:
                raise LateOfferError(
                    'accepted INVITE Authorization has an empty username')
            self._cred['username'] = self.params['username']

    def _check_creds_unmodified(self, other, allow_param, extra_allowed=()):
        """The other Digest value must carry the accepted INVITE credential
        set UNMODIFIED (byte-identical) plus exactly one ``allow_param``
        and no unexpected parameters.  Returns (ok, reason)."""
        for p, v in self._cred.items():
            if p not in other:
                return (False, 'credential %s absent' % p)
            if other[p] != v:
                return (False, 'credential %s differs from the accepted '
                        'INVITE (stale or modified)' % p)
        # username: present on one side only is a drift; present on both
        # is covered by _cred.
        if ('username' in self._cred) != ('username' in other):
            return (False, 'username presence mismatch')
        if allow_param not in other:
            return (False, '%s absent' % allow_param)
        allowed = set(self._cred) | {allow_param} | set(extra_allowed)
        extra = set(other) - allowed
        if extra:
            return (False, 'unexpected parameter(s): %s'
                    % ','.join(sorted(extra)))
        return (True, None)

    def _context(self, to_tag, contact):
        # cseq is stored as the CSeq number (int) for transaction
        # matching; the transcript (and InviteContext) wants the CSeq
        # NUMBER as its canonical decimal string form.
        return _km_lo.InviteContext(
            algorithm=self.algorithm, realm=self.realm,
            username=self.username, nonce=self.nonce, nc=self.nc,
            cnonce=self.cnonce, qop=self.qop, uri=self.uri,
            response=self.response, client_pubkey=self.client_pubkey,
            server_pubkey=self.server_pubkey, call_id=self.call_id,
            from_tag=self.from_tag, to_tag=to_tag,
            cseq=str(self.cseq), contact=contact)


class LateOfferUAC(_LateOfferState):
    """UAC per-leg state for one offerless authenticated INVITE.

    ``adapter`` is the sippy Security.Sip25519.auth_flow.Sip25519UACAdapter
    (holds the client secret; the proof key material never leaves it).
    """

    def __init__(self, adapter, algorithm, auth_wire, call_id, from_tag,
                 cseq, uri, realm, nonce, nc, cnonce, username, response,
                 qop, client_pubkey, server_pubkey):
        _LateOfferState.__init__(
            self, algorithm, auth_wire, call_id, from_tag, cseq, uri,
            realm, nonce, nc, cnonce, username, response, qop,
            client_pubkey, server_pubkey)
        self.adapter = adapter
        self._verified = None   # (offer_octets, offer_proof_wire, to_tag, contact)

    def verify_offer(self, to_tag, contact, offer_octets, auth_info_wire):
        """Verify the 2xx offer-proof BEFORE the SDP is applied.

        Returns (VALID|MISSING|INVALID, reason).  On VALID, the verified
        offer octets, the transmitted offer-proof value, and the dialog
        identifiers are remembered for the ACK answer-proof (the client
        binds to the EXACT offer and proof it received)."""
        if auth_info_wire is None or auth_info_wire == '':
            self._verified = None
            return (MISSING, '2xx carries no Authentication-Info')
        try:
            other = params_to_dict(parse_digest_params(auth_info_wire))
        except LateOfferError as e:
            return (INVALID, 'malformed Authentication-Info: %s' % e)
        ok, reason = self._check_creds_unmodified(other, OFFER_PROOF_PARAM)
        if not ok:
            return (INVALID, reason)
        proof = other[OFFER_PROOF_PARAM]
        try:
            status, reason = self.adapter.late_offer_verify_offer(
                self._context(to_tag, contact), offer_octets, proof)
        except LateOfferError as e:
            return (INVALID, str(e))
        if status == VALID:
            self._verified = (bytes(offer_octets), proof, to_tag, contact)
        else:
            self._verified = None
        return (status, reason)

    def build_ack_authorization(self, answer_octets):
        """Build the dialog-ACK Authorization value: the accepted INVITE
        Authorization UNMODIFIED plus answer-proof (computed over the
        verified offer/proof and the exact answer octets).  Raises
        LateOfferError when no offer was verified (callers fail closed)."""
        if self._verified is None:
            raise LateOfferError(
                'no verified offer for this dialog (no answer-proof may '
                'be built)')
        offer_octets, offer_proof_wire, to_tag, contact = self._verified
        proof = self.adapter.late_offer_answer_proof(
            self._context(to_tag, contact), offer_octets, offer_proof_wire,
            answer_octets)
        return append_proof_param(self.auth_wire, ANSWER_PROOF_PARAM, proof)


class LateOfferUAS(_LateOfferState):
    """UAS per-dialog state for one accepted offerless authenticated
    INVITE (one authenticator/server key)."""

    def __init__(self, authenticator, algorithm, auth_wire, call_id,
                 from_tag, cseq, uri, realm, nonce, nc, cnonce, username,
                 response, qop, client_pubkey, server_pubkey):
        _LateOfferState.__init__(
            self, algorithm, auth_wire, call_id, from_tag, cseq, uri,
            realm, nonce, nc, cnonce, username, response, qop,
            client_pubkey, server_pubkey)
        self.authenticator = authenticator
        self._sent = None      # (offer_octets, offer_proof_wire)
        self._to_tag = None
        self._contact = None

    def build_auth_info(self, to_tag, contact, offer_octets):
        """Build the 2xx Authentication-Info value (accepted INVITE
        credentials unmodified + offer-proof over the exact offer
        octets).  Returns (auth_info_wire, offer_proof_wire); the
        offer-proof value is remembered for the ACK verification (the
        server binds to its OWN transmitted proof, not a client-supplied
        one).  Raises LateOfferError on configuration failure (fail
        closed: the caller must then send no Authentication-Info and
        treat the dialog as baseline)."""
        ctx = self._context(to_tag, contact)
        proof = self._server_offer_proof(ctx, offer_octets)
        self._sent = (bytes(offer_octets), proof)
        return (auth_info_value(self.auth_wire, proof), proof)

    def _server_offer_proof(self, ctx, offer_octets):
        if ctx.algorithm in _X25519_ALGOS:
            # Z = X25519(server_priv, client_pub) -- the SAME shared
            # secret the client derives as X25519(client_priv,
            # server_pub).  (Deriving against the server's OWN pubkey
            # would be a self-product, never the shared secret.)
            z = _x25519.compute_z(self.authenticator.server_secret,
                                  ctx.client_pubkey)
            return _km_lo.compute_offer_proof_x25519(
                ctx.algorithm, ctx, offer_octets, z)
        return _km_lo.compute_offer_proof_r25519(ctx, offer_octets,
                                                  self.authenticator.server_secret)

    def verify_ack(self, ack_auth_wire, answer_octets):
        """Verify the dialog ACK (server side).  Returns
        (VALID|MISSING|INVALID, reason).  On VALID the state is consumed
        (a second, different ACK must not inherit the earlier result)."""
        if self._sent is None:
            return (MISSING, 'no late-offer context for this dialog')
        if ack_auth_wire is None or ack_auth_wire == '':
            return (MISSING, 'ACK carries no Authorization')
        try:
            other = params_to_dict(parse_digest_params(ack_auth_wire))
        except LateOfferError as e:
            return (INVALID, 'malformed Authorization: %s' % e)
        ok, reason = self._check_creds_unmodified(other, ANSWER_PROOF_PARAM)
        if not ok:
            return (INVALID, reason)
        if OFFER_PROOF_PARAM in other:
            return (INVALID, 'offer-proof must not appear in the ACK '
                    'Authorization')
        offer_octets, offer_proof_wire = self._sent
        # The dialog identifiers were fixed when the 2xx was sent (the
        # 2xx To tag and Contact); build_auth_info's caller binds them
        # via bind_2xx.
        to_tag = getattr(self, '_to_tag', None)
        contact = getattr(self, '_contact', None)
        if to_tag is None or contact is None:
            return (INVALID, 'late-offer context is not bound to a 2xx')
        ctx = self._context(to_tag, contact)
        try:
            status, reason = self._server_verify_answer(
                ctx, offer_octets, offer_proof_wire, answer_octets,
                other[ANSWER_PROOF_PARAM])
        except LateOfferError as e:
            return (INVALID, str(e))
        if status == VALID:
            self._sent = None
        return (status, reason)

    def _server_verify_answer(self, ctx, offer_octets, offer_proof_wire,
                              answer_octets, proof_wire):
        if ctx.algorithm in _X25519_ALGOS:
            # Z = X25519(server_priv, client_pub) (same shared secret as
            # the client's X25519(client_priv, server_pub)).
            z = _x25519.compute_z(self.authenticator.server_secret,
                                  ctx.client_pubkey)
            return _km_lo.verify_answer_proof_x25519(
                ctx.algorithm, ctx, offer_octets, offer_proof_wire,
                answer_octets, proof_wire, z)
        return _km_lo.verify_answer_proof_r25519(
            ctx, offer_octets, offer_proof_wire, answer_octets, proof_wire)

    def bind_2xx(self, to_tag, contact):
        """Remember the 2xx identifiers (called together with
        build_auth_info)."""
        self._to_tag = to_tag
        self._contact = contact

    def has_pending(self):
        """True when this dialog's 2xx carried an offer-proof (the
        dialog-ACK is then required to carry the matching
        Authorization + answer-proof)."""
        return self._sent is not None

    def release(self):
        """Expire/terminate: drop the pending context (no stale
        cross-dialog state)."""
        self._sent = None
        self._to_tag = None
        self._contact = None
