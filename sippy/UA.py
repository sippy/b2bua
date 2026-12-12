# Copyright (c) 2003-2005 Maxim Sobolev. All rights reserved.
# Copyright (c) 2006-2014 Sippy Software, Inc. All rights reserved.
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
# list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
# this list of conditions and the following disclaimer in the documentation and/or
# other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
# ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
# (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
# ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
# SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

from secrets import token_hex

from sippy.SipHeader import SipHeader
from sippy.SipAddress import SipAddress
from sippy.SipRoute import SipRoute
from sippy.UasStateIdle import UasStateIdle
from sippy.UacStateIdle import UacStateIdle
from sippy.SipRequest import SipRequest
from sippy.SipContentType import SipContentType
from sippy.SipMaxForwards import SipMaxForwards
from sippy.CCEvents import CCEventTry, CCEventFail, CCEventDisconnect, CCEventInfo
from sippy.MsgBody import MsgBody
from sippy.SdpBody import SdpBody
from sippy.Time.MonoTime import MonoTime
from sippy.Time.Timeout import TimeoutAbsMono
from sippy.Exceptions.SdpParseError import SdpHandlingErrors
from sippy.SipConf import SipConf

class UA(object):
    global_config = None
    state = None
    state_hst = ''
    event_cb = None
    uasReq = None
    uacResp = None
    username = None
    password = None
    auth_enalgs = None
    equeue = None
    dId = None
    credit_time = None
    credit_times = None
    credit_timer = None
    conn_cbs = None
    disc_cbs = None
    fail_cbs = None
    ring_cbs = None
    dead_cbs = None
    rCSeq = None
    lTag = None
    lUri = None
    rUri = None
    cId = None
    lCSeq = None
    lContact = None
    rAddr = None
    rAddr0 = None
    routes = None
    rTarget = None
    uasResp = None
    lSDP = None
    rSDP = None
    kaInterval = 0
    branch = None
    early_methods = {'ACK', 'PRACK', 'CANCEL', 'INVITE'}
    reqs = None
    extra_headers = None
    useRefer = True
    expire_time = None
    expire_timer = None
    expire_starts_on_setup = True
    _ex_mtime = None
    no_progress_time = None
    no_progress_timer = None
    _np_mtime = None
    no_reply_time = None
    no_reply_timer = None
    on_local_sdp_change = None
    on_remote_sdp_change = None
    last_scode = 100
    setup_ts = None
    p100_ts = None
    p1xx_ts = None
    connect_ts = None
    disconnect_ts = None
    local_ua = None
    remote_ua = None
    elast_seq = None
    origin = None
    source_address = None
    outbound_proxy = None
    pass_auth = False
    # Sip25519 UAC credential adapter (Sip25519UACAdapter) or None.
    # When set, the route REQUIRES sip25519: X25519-HKDF-SHA256 challenges
    # are answered with the adapter, and an untrusted server key ABORTS
    # (never downgrades to classic Digest).
    sip25519_uac = None
    # Late offer (draft section 13, revision-02): UAC-side opt-in.
    # When True, an OFFERLESS sip25519 INVITE forces qop=auth-int over
    # the exactly-empty body (eligibility), remembers the authenticated
    # context, verifies the 2xx Authentication-Info offer-proof BEFORE
    # the SDP is applied, and answers the dialog ACK with the INVITE
    # credentials UNMODIFIED (the same nc and the same cnonce are
    # reused -- no new challenge, no new client nonce) plus the
    # answer-proof.  Fail closed (no silent fallback): a missing or
    # invalid proof -> ACK the 2xx (no media), reject the media, BYE;
    # never a new challenge and never a response to the ACK.
    late_offer = False
    # UAS-side per-dialog late-offer state
    # (sippy.Security.Sip25519.late_offer.LateOfferUAS) or None; set by
    # the application (the B2BUA route) after accepting an eligible
    # offerless authenticated INVITE.  When set, the 2xx that carries
    # the SDP late offer gets an Authentication-Info (accepted INVITE
    # credentials unmodified + offer-proof) and the dialog ACK is
    # verified (credentials byte-identical + exactly one answer-proof).
    late_offer_uas = None
    # bounded per-call authentication attempts (replaces the blanket
    # countHFs veto); classic keeps its existing one-retry behaviour.
    MAX_AUTH_RETRIES = 3
    # R25519 (E4) bounded total NEW transactions per call
    # leg.  Deliberately raised from 3 to R25519_MAX_TX (6): a full
    # proxy(407)+server(401) flow needs prechallenge + proxy full +
    # server challenge + server full, and a bounded fresh-E4 recovery
    # adds one more.  The proof gate is NOT relaxed; the bound is
    # explicit and finite (no unlimited challenge cycling).
    from sippy.Security.Sip25519.auth_flow import R25519_MAX_TX as \
        MAX_R25519_TX
    pending_tr = None
    tr = None
    late_media = False
    godead_timeout = 32.0
    compact_sip = False
    uas_lossemul = 0

    if 'UasStateTrying' not in globals(): from sippy.UasStateTrying import UasStateTrying
    if 'UacStateTrying' not in globals(): from sippy.UacStateTrying import UacStateTrying
    if 'UacStateRinging' not in globals(): from sippy.UacStateRinging import UacStateRinging
    if 'UasStateRinging' not in globals(): from sippy.UasStateRinging import UasStateRinging
    if 'UasStatePreConnect' not in globals(): from sippy.UasStatePreConnect import UasStatePreConnect
    if 'UasStatePreConnectNoWait' not in globals(): from sippy.UasStatePreConnectNoWait import UasStatePreConnectNoWait
    if 'UaStateFailed' not in globals(): from sippy.UaStateFailed import UaStateFailed
    if 'UaStateConnected' not in globals(): from sippy.UaStateConnected import UaStateConnected
    if 'UacStateCancelling' not in globals(): from sippy.UacStateCancelling import UacStateCancelling
    if 'UasStateUpdating' not in globals(): from sippy.UasStateUpdating import UasStateUpdating
    if 'UacStateUpdating' not in globals(): from sippy.UacStateUpdating import UacStateUpdating
    if 'UaStateDisconnected' not in globals(): from sippy.UaStateDisconnected import UaStateDisconnected
    if 'UaStateDead' not in globals(): from sippy.UaStateDead import UaStateDead

    def __init__(self, global_config, event_cb = None, username = None, password = None, nh_address = None, credit_time = None, \
      conn_cbs = None, disc_cbs = None, fail_cbs = None, ring_cbs = None, dead_cbs = None, ltag = None, extra_headers = None, \
      expire_time = None, no_progress_time = None, nh_transport = SipConf.my_transport):
        self.global_config = global_config
        self.event_cb = event_cb
        self.equeue = []
        self.setAuth(username, password)
        self.setNextHop(nh_address, nh_transport)
        self.credit_time = credit_time
        self.credit_times = {}
        if conn_cbs != None:
            self.conn_cbs = conn_cbs
        else:
            self.conn_cbs = ()
        if disc_cbs != None:
            self.disc_cbs = disc_cbs
        else:
            self.disc_cbs = ()
        if fail_cbs != None:
            self.fail_cbs = fail_cbs
        else:
            self.fail_cbs = ()
        if ring_cbs != None:
            self.ring_cbs = ring_cbs
        else:
            self.ring_cbs = ()
        if dead_cbs != None:
            self.dead_cbs = dead_cbs
        else:
            self.dead_cbs = ()
        if ltag != None:
            self.lTag = ltag
        else:
            self.lTag = token_hex(16)
        self.reqs = {}
        # Per-UA (per call leg) count of sip25519 challenge
        # responses sent.  Every retry is a new transaction with a new
        # CSeq, so a per-cseq counter would never reach the bound and a
        # server that keeps challenging would loop forever; the per-UA
        # counter caps the total retries per call leg.
        self._sip25519_retries = 0
        # R25519-SCHNORR-SHA256 (E4, draft 9.1) per-leg
        # state (see sippy.Security.Sip25519.auth_flow.r25519_e4_new_state
        # for the shape: bounded tx budget, the single prechallenge-sent
        # flag, the remembered per-leg client-challenge and the
        # per-auth-scope credentials carried across 407->401 with an
        # incremented nc).  A 2xx on a prechallenge-only request does NOT
        # count as authentication success (tracked via prech cseqs).
        from sippy.Security.Sip25519.auth_flow import r25519_e4_new_state
        self._r25519 = r25519_e4_new_state()
        self._r25519_prech_cseqs = {}
        # (Late offer, draft 13, UAC side): the one-shot late-offer UAC
        # context for the current offerless authenticated INVITE, or
        # None (see setLateOffer).
        self._late_offer_uac = None
        self.extra_headers = extra_headers
        self.expire_time = expire_time
        self.no_progress_time = no_progress_time
        #print(self.username, self.password)

    def setNextHop(self, nh_address, nh_transport=SipConf.my_transport):
        assert self.state is None, "Cannot set next hop address after UA has been created"
        self.rAddr = (nh_address, nh_transport)
        self.rAddr0 = self.rAddr

    def setAuth(self, username, password):
        assert self.state is None, "Cannot set authentication after UA has been created"
        self.username = username
        self.password = password

    def setDisconnectTs(self, rtime):
        if self.setup_ts is None or rtime >= self.setup_ts:
            self.disconnect_ts = rtime
        else:
            self.disconnect_ts = MonoTime()

    def setSip25519(self, adapter):
        """Attach a sip25519 UAC credential adapter
        (sippy.Security.Sip25519.auth_flow.Sip25519UACAdapter) or None to
        disable.  ``pass_auth`` remains a pure pass-through and is never a
        signing credential."""
        assert self.state is None, "Cannot set authentication after UA has been created"
        self.sip25519_uac = adapter

    def setLateOffer(self, flag):
        """Enable/disable the late-offer extension (draft section 13)
        for this UAC leg.  Must be set before the leg is created (state
        None).  When enabled, an OFFERLESS sip25519 INVITE uses
        qop=auth-int over the exactly-empty body and the UAC verifies
        the 2xx offer-proof before applying the SDP (fail closed: no
        silent fallback)."""
        assert self.state is None, "Cannot set late offer after UA has been created"
        self.late_offer = bool(flag)

    def recvRequest(self, req, sip_t):
        #print('Received request %s in state %s instance %s' % (req.getMethod(), self.state, self))
        #print(self.rCSeq, req.getHFBody('cseq').getCSeqNum())
        def sendResponse(*rcode, **kwa):
            resp = req.genResponse(*rcode, server = self.local_ua, **kwa)
            self.global_config['_sip_tm'].sendResponse(resp, lossemul = self.uas_lossemul)
        req.sendResponse = sendResponse
        sip_t.compact = self.compact_sip
        if self.remote_ua == None:
            self.update_ua(req)
        rmethod = req.getMethod()
        if self.rCSeq != None and self.rCSeq >= req.getHFBody('cseq').getCSeqNum():
            return (req.genResponse(500, 'Server Internal Error', server = self.local_ua), None, None)
        self.rCSeq = req.getHFBody('cseq').getCSeqNum()
        if self.state == None:
            if rmethod == 'INVITE':
                self.changeState((UasStateIdle,))
            else:
                return None
        try:
            newstate = self.state.recvRequest(req, sip_t)
        except Exception as ex:
            ex.add_note(f'BUG: {self.state=} {self.state_hst=}')
            raise ex
        if newstate != None:
            self.changeState(newstate, sip_t if rmethod == 'INVITE' else None)
        self.emitPendingEvents()
        return None

    def processChallenge(self, resp, cseq, ch_hfname, auth_hfname, extra_headers):
        # Sip25519 UAC (X25519-HKDF-SHA256).  When the route has a
        # sip25519 credential, the challenge is answered with the adapter
        # and the route NEVER downgrades to classic Digest.  401 uses
        # ``authorization`` and 407 uses ``proxy-authorization`` (selected
        # by the caller via ``auth_hfname``); ``pass_auth`` is unchanged
        # (a pure pass-through, never a signing credential).
        if self.sip25519_uac is not None:
            return self._processSip25519Challenge(
                resp, cseq, ch_hfname, auth_hfname, extra_headers)
        # classic (unchanged): username+password gate and the existing
        # one-retry behaviour.
        if self.username == None or self.password == None or \
          self.reqs[cseq].countHFs(auth_hfname) != 0:
            return False
        for challenge in resp.getHFBodys(ch_hfname):
            #print(self.processChallenge, cseq, challenge, challenge.algorithm)
            if self.auth_enalgs is not None and challenge.algorithm not in self.auth_enalgs:
                continue
            supported, qop = challenge.supportedAlgorithm()
            if supported:
                break
        else:
            return False
        req = self.genRequest('INVITE', self.lSDP, (challenge, qop), extra_headers = extra_headers)
        self.newUacTransaction(req, req_extra_headers = extra_headers)
        del self.reqs[cseq]
        return True

    _challenge_hfs = {401: ('www-authenticate', 'authorization'),
                      407: ('proxy-authenticate', 'proxy-authorization')}

    def _processSip25519Challenge(self, resp, cseq, ch_hfname, auth_hfname,
                                  extra_headers):
        """Answer a 401/407 challenge with sip25519.

        Bounded per-UA attempt state (no infinite retries): the counter
        is per call leg (per UA), NOT per cseq, because every retry is a
        new transaction with a new CSeq.  The server-pubkey
        trust check happens inside the adapter BEFORE any secret
        operation; an untrusted key ABORTS (returns False, no request
        sent, no classic fallback, no further retries).
        """
        if self._sip25519_retries >= self.MAX_AUTH_RETRIES:
            # release the stale request entry on the
            # bound/abort paths (only the success path used to del it).
            del self.reqs[cseq]
            return False
        # Select a challenge the local sip25519 registry can answer.
        challenge = None
        for ch in resp.getHFBodys(ch_hfname):
            if self.sip25519_uac.is_sip25519(ch):
                challenge = ch
                break
        if challenge is None:
            # Route requires sip25519 but the server offered only a
            # classic challenge: never downgrade to classic.
            del self.reqs[cseq]
            return False
        # finalize the body to the exact string the transport
        # will transmit (SipMsg.localStr -> body.localStr(local_addr);
        # a parsed SDP may rewrite addresses) and hash exactly those
        # octets: qop=auth-int binds to the bytes on the wire.
        body = self.lSDP
        if body is None:
            body_octets = b''
        else:
            # the AUTHORITATIVE current-body -> exact wire
            # octets mapping (MsgBody.localStr(as_bytes=True)) -- the SAME
            # mapping the transport uses in SipMsg.localStr(as_bytes=True),
            # so qop=auth-int binds exactly the bytes that will be
            # transmitted (the exact wire octets of an unparsed body while
            # its content is unchanged; the UTF-8 encoding of the finalized
            # body string otherwise, SDP address rewrite included).  Finalize
            # first so the re-baked body is what the re-INVITE transmits.
            # (upstream master carries exact body octets natively in
            # MsgBody.content as bytes, so no raw_octets carrier is needed
            # here.)
            self._finalize_body_for_wire(body)
            body_octets = self.lSDP.localStr(self._wire_local_addr(),
              as_bytes = True)
        # (Late offer, draft 13): an OFFERLESS sip25519 INVITE forces
        # qop=auth-int so the exactly-empty body is integrity-bound
        # (eligibility); the forced qop must be offered by the challenge
        # or the leg ABORTS (no silent downgrade to a non-eligible qop).
        # Only the SERVER credential anchors the dialog (407/proxy
        # challenges never carry the late-offer context).
        lo_qop = None
        if self.late_offer and self.lSDP is None \
          and auth_hfname == 'authorization':
            lo_qop = 'auth-int'
        # R25519-SCHNORR-SHA256 challenges take the E4 path
        # (server proof verification against the LOCALLY REMEMBERED
        # client-challenge before any client secret operation).
        if str(challenge.algorithm) == self.sip25519_uac.ALGO_R25519:
            return self._processR25519Challenge(
                cseq, challenge, auth_hfname, extra_headers, body_octets,
                lo_qop = lo_qop)
        try:
            auth = self.sip25519_uac.build(
                challenge, 'INVITE', str(self.rTarget), body_octets,
                qop_override = lo_qop)
        except Exception:
            # DowngradeAbortError (untrusted server key) or any structural
            # failure: ABORT.  No secret operation was completed, no
            # classic fallback, no further retry.
            self._sip25519_retries = self.MAX_AUTH_RETRIES
            del self.reqs[cseq]
            return False
        self._sip25519_retries += 1
        # the 407 (proxy-authenticate) retry must carry
        # Proxy-Authorization; genRequest appends the header under
        # auth_hfname for the sip25519 path.
        req = self.genRequest('INVITE', self.lSDP, (challenge, None),
                              extra_headers = extra_headers, auth_header = auth,
                              auth_hfname = auth_hfname)
        self.newUacTransaction(req, req_extra_headers = extra_headers)
        if lo_qop is not None:
            self._late_offer_capture(req, challenge)
        del self.reqs[cseq]
        return True

    def _processR25519Challenge(self, cseq, challenge, auth_hfname,
                                 extra_headers, body_octets, lo_qop = None):
        """Answer an R25519-SCHNORR-SHA256 challenge (E4,
        draft 9.1/9.3).

        The UAC proactively sent the initial request with a prechallenge
        Authorization (algorithm + client-challenge only) and REMEMBERED
        the client-challenge bytes bound to that request's CSeq.  On the
        401/407 the server-pubkey pin check runs first (in the
        strategy path, before any secret operation), then the provided
        server-response is ALWAYS verified against the remembered
        client-challenge (even when the local policy makes the proof
        optional); the local require_server_proof policy aborts a
        challenge carrying no proof.  Any failure ABORTS the leg: no
        client secret operation, no classic fallback, no further
        retry.  Bounded: at most MAX_R25519_TX new R25519 transactions
        per call leg (prechallenge + up to two authorization attempts,
        covering 401 and 407-then-401).

        A challenge that arrives for a request that carried no
        prechallenge (the server challenged a bare request) triggers the
        discovery fallback: one prechallenge round-trip, then the same
        bounded path.
        """
        adapter = self.sip25519_uac
        state = self._r25519
        # F-4: the proactive prechallenge is sent only on the leg's FIRST
        # request (genRequest).  If this challenge arrived before any
        # prechallenge was sent (a bare request was challenged), perform
        # the single bounded discovery prechallenge round-trip.
        if not state['prech_sent']:
            req = self.genRequest('INVITE', self.lSDP, None,
                                  extra_headers = extra_headers)
            self.newUacTransaction(req, req_extra_headers = extra_headers)
            del self.reqs[cseq]
            return True
        # E4 challenge handling via the shared per-leg state machine: the
        # server pin + server proof are verified BEFORE any client secret
        # operation, the re-challenged scope gets a fresh credential, and
        # every surviving already-authenticated scope is re-presented with
        # an incremented nc (RFC 3261: a request satisfying both
        # challenges carries both credentials).
        from sippy.Security.Sip25519.auth_flow import \
            r25519_e4_challenge_action
        action, payload = r25519_e4_challenge_action(
            state, adapter, challenge, auth_hfname, 'INVITE',
            str(self.rTarget), body_octets, qop_override = lo_qop)
        if action == 'abort':
            # Untrusted pin / missing-required / invalid / unbound proof
            # or bound exhausted: ABORT (no secret operation, no classic
            # fallback, no further retry).
            self._r25519_cleanup()
            del self.reqs[cseq]
            return False
        if action == 'prechallenge':
            # Bounded fresh-E4 recovery for the challenged scope: a
            # proofless rechallenge of an already-authenticated scope
            # (the accepted UAS _fail shape).  Re-attach the leg's
            # prechallenge (client-challenge) so the challenger can issue
            # a fresh bound proof.  Reuse leg_cc: one canonical
            # client-challenge per leg (no fresh randomness, no scope-cc
            # change, no client secret operation).  At most one per scope.
            if state['leg_cc'] is None:
                self._r25519_cleanup()
                del self.reqs[cseq]
                return False
            from sippy.Security.Sip25519.auth_flow import \
                r25519_prechallenge_header
            # Build the correct header type directly from the clean wire
            # (parsed=False); do NOT cself-wrap (that would emit
            # nonce="None"/response="None" garbage for a prechallenge).
            pre = r25519_prechallenge_header(state['leg_cc'], payload)
            state['tx'] += 1
            self._r25519_prech_cseqs[self.lCSeq] = True
            req = self.genRequest('INVITE', self.lSDP, None,
                                  extra_headers = extra_headers,
                                  extra_auth_headers = [(payload, pre)])
            self.newUacTransaction(req, req_extra_headers = extra_headers)
            del self.reqs[cseq]
            return True
        # action == 'send': attach the re-challenged scope's fresh
        # credential (first) + every surviving scope's regenerated
        # credential (rest) and send.  genRequest wraps the first header
        # for the proxy case; wrap the surviving proxy credentials here.
        first_name, first_auth = payload[0]
        rest = []
        for (nm, au) in payload[1:]:
            # Every proxy-scope header in this list must be emitted as
            # Proxy-Authorization on the wire.  The UAC builder returns a
            # CLEAN-WIRE (parsed=False) generic SipAuthorization for the
            # absent-username form; a generic SipAuthorization serializes
            # under its own canonical name ('Authorization'), so a
            # re-presented surviving proxy credential would be mis-addressed
            # and the proxy would re-challenge (bounded recovery loop).
            # as_proxy_auth re-wraps clean-wire headers from their exact
            # wire bytes and cself-copies parsed ones, and is idempotent
            # for headers that already carry the proxy type (e.g. a
            # pending-scope prechallenge built by r25519_prechallenge_header).
            if nm == 'proxy-authorization':
                from sippy.SipProxyAuthorization import as_proxy_auth
                au = as_proxy_auth(au)
            rest.append((nm, au))
        # cqop=(challenge, None): the pre-built first_auth is appended
        # (the classic genAuthHF branch is skipped; the body hash was
        # finalized inside adapter.build).
        req = self.genRequest('INVITE', self.lSDP, (challenge, None),
                              extra_headers = extra_headers,
                              auth_header = first_auth,
                              auth_hfname = first_name,
                              extra_auth_headers = rest)
        self.newUacTransaction(req, req_extra_headers = extra_headers)
        state['tx'] += 1
        if lo_qop is not None:
            self._late_offer_capture(req, challenge)
        del self.reqs[cseq]
        return True

    def _late_offer_capture(self, req, challenge):
        """(Late offer, draft 13, UAC side): remember the authenticated
        OFFERLESS INVITE context (the exact Authorization wire + all
        credentials + the PINNED challenge server-pubkey) for the 2xx
        offer-proof verification and the dialog-ACK answer-proof.  One
        context per leg (the dialog anchor); a request that does not
        carry a full server credential (a prechallenge-only or
        proxy-scope request) captures nothing."""
        from sippy.Security.Sip25519.late_offer import LateOfferUAC
        from sippy.Security.Sip25519.digest_ext import validate_challenge_ext
        from sip25519_km.late_offer import parse_digest_params, params_to_dict
        from sip25519_km.digest_ext import b64url_decode_canonical
        if req.countHFs('authorization') == 0:
            return
        auth = req.getHFBody('authorization')
        # The exact wire as transmitted: a clean-wire (parsed=False)
        # header carries it in .body; a parsed header re-serializes
        # canonically (parameter VALUES are what get compared later).
        wire = auth.body if (auth.parsed == False
                             and isinstance(auth.body, str)) else str(auth)
        try:
            params = params_to_dict(parse_digest_params(wire))
            server_pubkey = validate_challenge_ext(challenge,
                                                   self.sip25519_uac.registry)
        except Exception:
            return
        if params.get('response') is None or params.get('qop') != 'auth-int' \
          or params.get('algorithm') is None or params.get('client-pubkey') is None \
          or params.get('nonce') is None or params.get('nc') is None \
          or params.get('cnonce') is None or params.get('realm') is None:
            return
        try:
            self._late_offer_uac = LateOfferUAC(
                self.sip25519_uac, params['algorithm'], wire,
                str(self.cId), self.lUri.getTag(), self.lCSeq - 1,
                str(self.rTarget), params['realm'], params['nonce'],
                params['nc'], params['cnonce'],
                params.get('username') or '', params['response'],
                'auth-int',
                b64url_decode_canonical(params['client-pubkey']),
                server_pubkey)
        except Exception:
            # A context that cannot be built must not break the call:
            # the extension simply stays out of effect for this leg
            # (the UAC behaves as baseline; a REQUIRED-policy peer
            # fails closed on its own side).
            self._late_offer_uac = None

    def _r25519_cleanup(self):
        """(E4): terminal / CANCEL / abort cleanup -- drop all
        remembered client-challenges and the per-leg R state (no stale
        cross-leg/peer challenge).  Safe for X25519 legs (clears empty
        state)."""
        if self.sip25519_uac is not None:
            self.sip25519_uac.clear_challenges()
        from sippy.Security.Sip25519.auth_flow import r25519_e4_new_state
        self._r25519 = r25519_e4_new_state()
        self._r25519_prech_cseqs = {}

    def _wire_local_addr(self):
        """the local address the TM will use when serializing
        this UA's requests (same selection as
        SipTransactionManager.newTransaction: ``userv.getSIPaddr()``).
        Used only to finalize the body serialization."""
        tm = self.global_config['_sip_tm']
        address, transport = self.rAddr
        transport = str(transport)
        if transport == 'udp':
            return tm.l4r.getServer(address).getSIPaddr()
        if transport in ('ws', 'wss'):
            return tm.global_config['_wss_server'].getSIPaddr()
        raise ValueError('Unsupported SIP transport: %s' % transport)

    def _finalize_body_for_wire(self, body):
        """Finalize the request body so the qop=auth-int
        hash is over exactly the octets the transport transmits.

        The TM serializes a request with ``msg.localStr(userv
        .getSIPaddr(), compact=...)`` (SipMsg.localStr ->
        ``body.localStr(local_addr, as_bytes=True)``); a parsed SDP body
        rewrites addresses relative to the local address.  Upstream master
        carries an unparsed body as its raw wire bytes in ``content``
        (``localStr(as_bytes=True)`` returns them verbatim), so such a body
        is left untouched -- no re-bake, no raw carrier needed.  A parsed
        (e.g. SDP) body is re-baked to a plain-string MsgBody so the
        transport re-serializes the finalized, address-rewritten form
        verbatim and the hash binds those exact octets.
        """
        from sippy.MsgBody import MsgBody
        if isinstance(body.content, bytes):
            return body
        sbody = body.localStr(self._wire_local_addr())
        self.lSDP = MsgBody(sbody, body.mtype)
        return sbody

    def recvResponse(self, resp, tr):
        if self.state is None or self.state.dead:
            return
        self.update_ua(resp)
        code, reason = resp.getSCode()
        cseq, method = resp.getHFBody('cseq').getCSeq()
        # a 401/407 arriving AFTER the caller's CANCEL
        # (or once the call is dead/disconnecting) must NOT trigger a
        # new re-authentication INVITE for a cancelled/dead call.
        if not self.pass_auth and not self.state.dead \
          and not isinstance(self.state, (self.UacStateCancelling, \
                                           self.UaStateDisconnected)):
            if method == 'INVITE' and cseq in self.reqs:
                cproc = self._challenge_hfs.get(code)
                if cproc is not None and self.processChallenge(
                  resp, cseq, *cproc, tr.req_extra_headers):
                    return None
        if code >= 200 and code < 300 and method == 'INVITE' \
          and cseq in self._r25519_prech_cseqs \
          and not isinstance(self.state, (self.UacStateCancelling, \
                                          self.UaStateDisconnected)):
            # (E4, draft 9.1): a success for a prechallenge-only
            # request does NOT count as authentication: the leg is
            # failed (no connection, no state progression).
            self._r25519_cleanup()
            if cseq in self.reqs:
                del self.reqs[cseq]
            self.disconnect(origin = 'auth')
            return
        if code >= 200 and cseq in self.reqs:
            del self.reqs[cseq]
        # (Late offer, draft 13, UAC side): verify the 2xx
        # Authentication-Info offer-proof BEFORE the SDP is applied.
        # Fail closed (no silent fallback): a missing or invalid proof
        # strips the offer (the SDP is never applied; the state machine
        # treats the 2xx as body-less and ACKs it plain), then the leg is
        # torn down (BYE).  Never a new challenge, never a response to
        # the ACK, never a classic Digest reply.
        lo = self._late_offer_uac
        lo_failed = False
        if lo is not None:
            from sip25519_km.late_offer import VALID
        if lo is not None and code >= 200 and code < 300 \
          and method == 'INVITE' and cseq == lo.cseq \
          and not isinstance(self.state, (self.UacStateCancelling,
                                          self.UaStateDisconnected)):
            self._late_offer_uac = None   # one-shot context
            body = resp.getBody()
            if body is not None:
                offer = body.localStr(self._wire_local_addr(),
                                      as_bytes = True)
                to_tag = resp.getHFBody('to').getTag()
                if resp.countHFs('contact') > 0:
                    contact = str(resp.getHFBody('contact').getUrl())
                else:
                    contact = str(resp.ruri)
                if resp.countHFs('authentication-info') > 0:
                    ai_wire = str(resp.getHFBody('authentication-info'))
                else:
                    ai_wire = None
                status, reason = lo.verify_offer(to_tag, contact, offer,
                                                 ai_wire)
                if status != VALID:
                    # reject the media (no SDP applied), keep the
                    # transaction-level ACK, then BYE.
                    resp.setBody(None)
                    lo_failed = True
        newstate = self.state.recvResponse(resp, tr)
        if newstate != None:
            self.changeState(newstate)
        self.emitPendingEvents()
        if lo_failed:
            self.disconnect(origin = 'late-offer-auth')

    def recvEvent(self, event):
        #print(self, event)
        if self.state == None:
            if isinstance(event, CCEventTry) or isinstance(event, CCEventFail) or isinstance(event, CCEventDisconnect):
                self.changeState((UacStateIdle,))
            else:
                return
        # (E4): CANCEL/abort -- clean up the remembered
        # client-challenges and per-leg R state on the terminal/disconnect
        # event.  This covers the event-driven cancel path (a CANCELled
        # A-leg forwards a CCEventDisconnect to the O-leg) that does not go
        # through UA.disconnect(); idempotent with the direct cleanup there.
        if isinstance(event, CCEventDisconnect):
            self._r25519_cleanup()
        try:
            newstate = self.state.recvEvent(event)
        except Exception as ex:
            ex.add_note(f'BUG: {self.state=} {self.state_hst=}')
            raise ex
        if newstate != None:
            self.changeState(newstate)
        self.emitPendingEvents()

    def disconnect(self, rtime = None, origin = None):
        # (E4): CANCEL/disconnect suppresses re-authentication
        # and cleans up the remembered client-challenge map.
        self._r25519_cleanup()
        if rtime == None:
            rtime = MonoTime()
        self.equeue.append(CCEventDisconnect(rtime = rtime, origin = origin))
        self.recvEvent(CCEventDisconnect(rtime = rtime, origin = origin))

    def expires(self):
        self.expire_timer = None
        self.disconnect()

    def no_progress_expires(self):
        self.no_progress_timer = None
        self.disconnect()

    def no_reply_expires(self):
        self.no_reply_timer = None
        self.disconnect()

    def credit_expires(self, rtime):
        self.credit_timer = None
        self.disconnect(rtime)

    def changeState(self, newstate, sip_t = None):
        if self.state != None:
            self.state.onStateChange(newstate[0])
        if sip_t is None:
            self.state = newstate[0](self)
        else:
            if sip_t.noack_cb is None:
                sip_t.noack_cb = self.disconnect
            self.state = newstate[0](self, sip_t = sip_t)
        self.state_hst += f'->{self.state}'
        if len(newstate) > 1:
            for callback in newstate[1]:
                try:
                    callback(self, *newstate[2:])
                except AttributeError as ex:
                    ex.add_note(f'BUG: {self.state=} {self.state_hst=}')
                    raise ex

    def emitEvent(self, event):
        if self.event_cb != None:
            if self.elast_seq != None and self.elast_seq >= event.seq:
                #print('ignoring out-of-order event', event, event.seq, self.elast_seq, self.cId)
                return
            self.elast_seq = event.seq
            self.event_cb(event, self)

    def emitPendingEvents(self):
        while len(self.equeue) != 0 and self.event_cb != None:
            event = self.equeue.pop(0)
            if self.elast_seq != None and self.elast_seq >= event.seq:
                #print('ignoring out-of-order event', event, event.seq, self.elast_seq, self.cId)
                continue
            self.elast_seq = event.seq
            self.event_cb(event, self)

    def genRequest(self, method, body = None, cqop = None, \
      extra_headers = None, max_forwards = None, auth_header = None, \
      auth_hfname = None, extra_auth_headers = None):
        if self.outbound_proxy != None:
            target = (self.outbound_proxy, SipConf.my_transport)
        else:
            target = self.rAddr
        if max_forwards != None:
            max_forwards_hf = SipMaxForwards(number = max_forwards)
        else:
            max_forwards_hf = None
        req = SipRequest(method = method, ruri = self.rTarget, to = self.rUri, fr0m = self.lUri,
                         cseq = self.lCSeq, callid = self.cId, contact = self.lContact,
                         routes = self.routes, target = target, user_agent = self.local_ua,
                         maxforwards = max_forwards_hf)
        # (E4, draft 9.1): proactive R25519 prechallenge on the
        # FIRST request of the leg (no cqop, no auth_header): an
        # Authorization carrying ONLY algorithm + client-challenge (no
        # realm/uri/username/nonce/response/qop).  The client-challenge
        # bytes are remembered in the adapter, keyed by this request's
        # CSeq (retransmissions of the same transaction reuse them; a
        # new CSeq gets a fresh one).  407 (proxy) context known up
        # front (outbound_proxy) -> Proxy-Authorization instead.
        # X25519/classic flows are untouched (is_r25519() is false).
        if method == 'INVITE' and cqop is None and auth_header is None \
          and self.sip25519_uac is not None \
          and self.sip25519_uac.is_r25519() \
          and not self._r25519['prech_sent']:
            pre, cc = self.sip25519_uac.prechallenge_header(
                method, str(self.rTarget))
            hname = 'proxy-authorization' if self.outbound_proxy is not None \
                else 'authorization'
            if hname == 'proxy-authorization':
                # a clean-wire (unparsed) prechallenge must not
                # be cself-wrapped (``otherparams`` is None -> TypeError);
                # re-wrap from the exact wire bytes instead.
                from sippy.SipProxyAuthorization import as_proxy_auth
                pre = as_proxy_auth(pre)
            # the proactive prechallenge is sent ONCE,
            # on the leg's first request only.  Subsequent re-INVITEs
            # (hold/resume/re-SDP) are plain requests (no prechallenge,
            # no budget charge); a later re-authentication is handled by
            # the challenge handler (bounded), not by re-sending the
            # prechallenge here.
            self._r25519['prech_sent'] = True
            self._r25519['leg_cc'] = cc
            self._r25519['tx'] += 1
            self._r25519_prech_cseqs[self.lCSeq] = True
            self.sip25519_uac.remember_challenge(self.lCSeq, cc)
            req.appendHeader(SipHeader(name = hname, body = pre))
        if cqop != None:
            challenge, qop = cqop
            if body is not None and qop == 'auth-int':
                sbody = str(body)
                #print(len(sbody), sbody)
            else:
                sbody = None
            if auth_header is not None:
                # Sip25519 UAC pre-built Authorization header (the
                # body hash was finalized over the exact transmitted
                # octets before the header was built).  Classic path is
                # unchanged (auth_header is None).
                hname = auth_hfname if auth_hfname is not None \
                    else 'authorization'
                auth = auth_header
                if hname == 'proxy-authorization':
                    # a 407 (proxy-authenticate) retry must
                    # carry Proxy-Authorization.  The sip25519 header
                    # object is a generic SipAuthorization (canonical
                    # name 'Authorization'), so wrap it in the proxy
                    # variant for wire emission. use the
                    # safe helper (a clean-wire / absent-username header
                    # must not be cself-wrapped -- otherparams is None).
                    from sippy.SipProxyAuthorization import as_proxy_auth
                    auth = as_proxy_auth(auth)
                req.appendHeader(SipHeader(name = hname, body = auth))
            else:
                auth = challenge.genAuthHF(self.username, self.password, method, \
                  str(self.rTarget), sbody, qop)
                req.appendHeader(SipHeader(body = auth))
        # (E4): re-attach previously obtained auth headers when
        # retrying across a 407 (proxy) then 401 (server): RFC 3261
        # requires both Proxy-Authorization and Authorization on the
        # request that satisfies both challenges.  R25519 path only.
        if extra_auth_headers is not None:
            for (name, hdr) in extra_auth_headers:
                req.appendHeader(SipHeader(name = name, body = hdr))
        if body is not None:
            req.setBody(body)
        if self.extra_headers is not None:
            req.appendHeaders(self.extra_headers)
        if extra_headers is not None:
            req.appendHeaders(extra_headers)
        if method == 'INVITE':
            self.reqs[self.lCSeq] = req
        self.lCSeq += 1
        return req

    def sendUasResponse(self, scode, reason, body = None, contacts = None, \
      extra_headers = None, ack_wait = False):
        if self.uasResp is None:
            raise Exception(f'BUG: {self.state=} {self.state_hst=}')
        uasResp = self.uasResp.getCopy()
        uasResp.setSCode(scode, reason)
        uasResp.setBody(body)
        if contacts != None:
            for contact in contacts:
                uasResp.appendHeader(SipHeader(name = 'contact', body = contact))
        if extra_headers is not None:
            uasResp.appendHeaders(extra_headers)
        if ack_wait:
            ack_cb = self.recvACK
        else:
            ack_cb = None
        self.global_config['_sip_tm'].sendResponse(uasResp, ack_cb = ack_cb, \
          lossemul = self.uas_lossemul)

    def recvACK(self, req):
        if not self.isConnected():
            return
        #print('UA::recvACK', req)
        newstate = self.state.recvACK(req)
        if newstate != None:
            self.changeState(newstate)
        self.emitPendingEvents()

    def isYours(self, req = None, call_id = None, from_tag = None, to_tag = None):
        #print(self.branch, req.getHFBody('via').getBranch())
        if req != None:
            if req.getMethod() in self.early_methods and self.branch is not None \
              and self.branch != req.getHFBody('via').getBranch():
                return None
            call_id = str(req.getHFBody('call-id'))
            from_tag = req.getHFBody('from').getTag()
            to_tag = req.getHFBody('to').getTag()
        #print(str(self.cId), call_id)
        if call_id != str(self.cId):
            return None
        #print(self.rUri.getTag(), from_tag)
        if self.rUri != None and self.rUri.getTag() != from_tag:
            return None
        #print(self.lUri.getTag(), to_tag)
        if self.lUri != None and self.lUri.getTag() != to_tag:
            return None
        return self

    def isDead(self):
        if self.state != None:
            return self.state.dead
        return False

    def isConnected(self):
        if self.state != None:
            return self.state.connected
        return False

    def getCLD(self):
        if self.rUri == None:
            return None
        return self.rUri.getUrl().username

    def getCLI(self):
        if self.lUri == None:
            return None
        return self.lUri.getUrl().username

    def getCallingName(self):
        if self.lUri == None:
            return None
        return self.lUri.getUri().name

    def getRAddr0(self):
        return self.rAddr0

    def getCID(self):
        # Return tuple containing call-id, local tag and remote tag
        rval = [str(self.cId), None, None]
        if self.lUri != None:
            rval[1] = self.lUri.getTag()
        if self.rUri != None:
            rval[2] = self.rUri.getTag()
        return tuple(rval)

    def filter_remote_sdp(self, body, cb):
        if self.on_remote_sdp_change is not None and body is not None:
            body.parse()
            if isinstance(body.content, SdpBody):
                return self.on_remote_sdp_change(body, cb)
        return body

    def should_update_local_sdp(self, body):
        if self.on_local_sdp_change is None or body is None or not body.needs_update:
            return False
        body.parse()
        return isinstance(body.content, SdpBody)

    def delayed_remote_sdp_update(self, event, remote_sdp_body, ex = None):
        if ex is not None:
            handler = event.on_media_failure
            if handler is None:
                raise ex
            handler(remote_sdp_body, ex)
            event.on_media_failure = None
            return
        self.rSDP = remote_sdp_body.getCopy()
        self.equeue.append(event)
        self.emitPendingEvents()

    def delayed_local_sdp_update(self, event, local_sdp_body, ex = None):
        if ex is not None:
            handler = event.on_media_failure
            if handler is None:
                raise ex
            handler(local_sdp_body, ex)
            event.on_media_failure = None
            return
        self.recvEvent(event)

    def getAcct(self):
        if self.disconnect_ts != None:
            disconnect_ts = self.disconnect_ts
            disconnected = True
        else:
            disconnect_ts = MonoTime()
            disconnected = False
        if self.connect_ts != None:
            return (disconnect_ts - self.connect_ts, self.connect_ts - self.setup_ts, True, disconnected)
        return (0, disconnect_ts - self.setup_ts, False, disconnected)

    def update_ua(self, msg):
        if msg.countHFs('user-agent') > 0:
            self.remote_ua = msg.getHFBody('user-agent').name
        elif msg.countHFs('server') > 0:
            self.remote_ua = msg.getHFBody('server').name
        return

    def cancelCreditTimer(self):
        if self.credit_timer != None:
            self.credit_timer.cancel()
            self.credit_timer = None

    def cancelExpireTimer(self):
        if self.expire_timer != None:
            self.expire_timer.cancel()
            self.expire_timer = None

    def cancelNoProgressTimer(self):
        if self.no_progress_timer != None:
            self.no_progress_timer.cancel()
            self.no_progress_timer = None
            return True
        return False

    def cancelNoReplyTimer(self):
        if self.no_reply_timer != None:
            self.no_reply_timer.cancel()
            self.no_reply_timer = None
            return True
        return False

    def startCreditTimer(self, rtime):
        if self.credit_time != None:
            self.credit_times[0] = rtime.getOffsetCopy(self.credit_time)
            self.credit_time = None
        try:
            credit_time = min([x for x in self.credit_times.values() if x != None])
        except ValueError:
            return
        self.credit_timer = TimeoutAbsMono(self.credit_expires, credit_time, credit_time)

    def resetCreditTime(self, rtime, new_credit_times):
        self.credit_times.update(new_credit_times)
        if self.state.connected:
            self.cancelCreditTimer()
            self.startCreditTimer(rtime)

    def updateRouting(self, resp, *, update_rtarget = True, reverse_routes = True):
        if update_rtarget and resp.countHFs('contact') > 0:
            self.rTarget = resp.getHFBody('contact').getUrl().getCopy()
        self.routes = [x.getCopy() for x in resp.getHFBodys('record-route')]
        if reverse_routes:
            self.routes.reverse()
        if len(self.routes) > 0:
            if not self.routes[0].getUrl().lr:
                self.routes.append(SipRoute(address = SipAddress(url = self.rTarget)))
                self.rTarget = self.routes.pop(0).getUrl()
                self.rAddr = self.rTarget.getTAddr()
            elif self.outbound_proxy != None:
                self.routes.append(SipRoute(address = SipAddress(url = self.rTarget)))
                self.rTarget = self.routes[0].getUrl().getCopy()
                self.rTarget.lr = False
                self.rTarget.other = tuple()
                self.rTarget.headers = tuple()
            else:
                self.rAddr = self.routes[0].getTAddr()
        else:
            self.rAddr = self.rTarget.getTAddr()

    def cleanup(self):
        pass

    def onEarlyUasDisconnect(self, event):
        return 500, 'Disconnected'

    def startExpireTimer(self, rtime):
        """Arm expiry from setup, or from the triggering event when configured."""
        deadline = self._ex_mtime if self.expire_starts_on_setup else rtime.getOffsetCopy(self.expire_time)
        self.expire_timer = TimeoutAbsMono(self.expires, deadline)

    def onReinvite(self, req, event_update):
        pass

    def newTransaction(self, req, req_extra_headers = None, **kwa):
        tr = self.global_config['_sip_tm'].newTransaction(req, \
          laddress = self.source_address, compact = self.compact_sip, **kwa)
        tr.req_extra_headers = req_extra_headers
        return tr

    def newUacTransaction(self, req, **kwa):
        self.tr = self.newTransaction(req, resp_cb = self.recvResponse, \
          cb_ifver = 2, **kwa)
