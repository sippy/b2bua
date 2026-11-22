# Copyright (c) 2003-2005 Maxim Sobolev. All rights reserved.
# Copyright (c) 2006 Sippy Software, Inc. All rights reserved.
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

from sippy.Time.Timeout import Timeout
from sippy.SipURL import SipURL
from sippy.SipTo import SipTo
from sippy.SipFrom import SipFrom
from sippy.SipAddress import SipAddress
from sippy.SipContact import SipContact
from sippy.SipRequest import SipRequest
from sippy.SipHeader import SipHeader

class SipRegistrationAgent(object):
    global_config = None
    user = None
    passw = None
    rmsg = None
    dead = False
    atries = 0
    source_address = None
    exp = None
    # Sip25519 UAC credential adapter (Sip25519UACAdapter) or None.
    sip25519_uac = None
    # Bound new transactions per REGISTER cycle, allowing both proxy and
    # server authentication plus fresh-prechallenge recovery. Retransmissions
    # do not consume this budget; proof policy is unchanged.
    from sippy.Security.Sip25519.auth_flow import R25519_MAX_TX as \
        MAX_R25519_TX

    def __init__(self, global_config, aor, contact, user = None, passw = None, exp = 180, rok_cb = None, rfail_cb = None, cb_arg = None, target = None, sip25519_uac = None):
        self.global_config = global_config
        self.user = user
        self.passw = passw
        self.sip25519_uac = sip25519_uac
        # Per-cycle R25519 E4 state (see
        # sippy.Security.Sip25519.auth_flow.r25519_e4_new_state): bounded
        # tx budget, the one-shot proactive prechallenge flag, the
        # remembered per-cycle client-challenge, and the per-auth-scope
        # credentials carried across 407->401 (nc incremented per the UAS
        # replay policy).
        from sippy.Security.Sip25519.auth_flow import r25519_e4_new_state
        self._r25519 = r25519_e4_new_state()
        self._r25519_prech_cseqs = {}
        self.rok_cb = rok_cb
        self.rfail_cb = rfail_cb
        self.cb_arg = cb_arg
        ruri = aor.getCopy()
        ruri.username = None
        aor.port = None
        tfaddr = SipAddress(url = aor)
        fr0m = SipFrom(address = tfaddr.getCopy())
        fr0m.genTag()
        to = SipTo(address = tfaddr)
        contact = SipContact(address = SipAddress(url = contact))
        contact.address.params['expires'] = str(exp)
        self.exp = exp
        self.rmsg = SipRequest(method = 'REGISTER', ruri = ruri, fr0m = fr0m, contact = contact, to = to, target = target)

    def doregister(self):
        if self.dead:
            return
        # the proactive prechallenge is sent ONCE, on
        # the cycle's first REGISTER only ('prech_sent' flag).  A new
        # registration cycle starts fresh (state reset on 2xx); TM
        # retransmissions (same CSeq) never re-fire this branch (rmsg
        # already carries the auth header).
        if self.sip25519_uac is not None and \
          self.sip25519_uac.is_r25519() and \
          not self._r25519['prech_sent'] and \
          self.rmsg.countHFs('authorization') == 0 and \
          self.rmsg.countHFs('proxy-authorization') == 0:
            cseq = self.rmsg.getHFBody('cseq').getCSeqNum()
            pre, cc = self.sip25519_uac.prechallenge_header(
                'REGISTER', str(self.rmsg.ruri))
            self.rmsg.appendHeader(SipHeader(name = 'authorization',
                                             body = pre))
            self._r25519['prech_sent'] = True
            self._r25519['leg_cc'] = cc
            self._r25519['tx'] += 1
            self._r25519_prech_cseqs[cseq] = True
            self.sip25519_uac.remember_challenge(cseq, cc)
        self.global_config['_sip_tm'].newTransaction(self.rmsg, self.gotreply, \
          laddress = self.source_address)
        self.rmsg.getHFBody('via').genBranch()
        self.rmsg.getHFBody('cseq').incCSeqNum()

    def stopregister(self):
        self.dead = True
        self.rmsg = None
        # (E4): no stale cross-cycle challenge state.
        from sippy.Security.Sip25519.auth_flow import r25519_e4_new_state
        self._r25519 = r25519_e4_new_state()
        self._r25519_prech_cseqs = {}
        if self.sip25519_uac is not None:
            self.sip25519_uac.clear_challenges()

    def _r25519_register_cleanup(self):
        """(E4): abort / terminal cleanup for the R25519
        registration cycle."""
        from sippy.Security.Sip25519.auth_flow import r25519_e4_new_state
        self._r25519 = r25519_e4_new_state()
        self._r25519_prech_cseqs = {}
        if self.sip25519_uac is not None:
            self.sip25519_uac.clear_challenges()

    def _r25519_register_fail(self, resp):
        """(E4): fail the R25519 registration (untrusted pin /
        missing-required / invalid / unbound server proof / bound
        exhausted).  No classic fallback, no re-register loop: the
        agent stops."""
        self._r25519_register_cleanup()
        if self.rfail_cb != None:
            self.rfail_cb(resp.getSL() if resp is not None else None,
                          self.cb_arg)
        self.stopregister()

    def _process_r25519_register_challenge(self, rhn, challenge):
        """Answer an R25519-SCHNORR-SHA256 REGISTER challenge
        (E4, draft 9.1/9.3).

        The UAC proactively sent the first REGISTER of the cycle with a
        prechallenge Authorization (algorithm + client-challenge only)
        and REMEMBERED the client-challenge bytes bound to that request's
        CSeq.  On the 401/407 the
        server-pubkey pin check runs first (inside the strategy path,
        before any secret operation), then the provided server-response is
        ALWAYS verified against the remembered client-challenge (even when
        the local policy makes the proof optional); the local
        require_server_proof policy aborts a challenge carrying no
        proof.  Any failure ABORTS (no secret operation, no classic
        fallback, no further retry).  Bounded: at most MAX_R25519_TX new
        R25519 transactions per cycle.

        A challenge for a REGISTER that carried no prechallenge (server
        challenged the bare request) triggers the discovery fallback: one
        prechallenge round-trip (remembered under the NEW REGISTER's
        cseq), then the same bounded path.
        """
        adapter = self.sip25519_uac
        state = self._r25519
        if not state['prech_sent']:
            # Discovery fallback: this challenge arrived for a REGISTER
            # that carried no prechallenge (the server challenged a bare
            # request).  Send the prechallenge round-trip now (the
            # challenge header field name follows the response kind: 401
            # -> Authorization, 407 -> Proxy-Authorization).  Remember
            # under the NEW prechallenge REGISTER's cseq (self.rmsg's
            # current cseq), which is what doregister() will transmit.
            new_cseq = self.rmsg.getHFBody('cseq').getCSeqNum()
            pre, cc = adapter.prechallenge_header(
                'REGISTER', str(self.rmsg.ruri))
            for a in self.rmsg.getHFs('authorization'):
                self.rmsg.removeHeader(a)
            for a in self.rmsg.getHFs('proxy-authorization'):
                self.rmsg.removeHeader(a)
            self.rmsg.appendHeader(SipHeader(name = rhn, body = pre))
            state['prech_sent'] = True
            state['leg_cc'] = cc
            state['tx'] += 1
            self._r25519_prech_cseqs[new_cseq] = True
            adapter.remember_challenge(new_cseq, cc)
            self.doregister()
            return
        # E4 challenge handling via the shared per-cycle state machine:
        # the server pin + server proof are verified BEFORE any client
        # secret operation, the re-challenged scope gets a fresh
        # credential, every surviving already-authenticated scope is
        # re-presented with an incremented nc, and a pending scope gets
        # the remembered prechallenge re-attached so its challenger can
        # bind a proof (RFC 3261: a request satisfying both challenges
        # carries both credentials).
        from sippy.Security.Sip25519.auth_flow import \
            r25519_e4_challenge_action
        action, payload = r25519_e4_challenge_action(
            state, adapter, challenge, rhn, 'REGISTER',
            str(self.rmsg.ruri), b'')
        if action == 'abort':
            # Untrusted pin / missing-required / invalid / unbound proof
            # or bound exhausted: ABORT (no secret operation, no classic
            # fallback, no further retry).
            self._r25519_register_fail(None)
            return
        if action == 'prechallenge':
            # Bounded fresh-E4 recovery for the challenged scope: a
            # proofless rechallenge of an already-authenticated scope
            # (the accepted UAS _fail shape).  Re-attach the leg's
            # prechallenge (client-challenge) so the challenger can issue
            # a fresh bound proof.  No client secret operation; at most
            # one per scope.
            if state['leg_cc'] is None:
                self._r25519_register_fail(None)
                return
            from sippy.Security.Sip25519.auth_flow import \
                r25519_prechallenge_header
            # Build the correct header type directly from the clean wire
            # (parsed=False); do NOT cself-wrap (that would emit
            # nonce="None"/response="None" garbage for a prechallenge).
            pre = r25519_prechallenge_header(state['leg_cc'], rhn)
            for a in self.rmsg.getHFs('authorization'):
                self.rmsg.removeHeader(a)
            for a in self.rmsg.getHFs('proxy-authorization'):
                self.rmsg.removeHeader(a)
            self.rmsg.appendHeader(SipHeader(name = rhn, body = pre))
            state['tx'] += 1
            new_cseq = self.rmsg.getHFBody('cseq').getCSeqNum()
            self._r25519_prech_cseqs[new_cseq] = True
            self.doregister()
            return
        # action == 'send': clear BOTH auth header types and attach the
        # re-challenged scope's fresh credential + every surviving
        # scope's regenerated credential (nc incremented) + the
        # prechallenge for any pending scope.
        for a in self.rmsg.getHFs('authorization'):
            self.rmsg.removeHeader(a)
        for a in self.rmsg.getHFs('proxy-authorization'):
            self.rmsg.removeHeader(a)
        for (name, hdr) in payload:
            # Every proxy-scope header must be emitted as
            # Proxy-Authorization on the wire.  The UAC builder returns a
            # CLEAN-WIRE (parsed=False) generic SipAuthorization for the
            # absent-username form, which serializes under its own canonical
            # name ('Authorization'); a re-presented surviving proxy
            # credential (and the fresh proxy credential when the proxy is
            # the re-challenged scope) would be mis-addressed and the proxy
            # would re-challenge (bounded recovery loop).  as_proxy_auth
            # re-wraps clean-wire headers from their exact wire bytes and
            # is idempotent for headers that already carry the proxy type
            # (a pending-scope prechallenge built from the clean wire).
            if name == 'proxy-authorization':
                from sippy.SipProxyAuthorization import as_proxy_auth
                hdr = as_proxy_auth(hdr)
            self.rmsg.appendHeader(SipHeader(name = name, body = hdr))
        state['tx'] += 1
        self.doregister()

    def gotreply(self, resp):
        if self.dead:
            return
        if resp.scode < 200:
            return
        # (E4, draft 9.1): a 2xx for a prechallenge-only REGISTER
        # (algorithm + client-challenge, no proof) does NOT count as
        # authentication: fail and stop (no re-register loop, no
        # downgrade to classic).
        if resp.scode >= 200 and resp.scode < 300 and \
          self.sip25519_uac is not None and \
          self.sip25519_uac.is_r25519():
            cseq = resp.getHFBody('cseq').getCSeqNum()
            if cseq in self._r25519_prech_cseqs:
                if self.rfail_cb != None:
                    self.rfail_cb(resp.getSL(), self.cb_arg)
                self._r25519_register_cleanup()
                self.stopregister()
                return
        if resp.scode >= 200 and resp.scode < 300 and resp.reason != 'Auth Failed':
            contact = None
            if resp.countHFs('contact') > 0:
                contact = resp.getHFBody('contact')
            if contact != None and 'expires' in contact.address.params:
                tout = int(contact.address.params['expires'])
            elif resp.countHFs('expires') > 0:
                tout = resp.getHFBody('expires').getNum()
            else:
                tout = self.exp
            timer = Timeout(self.doregister, tout)
            if self.rok_cb != None:
                self.rok_cb(timer.etime.realt, contact, self.cb_arg)
            self.atries = 0
            # (E4): a new registration cycle starts: drop the
            # stale auth headers (the next REGISTER carries a fresh
            # prechallenge) and reset the R state (bounded tx budget,
            # the prechallenge flag, the remembered client-challenges).
            if self.sip25519_uac is not None and \
              self.sip25519_uac.is_r25519():
                for hf in self.rmsg.getHFs('authorization'):
                    self.rmsg.removeHeader(hf)
                for hf in self.rmsg.getHFs('proxy-authorization'):
                    self.rmsg.removeHeader(hf)
                from sippy.Security.Sip25519.auth_flow import \
                    r25519_e4_new_state
                self._r25519 = r25519_e4_new_state()
                self._r25519_prech_cseqs = {}
                self.sip25519_uac.clear_challenges()
            return
        # Sip25519 REGISTER retry through the same strategy, bounded;
        # A sip25519 route never downgrades to classic. when the
        # route has a sip25519 credential, EVERY non-success outcome
        # either retries with a sip25519 challenge or fails via rfail_cb;
        # it must NOT fall through to the classic user/passw block below
        # (that would be a downgrade on a sip25519 route).
        if self.sip25519_uac is not None:
            if self.atries < 3:
                for sc, chn, rhn in ((401, 'www-authenticate', 'authorization'),
                                     (407, 'proxy-authenticate', 'proxy-authorization')):
                    if resp.scode != sc:
                        continue
                    if resp.countHFs(chn) == 0:
                        # A challenge response with no challenge HF at
                        # all: fail, never downgrade.
                        if self.rfail_cb != None:
                            self.rfail_cb(resp.getSL(), self.cb_arg)
                        Timeout(self.doregister, 60)
                        self.atries = 0
                        return
                    challenge = None
                    for ch in resp.getHFBodys(chn):
                        if self.sip25519_uac.is_sip25519(ch):
                            challenge = ch
                            break
                    if challenge is None:
                        # The server offered only a classic challenge on
                        # a sip25519 route: fail, never downgrade.
                        if self.rfail_cb != None:
                            self.rfail_cb(resp.getSL(), self.cb_arg)
                        Timeout(self.doregister, 60)
                        self.atries = 0
                        return
                    # R25519-SCHNORR-SHA256 takes the E4 path
                    # (proactive prechallenge already sent on the first
                    # REGISTER; the server proof is verified against the
                    # LOCALLY REMEMBERED client-challenge before any
                    # client secret operation).
                    if str(challenge.algorithm) == \
                      self.sip25519_uac.ALGO_R25519:
                        self._process_r25519_register_challenge(
                            rhn, challenge)
                        return
                    try:
                        auth = self.sip25519_uac.build(
                            challenge, 'REGISTER', str(self.rmsg.ruri))
                    except Exception:
                        # untrusted server key / structural: fail, no
                        # retry, no classic fallback.
                        if self.rfail_cb != None:
                            self.rfail_cb(resp.getSL(), self.cb_arg)
                        Timeout(self.doregister, 60)
                        self.atries = 0
                        return
                    for authorization in self.rmsg.getHFs(rhn):
                        self.rmsg.removeHeader(authorization)
                    if rhn == 'proxy-authorization':
                        # A 407 retry must carry Proxy-Authorization on
                        # the wire: the adapter builds a SipAuthorization
                        # (canonical name 'Authorization'), so wrap it in
                        # the proxy class (same as UA.genRequest does for
                        # the INVITE 407 path). use the safe
                        # helper (a clean-wire / absent-username header
                        # must not be cself-wrapped -- otherparams is None).
                        from sippy.SipProxyAuthorization import as_proxy_auth
                        auth = as_proxy_auth(auth)
                    self.rmsg.appendHeader(SipHeader(name = rhn, body = auth))
                    self.atries += 1
                    self.doregister()
                    return
            # Bound exhausted, or a non-challenge failure (e.g. 403):
            # the existing failure path (fail callback + slow re-register).
            if self.rfail_cb != None:
                self.rfail_cb(resp.getSL(), self.cb_arg)
            Timeout(self.doregister, 60)
            self.atries = 0
            return
        if self.user != None and self.passw != None and self.atries < 3:
            for sc, chn, rhn in ((401, 'www-authenticate', 'authorization'),
                                 (407, 'proxy-authenticate', 'authorization')):
                if resp.scode != sc:
                    continue
                if resp.countHFs(chn) == 0:
                    break
                challenge = resp.getHFBody(chn)
                supported, qop = challenge.supportedAlgorithm()
                if not supported:
                    break
                auth = challenge.genAuthHF(self.user, self.passw, 'REGISTER',
                                           str(self.rmsg.ruri), qop=qop)
                for authorization in self.rmsg.getHFs(rhn):
                    self.rmsg.removeHeader(authorization)
                self.rmsg.appendHeader(SipHeader(name = rhn, body = auth))
                self.atries += 1
                self.doregister()
                return
        if self.rfail_cb != None:
            self.rfail_cb(resp.getSL(), self.cb_arg)
        Timeout(self.doregister, 60)
        self.atries = 0
