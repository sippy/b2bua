# Copyright (c) 2003-2005 Maxim Sobolev. All rights reserved.
# Copyright (c) 2006-2026 Sippy Software, Inc. All rights reserved.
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

from sippy.UasStateGeneric import UasStateGeneric

class UasStateProgressing(UasStateGeneric):
    def _recvEventRing(self, event, eh):
        return super()._recvEventRing(event, eh, (self.ua.lContact,))

    def _late_offer_auth_info(self, body):
        """(Late offer, draft 13, UAS side): when this dialog accepted an
        eligible offerless authenticated INVITE (self.ua.late_offer_uas)
        and the 2xx carries the actual SDP late offer (a body), build the
        Authentication-Info: the accepted INVITE's Authorization
        UNMODIFIED plus the offer-proof computed over the EXACT offer
        octets about to be transmitted.  Returns a list of extra headers
        (empty when the extension is out of effect or the proof cannot
        be built: fail closed to the baseline 2xx, never a half-attached
        extension).  The transmitted offer/proof are remembered on the
        state for the dialog-ACK verification (the server binds to its
        OWN transmitted proof, not a client-supplied one)."""
        lo = self.ua.late_offer_uas
        if lo is None or body is None:
            return []
        try:
            offer = body.localStr(self.ua._wire_local_addr(),
                                  as_bytes = True)
            to_tag = self.ua.lUri.getTag()
            # The transcript contact is the 2xx Contact URL AS IT APPEARS
            # ON THE WIRE: the transport rewrites the my_address /
            # my_port placeholders to the actual local address during
            # serialization (SipURL.localStr).  The UAC derives the
            # transcript contact from the received 2xx via
            # str(contact.getUrl()) (the wire form), so both sides must
            # bind the rewritten URL -- not the un-rewritten lContact
            # placeholder.
            contact = str(self.ua.lContact.address.url.localStr(
                self.ua._wire_local_addr()))
            ai_wire, _proof = lo.build_auth_info(to_tag, contact, offer)
            lo.bind_2xx(to_tag, contact)
        except Exception:
            # fail closed: no offer-proof -> the 2xx carries no
            # extension parameters (the dialog is baseline for this
            # 2xx; a REQUIRED-policy UAC fails closed on its side).
            self.ua.late_offer_uas.release()
            return []
        from sippy.SipHeader import SipHeader
        # Build from the full "name: value" form so the body is a
        # SipGenericHF (a raw string body has no getCanName/localStr).
        return [SipHeader('Authentication-Info: %s' % ai_wire)]

    def _recvEventConnect(self, event, eh):
        cdata = self._getConnectData(event)
        if cdata is None:
            return None
        code, reason, body = cdata
        lo_headers = self._late_offer_auth_info(body)
        if lo_headers:
            eh = list(eh) + lo_headers if eh is not None else lo_headers
        self.ua.sendUasResponse(code, reason, body, (self.ua.lContact,), \
          extra_headers = eh, ack_wait = True)
        self._cancelExpireTimer()
        self.ua.startCreditTimer(event.rtime)
        self.ua.connect_ts = event.rtime
        return (self.ua.UasStatePreConnectNoWait, self.ua.conn_cbs, event.rtime, event.origin)

    def _recvEventPreConnect(self, event, eh):
        cdata = self._getConnectData(event)
        if cdata is None:
            return None
        code, reason, body = cdata
        lo_headers = self._late_offer_auth_info(body)
        if lo_headers:
            eh = list(eh) + lo_headers if eh is not None else lo_headers
        self.ua.sendUasResponse(code, reason, body, (self.ua.lContact,),
          extra_headers = eh, ack_wait = True)
        return (self.ua.UasStatePreConnect,)

    def _recvEventRedirect(self, event, eh):
        scode = super()._recvEventRedirect(event, eh)
        self._cancelExpireTimer()
        self.ua.setDisconnectTs(event.rtime)
        return (self.ua.UaStateFailed, self.ua.fail_cbs, event.rtime, event.origin, scode[0])

    def _recvEventFail(self, event, eh):
        scode = self._sendFailResponse(event, eh)
        self._cancelExpireTimer()
        self.ua.setDisconnectTs(event.rtime)
        return (self.ua.UaStateFailed, self.ua.fail_cbs, event.rtime, event.origin, scode[0])

    def _recvEventDisconnect(self, event, eh):
        #import sys, traceback
        #traceback.print_stack(file = sys.stdout)
        code, reason = self.ua.onEarlyUasDisconnect(event)
        self.ua.sendUasResponse(code, reason, extra_headers = eh)
        self._cancelExpireTimer()
        self.ua.setDisconnectTs(event.rtime)
        return (self.ua.UaStateDisconnected, self.ua.disc_cbs, event.rtime, event.origin, self.ua.last_scode)

    def cancel(self, rtime, req):
        nsev = self._cancel(rtime, req)
        if nsev is None:
            return
        newstate, event = nsev
        self._cancelExpireTimer()
        self.ua.changeState(newstate)
        self.ua.emitEvent(event)
