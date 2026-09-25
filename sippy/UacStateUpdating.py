# Copyright (c) 2003-2005 Maxim Sobolev. All rights reserved.
# Copyright (c) 2006-2016 Sippy Software, Inc. All rights reserved.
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

from functools import partial

from sippy.SipHeader import SipHeader
from sippy.SipReason import SipReason
from sippy.UaStateGeneric import UaStateGeneric
from sippy.CCEvents import CCEventDisconnect, CCEventRing, CCEventConnect, CCEventFail, CCEventRedirect, CCEventPreConnect
from sippy.Exceptions.SdpParseError import SdpHandlingErrors

class UacStateUpdating(UaStateGeneric):
    sname = 'Updating(UAC)'
    triedauth = False
    connected = True
    _tr_done = False

    def _recvRequestInvite(self, req, sip_t):
        req.sendResponse(491, 'Request Pending')
        return None

    def _recvRequestBye(self, req):
        if not self._tr_done:
            self.ua.global_config['_sip_tm'].cancelTransaction(self.ua.tr)
        req.sendResponse(200, 'OK')
        #print('BYE received in the Updating state, going to the Disconnected state')
        self.ua.cancelCreditTimer()
        return self._disconnectFromRequest(req)

    recv_request_handlers = {
      'INVITE': _recvRequestInvite,
      'BYE': _recvRequestBye,
    }

    def _responseMediaDone(self, resp, event, body, ex = None):
        if self.ua is None or self.ua.state != self:
            return
        if ex is None:
            # The state was still Updating while the media update was
            # pending; move to Connected now so that the event (and the
            # application's response to it) is processed by the right
            # state.
            self.ua.changeState((self.ua.UaStateConnected,))
            self.ua.delayed_remote_sdp_update(event, body)
            return
        if isinstance(ex, SdpHandlingErrors):
            event = CCEventFail((502, 'Bad Gateway'), rtime = resp.rtime)
            event.reason_rfc3326 = SipReason(protocol = 'SIP', cause = 502,
              reason = 'Malformed SDP Body received from downstream')
            disconnect_reason = SipReason(protocol = 'SIP', cause = 500,
              reason = 'Fatal Dialog Refresh Error')
            newstate = self.updateFailed(event, bye_reason = ex.getReason(),
              disconnect_reason = disconnect_reason)
        else:
            event = CCEventFail((502, 'Bad Gateway'), rtime = resp.rtime)
            event.setWarning('Malformed SDP Body received from ' \
              'downstream: "%s"' % str(ex))
            newstate = self.updateFailed(event)
        self.ua.changeState(newstate)
        self.ua.emitPendingEvents()

    def recvResponse(self, resp, tr):
        body = resp.getBody()
        code, reason = resp.getSCode()
        scode = (code, reason, body)
        if code < 200:
            if code != 100:
                self.ua.equeue.append(CCEventRing(scode, rtime = resp.rtime, origin = self.ua.origin))
            return None
        self._tr_done = True
        if code < 300:
            if not self.ua.late_media or body is None:
                event = CCEventConnect(scode, rtime = resp.rtime, origin = self.ua.origin)
            else:
                event = CCEventPreConnect(scode, rtime = resp.rtime, origin = self.ua.origin)
                tr.uack = True
                self.ua.pending_tr = tr
            cb = partial(self._responseMediaDone, resp, event)
            if self.procRemoteSdpUpdate(event, body, resp, callback = cb):
                return None
            self.ua.equeue.append(event)
            return (self.ua.UaStateConnected,)
        try:
            reason_rfc3326 = resp.getHFBody('reason')
        except:
            reason_rfc3326 = None
        if code in (301, 302) and resp.countHFs('contact') > 0:
            scode = (code, reason, body, (resp.getHFBody('contact').getUri().getCopy(),))
            event = CCEventRedirect(scode, rtime = resp.rtime, origin = self.ua.origin)
        elif code == 300 and resp.countHFs('contact') > 0:
            redirects = tuple(x.getUri().getCopy() for x in resp.getHFBodys('contact'))
            scode = (code, reason, body, redirects)
            event = CCEventRedirect(scode, rtime = resp.rtime, origin = self.ua.origin)
        else:
            self.ua.lSDP = None
            event = CCEventFail(scode, rtime = resp.rtime, origin = self.ua.origin)
        event.reason_rfc3326 = reason_rfc3326

        if code in (408, 481):
            # If the response for a request within a dialog is a 481
            # (Call/Transaction Does Not Exist) or a 408 (Request Timeout), the
            # UAC SHOULD terminate the dialog.  A UAC SHOULD also terminate a
            # dialog if no response at all is received for the request (the
            # client transaction would inform the TU about the timeout.)
            return self.updateFailed(event)

        self.ua.equeue.append(event)
        return (self.ua.UaStateConnected,)

    def updateFailed(self, event, bye_reason = None, disconnect_reason = None):
        self.ua.equeue.append(event)
        if bye_reason is None:
            bye_extra_headers = event.getExtraHeaders()
        else:
            bye_extra_headers = (SipHeader(body = bye_reason),)
        req = self.ua.genRequest('BYE', extra_headers = bye_extra_headers)
        self.ua.newTransaction(req)
        self.ua.cancelCreditTimer()
        self.ua.setDisconnectTs(event.rtime)
        disconnect_event = CCEventDisconnect(rtime = event.rtime, origin = self.ua.origin)
        disconnect_event.reason_rfc3326 = disconnect_reason
        self.ua.equeue.append(disconnect_event)
        return (self.ua.UaStateDisconnected, self.ua.disc_cbs, event.rtime, event.origin)

    def _recvEventDisconnectFailRedirect(self, event, eh):
        if not self._tr_done:
            self.ua.global_config['_sip_tm'].cancelTransaction(self.ua.tr)
        req = self.ua.genRequest('BYE', extra_headers = event.getExtraHeaders())
        self.ua.newTransaction(req)
        self.ua.cancelCreditTimer()
        self.ua.setDisconnectTs(event.rtime)
        return (self.ua.UaStateDisconnected, self.ua.disc_cbs, event.rtime, event.origin)

    recv_event_handlers = {
      CCEventDisconnect: _recvEventDisconnectFailRedirect,
      CCEventFail: _recvEventDisconnectFailRedirect,
      CCEventRedirect: _recvEventDisconnectFailRedirect,
    }

    def onStateChange(self, newstate):
        if newstate != self.ua.UaStateConnected and self.ua.pending_tr is not None:
            self.ua.global_config['_sip_tm'].sendACK(self.ua.pending_tr)
            self.ua.pending_tr = None
