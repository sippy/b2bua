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

from functools import partial

from sippy.CCEvents import CCEventDisconnect, CCEventFail, CCEventInfo, CCEventRedirect, CCEventUpdate
from sippy.Exceptions.SdpParseError import SdpHandlingErrors
from sippy.SipAlso import SipAlso
from sippy.SipAddress import SipAddress
from sippy.SipHeader import SipHeader
from sippy.SipReferTo import SipReferTo
from sippy.SipReferredBy import SipReferredBy

class UaStateGeneric(object):
    sname = 'Generic'
    ua = None
    connected = False
    dead = False
    recv_event_handlers = {}
    recv_request_handlers = {}

    def __init__(self, ua):
        self.ua = ua

    def recvRequest(self, req, sip_t):
        method = req.getMethod()
        handler = self.recv_request_handlers.get(method)
        if handler is not None:
            if method == 'INVITE':
                return handler(self, req, sip_t)
            return handler(self, req)
        return None

    def recvACK(self, req):
        return None

    def recvResponse(self, resp, tr):
        return None

    def recvEvent(self, event):
        handler = self.recv_event_handlers.get(event.__class__)
        if handler is not None:
            return handler(self, event, event.getExtraHeaders())
        return None

    def _runSdpUpdate(self, hook, body, callback):
        # Hooks may complete inline or asynchronously. Consume completion before
        # invoking user code, and never reinterpret a callback exception as a
        # second media failure.
        completed = False

        def done(*args, **kwargs):
            nonlocal completed
            if completed:
                return
            completed = True
            return callback(*args, **kwargs)

        try:
            result = hook(body, done)
        except Exception as ex:
            if completed:
                raise
            done(None, ex = ex)
            return None
        if completed:
            return None
        if result is not None:
            completed = True
        return result

    def procLocalSdpUpdate(self, event, body, callback = None):
        if body is None or self.ua.on_local_sdp_change is None:
            return False
        if not self.ua.should_update_local_sdp(body):
            return False
        cb = partial(self.ua.delayed_local_sdp_update, event) if callback is None else callback
        return self._runSdpUpdate(self.ua.on_local_sdp_change, body, cb) is None

    def procRemoteSdpUpdate(self, event, body, msg, callback = None):
        if body is None:
            self.ua.rSDP = None
            return False
        if self.ua.on_remote_sdp_change is not None:
            cb = partial(self.ua.delayed_remote_sdp_update, event) if callback is None else callback
            body = self._runSdpUpdate(self.ua.filter_remote_sdp, body, cb)
            if body is None:
                return True
        self.ua.rSDP = body.getCopy()
        return False

    def _lateMediaFailure(self, event, body, ex):
        if self.ua is None or self.ua.state is not self:
            return
        if isinstance(ex, SdpHandlingErrors):
            failure = CCEventFail((ex.code, ex.msg), rtime = event.rtime, origin = self.ua.origin)
            failure.reason_rfc3326 = ex.getReason()
        else:
            failure = CCEventFail((502, 'Bad Gateway'), rtime = event.rtime, origin = self.ua.origin)
            failure.setWarning(str(ex))
        # A final INVITE response has already been sent/received: terminate the
        # dialog, including any pending outbound ACK, and notify the other leg.
        self.ua.recvEvent(failure)
        self.ua.emitEvent(failure)

    def _getRequestAlso(self, req):
        if req.countHFs('also') > 0:
            return req.getHFBody('also').getCopy()
        return None

    def _disconnectFromRequest(self, req, also = None, copy_reason = True):
        event = CCEventDisconnect(also, rtime = req.rtime, origin = self.ua.origin)
        if copy_reason:
            try:
                event.reason_rfc3326 = req.getHFBody('reason')
            except:
                pass
        self.ua.equeue.append(event)
        self.ua.setDisconnectTs(req.rtime)
        return (self.ua.UaStateDisconnected, self.ua.disc_cbs, req.rtime, self.ua.origin)

    def _recvRequestInvitePending(self, req, sip_t):
        req.sendResponse(491, 'Request Pending')
        return None

    def _recvRequestBye(self, req):
        req.sendResponse(200, 'OK')
        #print('BYE received in the Connected state, going to the Disconnected state')
        also = self._getRequestAlso(req)
        self.ua.cancelCreditTimer()
        return self._disconnectFromRequest(req, also)

    def _recvRequestInfo(self, req):
        req.sendResponse(200, 'OK')
        event = CCEventInfo(req.getBody(), rtime = req.rtime, origin = self.ua.origin)
        try:
            event.reason_rfc3326 = req.getHFBody('reason')
        except:
            pass
        self.ua.equeue.append(event)
        return None

    def _recvRequestOptions(self, req):
        req.sendResponse(200, 'OK')
        return None

    def _updateMediaDone(self, req, resp, lbody, event, body, ex = None):
        if self.ua is None or self.ua.state != self:
            req.sendResponse(487, 'Request Terminated')
            return
        er = None
        if ex is not None:
            if isinstance(ex, SdpHandlingErrors):
                resp, er = (ex.code, ex.msg), ex.getReason()
            else:
                resp = (502, 'Bad Gateway')
        req.sendResponse(*resp, body = lbody if ex is None else None, ext_reason = er)
        if ex is None:
            self.ua.delayed_remote_sdp_update(event, body)

    def _recvRequestUpdate(self, req):
        body = req.getBody()
        resp = (200, 'OK')
        lbody = None if body is None else self.ua.lSDP
        if body is not None:
            event = CCEventUpdate(body, rtime = req.rtime, origin = self.ua.origin)
            cb = partial(self._updateMediaDone, req, resp, lbody, event)
            if self.procRemoteSdpUpdate(event, body, req, callback = cb):
                return None
            self.ua.equeue.append(event)
        req.sendResponse(*resp, body = lbody)
        return None

    def _recvEventDisconnectFailRedirect(self, event, eh, redirect = None):
        #print('event', event, 'received in the Connected state sending BYE')
        if redirect is not None and self.ua.useRefer:
            req = self.ua.genRequest('REFER', extra_headers = eh)
            also = SipReferTo(address = redirect)
            req.appendHeader(SipHeader(name = 'refer-to', body = also))
            rby = SipReferredBy(address = SipAddress(url = self.ua.lUri.getUrl()))
            req.appendHeader(SipHeader(name = 'referred-by', body = rby))
            self.ua.newTransaction(req, resp_cb = self.rComplete)
        else:
            req = self.ua.genRequest('BYE', extra_headers = eh)
            if redirect is not None:
                also = SipAlso(address = redirect)
                req.appendHeader(SipHeader(name = 'also', body = also))
            self.ua.newTransaction(req)
        self.ua.cancelCreditTimer()
        self.ua.setDisconnectTs(event.rtime)
        return (self.ua.UaStateDisconnected, self.ua.disc_cbs, event.rtime, event.origin)

    def _recvEventDisconnect(self, event, eh):
        return self._recvEventDisconnectFailRedirect(event, eh, event.getData())

    def _recvEventFail(self, event, eh):
        return self._recvEventDisconnectFailRedirect(event, eh)

    def _recvEventRedirect(self, event, eh):
        redirect = None
        redirects = event.getData()
        if redirects is not None:
            redirect = redirects[0]
        return self._recvEventDisconnectFailRedirect(event, eh, redirect)

    def _recvEventInfo(self, event, eh):
        body = event.getData()
        req = self.ua.genRequest('INFO', body, extra_headers = eh)
        self.ua.newTransaction(req)
        return None

    def _localMediaFailure(self, event, body, ex, newstate = None):
        if self.ua is None or self.ua.state != self:
            return
        if isinstance(ex, SdpHandlingErrors):
            _event = CCEventFail((ex.code, ex.msg), rtime = event.rtime)
            _event.reason_rfc3326 = ex.getReason()
        else:
            _event = CCEventFail((502, 'Bad Gateway'), rtime = event.rtime)
            _event.setWarning(str(ex))
        self.ua.equeue.append(_event)
        if newstate is not None:
            self.ua.changeState(newstate)
        self.ua.emitPendingEvents()

    def rComplete(self, resp):
        req = self.ua.genRequest('BYE')
        self.ua.newTransaction(req)

    def cancel(self, rtime, req):
        return None

    def onStateChange(self, newstate):
        pass

    def __str__(self):
        return self.sname
