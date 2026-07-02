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

from sippy.UasStateGeneric import UasStateGeneric
from sippy.CCEvents import CCEventDisconnect, CCEventRing, CCEventConnect, CCEventFail, CCEventRedirect

class UasStateUpdating(UasStateGeneric):
    sname = 'Updating(UAS)'
    connected = True

    def _recvRequestInvite(self, req):
        req.sendResponse(491, 'Request Pending')
        return None

    def _recvRequestBye(self, req):
        self.ua.sendUasResponse(487, 'Request Terminated')
        req.sendResponse(200, 'OK')
        #print('BYE received in the Updating state, going to the Disconnected state')
        self.ua.cancelCreditTimer()
        return self._disconnectFromRequest(req)

    def _recvRequestRefer(self, req):
        if req.countHFs('refer-to') == 0:
            req.sendResponse(400, 'Bad Request')
            return None
        self.ua.sendUasResponse(487, 'Request Terminated')
        req.sendResponse(202, 'Accepted')
        also = req.getHFBody('refer-to').getCopy()
        self.ua.cancelCreditTimer()
        return self._disconnectFromRequest(req, also, copy_reason = False)

    recv_request_handlers = {
      'INVITE': _recvRequestInvite,
      'BYE': _recvRequestBye,
      'REFER': _recvRequestRefer,
    }

    def _recvEventConnect(self, event, eh):
        cdata = self._getConnectData(event)
        if cdata is None:
            return None
        code, reason, body = cdata
        self.ua.sendUasResponse(code, reason, body, (self.ua.lContact,), \
          extra_headers = eh)
        return (self.ua.UaStateConnected,)

    def _recvEventFail(self, event, eh):
        self.ua.rSDP = None
        self._sendFailResponse(event, eh)
        return (self.ua.UaStateConnected,)

    def _recvEventDisconnect(self, event, eh):
        self.ua.sendUasResponse(487, 'Request Terminated', extra_headers = eh)
        req = self.ua.genRequest('BYE', extra_headers = eh)
        self.ua.newTransaction(req)
        self.ua.cancelCreditTimer()
        self.ua.setDisconnectTs(event.rtime)
        return (self.ua.UaStateDisconnected, self.ua.disc_cbs, event.rtime, event.origin)

    recv_event_handlers = {
      CCEventRing: UasStateGeneric._recvEventRing,
      CCEventConnect: _recvEventConnect,
      CCEventRedirect: UasStateGeneric._recvEventRedirect,
      CCEventFail: _recvEventFail,
      CCEventDisconnect: _recvEventDisconnect,
    }

    def cancel(self, rtime, inreq):
        req = self.ua.genRequest('BYE')
        self.ua.newTransaction(req)
        self.ua.cancelCreditTimer()
        self.ua.setDisconnectTs(rtime)
        self.ua.changeState((self.ua.UaStateDisconnected, self.ua.disc_cbs, rtime, self.ua.origin))
        event = CCEventDisconnect(rtime = rtime, origin = self.ua.origin)
        if inreq is not None:
            try:
                event.reason_rfc3326 = inreq.getHFBody('reason')
            except:
                pass
        self.ua.emitEvent(event)
