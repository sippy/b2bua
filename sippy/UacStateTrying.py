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

from sippy.Time.Timeout import TimeoutAbsMono
from sippy.UacStateProgressing import UacStateProgressing
from sippy.CCEvents import CCEventRing, CCEventFail, CCEventRedirect, CCEventDisconnect

class UacStateTrying(UacStateProgressing):
    sname = 'Trying(UAC)'

    def _responseMediaDone(self, resp, newstate, event, body, ex = None):
        if newstate is None:
            code, reason = resp.getSCode()
            newstate = (self.ua.UacStateRinging, self.ua.ring_cbs, resp.rtime, self.ua.origin, code)
        super()._responseMediaDone(resp, newstate, event, body, ex = ex)

    def recvResponse(self, resp, tr):
        body = resp.getBody()
        code, reason = resp.getSCode()
        self.ua.last_scode = code
        et_started = False
        if self.ua.cancelNoReplyTimer():
            if code == 100 and self.ua._np_mtime is not None:
                self.ua.no_progress_timer = TimeoutAbsMono(self.ua.no_progress_expires, self.ua._np_mtime)
            elif code < 200 and self.ua._ex_mtime is not None:
                self.ua.startExpireTimer(resp.rtime)
                et_started = True
        if code == 100:
            if self.ua.p100_ts == None:
                self.ua.p100_ts = resp.rtime
            scode = (code, reason, body)
            self.ua.equeue.append(CCEventRing(scode, rtime = resp.rtime, origin = self.ua.origin))
            return None
        if self.ua.cancelNoProgressTimer():
            if code < 200 and self.ua._ex_mtime is not None and not et_started:
                self.ua.startExpireTimer(resp.rtime)
                et_started = True
        if code < 200:
            self.ua.updateRouting(resp)
            scode = (code, reason, body)
            if self._recvProvisionalResponse(resp, tr, body, code, scode):
                return (self.ua.UacStateRinging, self.ua.ring_cbs, resp.rtime, self.ua.origin, code)
            return None
        return super().recvResponse(resp, tr)

    def _recvEventDisconnectFailRedirect(self, event, eh):
        self.ua.cancelNoProgressTimer()
        self.ua.cancelNoReplyTimer()
        return super()._recvEventDisconnectFailRedirect(event, eh)

    recv_event_handlers = UacStateProgressing.recv_event_handlers.copy()
    recv_event_handlers.update({
      CCEventFail: _recvEventDisconnectFailRedirect,
      CCEventRedirect: _recvEventDisconnectFailRedirect,
      CCEventDisconnect: _recvEventDisconnectFailRedirect,
    })
