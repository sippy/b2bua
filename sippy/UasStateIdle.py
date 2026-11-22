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

from sippy.Time.Timeout import TimeoutAbsMono
from sippy.UasStateProgressing import UasStateProgressing
from sippy.CCEvents import CCEventTry, CCEventDisconnect, CCEventFail
from sippy.SipContact import SipContact
from sippy.SipCSeq import SipCSeq
from sippy.SipFrom import SipFrom
from sippy.SipTo import SipTo
from sippy.SipHeader import SipHeader
from sippy.SipTransactionManager import TRYING, RINGING
from sippy.Exceptions.SdpParseError import SdpHandlingErrors

class UasStateIdle(UasStateProgressing):
    sname = 'Idle(UAS)'

    def _inviteMediaDone(self, req, event, sip_t, body, ex = None):
        if self.ua is None or self.ua.state != self or sip_t.state not in (TRYING, RINGING):
            return
        if ex is not None:
            if isinstance(ex, SdpHandlingErrors):
                resp, er = (ex.code, ex.msg), ex.getReason()
            else:
                resp, er = (502, 'Bad Gateway'), None
            event = CCEventFail(resp, rtime = req.rtime, origin = self.ua.origin)
            eh = None if er is None else (SipHeader(body = er),)
            newstate = self._recvEventFail(event, eh)
            self.ua.changeState(newstate)
            self.ua.emitEvent(event)
            return
        # Move to Trying before delivering the Try event to the application.
        self.ua.changeState((self.ua.UasStateTrying,), sip_t)
        self.ua.delayed_remote_sdp_update(event, body)

    def recvRequest(self, req, sip_t):
        if req.getMethod() != 'INVITE':
            #print('wrong request %s in the Trying state' % req.getMethod())
            return None
        self.ua.origin = 'caller'
        #print('INVITE received in the Idle state, going to the Trying state')
        self.ua.uasResp = req.genResponse(100, 'Trying', server = self.ua.local_ua)
        self.ua.lCSeq = SipCSeq.genRandCSeq()
        if self.ua.lContact == None:
            self.ua.lContact = SipContact()
        self.ua.rTarget = req.getHFBody('contact').getUrl().getCopy()
        self.ua.updateRouting(self.ua.uasResp, update_rtarget = False, reverse_routes = False)
        self.ua.rAddr0 = self.ua.rAddr
        self.ua.global_config['_sip_tm'].sendResponse(self.ua.uasResp, lossemul = self.ua.uas_lossemul)
        self.ua.uasResp.getHFBody('to').setTag(self.ua.lTag)
        self.ua.lUri = SipFrom(address = self.ua.uasResp.getHFBody('to').getUri())
        self.ua.rUri = SipTo(address = self.ua.uasResp.getHFBody('from').getUri())
        self.ua.cId = self.ua.uasResp.getHFBody('call-id')
        self.ua.global_config['_sip_tm'].regConsumer(self.ua, str(self.ua.cId), compact = self.ua.compact_sip)
        if req.countHFs('authorization') == 0:
            auth = None
        else:
            auth = req.getHFBody('authorization').getCopy()
        body = req.getBody()
        self.ua.branch = req.getHFBody('via').getBranch()
        event = CCEventTry((self.ua.cId, self.ua.rUri.getUrl().username, req.getRURI().username, body, auth, \
          self.ua.rUri.getUri().name), rtime = req.rtime, origin = self.ua.origin)
        # Expose the parsed request on the event so the call
        # controller can reach the request line (method), request URI and
        # the retained wire octets.  Additive attribute only.
        event.request = req
        try:
            event.reason_rfc3326 = req.getHFBody('reason')
        except:
            pass
        try:
            event.max_forwards = req.getHFBody('max-forwards').getNum()
        except:
            pass
        if self.ua.expire_time != None:
            self.ua._ex_mtime = req.rtime.getOffsetCopy(self.ua.expire_time)
        if self.ua.no_progress_time is not None and (self.ua.expire_time is None or self.ua.no_progress_time < self.ua.expire_time):
            self.ua._np_mtime = event.rtime.getOffsetCopy(self.ua.no_progress_time)
        if self.ua._np_mtime is not None:
            self.ua.no_progress_timer = TimeoutAbsMono(self.ua.no_progress_expires, self.ua._np_mtime)
        elif self.ua._ex_mtime is not None:
            self.ua.startExpireTimer(req.rtime)
        self.ua.setup_ts = req.rtime
        cb = partial(self._inviteMediaDone, req, event, sip_t)
        if self.procRemoteSdpUpdate(event, body, req, callback = cb):
            sip_t.cancel_cb = self.cancel
            return None
        self.ua.equeue.append(event)
        return (self.ua.UasStateTrying,)

    recv_event_handlers = {
      CCEventDisconnect: UasStateProgressing._recvEventDisconnect,
    }
