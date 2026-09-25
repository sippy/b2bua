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

from sippy.SipHeader import SipHeader
from sippy.SipRAck import SipRAck
from sippy.SipAddress import SipAddress
from sippy.SipRoute import SipRoute
from sippy.UaStateGeneric import UaStateGeneric
from sippy.UaStateDisconnected import UaStateDisconnected
from sippy.UaStateFailed import UaStateFailed
from sippy.UaStateDead import UaStateDead
from sippy.UacStateCancelling import UacStateCancelling
from sippy.CCEvents import CCEventRing, CCEventConnect, CCEventFail, CCEventRedirect, \
  CCEventDisconnect, CCEventPreConnect, CCEventUpdate
from sippy.Exceptions.SdpParseError import SdpHandlingErrors

class UacStateProgressing(UaStateGeneric):
    sname = 'Progressing(UAC)'
    triedauth = False
    _tr_done = False

    def _responseMediaDone(self, resp, event, body, ex = None):
        if self.ua is None:
            return
        if isinstance(self.ua.state, (UaStateDisconnected, UaStateFailed, \
          UaStateDead, UacStateCancelling)):
            # The dialog is already gone; the delayed media update is
            # no longer relevant.
            return
        if ex is None:
            # The state was already changed when the response was
            # processed; just complete the delayed media update.
            self.ua.delayed_remote_sdp_update(event, body)
            return
        if isinstance(ex, SdpHandlingErrors):
            scode, r = (ex.code, ex.msg), ex.getReason()
        else:
            scode, r = (502, 'Bad Gateway'), None
        event = CCEventFail(scode, rtime = resp.rtime, origin = self.ua.origin)
        event.reason_rfc3326 = r
        code = resp.getSCode()[0]
        if code < 200:
            self.ua.global_config['_sip_tm'].cancelTransaction(self.ua.tr)
        else:
            if (t := self.ua.pending_tr) is not None:
                assert t.uack, f'{t.uack=} {t.state=}'
                try:
                    self.ua.global_config['_sip_tm'].sendACK(t)
                except Exception as ex:
                    ex.add_note(f'{t.state=}')
                    raise
                self.ua.pending_tr = None
            if code < 300:
                self.genBYE()
        self.ua.setDisconnectTs(resp.rtime)
        newstate = (self.ua.UaStateFailed, self.ua.fail_cbs, resp.rtime, self.ua.origin, scode[0])
        self.ua.changeState(newstate)
        self.ua.emitEvent(event)

    def _recvProvisionalResponse(self, resp, tr, body, code, scode):
        tag = resp.getHFBody('to').getTag()
        self.ua.rUri.setTag(tag)
        if resp.countHFs('rseq') > 0:
            rseq = resp.getHFBody('rseq').getNum()
            cseq = resp.getHFBody('cseq')
            req = self.ua.genRequest('PRACK', self.ua.lSDP, self.ua.auth)
            rack = SipRAck(rseq = rseq, cseq = cseq.cseq, method = cseq.method)
            req.appendHeader(SipHeader(name = 'rack', body = rack))
            if not tr.checkRSeq(rseq):
                # This is a PRACK that we didn't expect.
                return False
            self.ua.newTransaction(req)
        event = CCEventRing(scode, rtime = resp.rtime, origin = self.ua.origin)
        cb = partial(self._responseMediaDone, resp, event)
        if self.ua.p1xx_ts is None:
            self.ua.p1xx_ts = resp.rtime
        if self.procRemoteSdpUpdate(event, body, resp, callback = cb):
            if self.ua.state != self:
                # The media-failure callback has already changed the
                # state; don't override it.
                return False
            return True
        self.ua.equeue.append(event)
        return True

    def recvResponse(self, resp, tr):
        body = resp.getBody()
        code, reason = resp.getSCode()
        scode = (code, reason, body)
        if code > 180:
            # the 100 Trying can be processed later than 180 Ringing
            self.ua.last_scode = code
        if code > 100 and code < 300:
            # the route set must be ready for sending the PRACK, ACK, BYE
            self.updateRoutes(resp)
        if code < 200:
            self._recvProvisionalResponse(resp, tr, body, code, scode)
            return None
        self._tr_done = True
        self.ua.cancelExpireTimer()
        if code >= 200 and code < 300:
            tag = resp.getHFBody('to').getTag()
            if tag == None:
                print('tag-less 200 OK, disconnecting')
                scode = (502, 'Bad Gateway')
                self.ua.equeue.append(CCEventFail(scode, rtime = resp.rtime, origin = self.ua.origin))
                # Generate and send BYE
                self.genBYE()
                self.ua.setDisconnectTs(resp.rtime)
                return (self.ua.UaStateFailed, self.ua.fail_cbs, resp.rtime, self.ua.origin, scode[0])
            self.ua.rUri.setTag(tag)
            if not self.ua.late_media or body is None:
                self.ua.late_media = False
                event = CCEventConnect(scode, rtime = resp.rtime, origin = self.ua.origin)
                self.ua.startCreditTimer(resp.rtime)
                self.ua.connect_ts = resp.rtime
                rval = (self.ua.UaStateConnected, self.ua.conn_cbs, resp.rtime, self.ua.origin)
            else:
                event = CCEventPreConnect(scode, rtime = resp.rtime, origin = self.ua.origin)
                tr.uack = True
                self.ua.pending_tr = tr
                rval = (self.ua.UaStateConnected,)
            cb = partial(self._responseMediaDone, resp, event)
            if self.procRemoteSdpUpdate(event, body, resp, callback = cb):
                if self.ua.state != self:
                    # The media-failure callback has already changed the
                    # state; don't override it.
                    return None
                return rval
            self.ua.equeue.append(event)
            return rval
        if code in (301, 302) and resp.countHFs('contact') > 0:
            scode = (code, reason, body, (resp.getHFBody('contact').getUri().getCopy(),))
            event = CCEventRedirect(scode, rtime = resp.rtime, origin = self.ua.origin)
        elif code == 300 and resp.countHFs('contact') > 0:
            redirects = tuple(x.getUri().getCopy() for x in resp.getHFBodys('contact'))
            scode = (code, reason, body, redirects)
            event = CCEventRedirect(scode, rtime = resp.rtime, origin = self.ua.origin)
        else:
            event = CCEventFail(scode, rtime = resp.rtime, origin = self.ua.origin)
            if self.ua.pass_auth:
                if code == 401 and resp.countHFs('www-authenticate') != 0:
                    event.challenges = [x.getCopy() for x in resp.getHFs('www-authenticate')]
                elif code == 407 and resp.countHFs('proxy-authenticate') != 0:
                    event.challenges = [x.getCopy() for x in resp.getHF('proxy-authenticate')]
        try:
            event.reason_rfc3326 = resp.getHFBody('reason')
        except:
            pass
        self.ua.equeue.append(event)
        self.ua.setDisconnectTs(resp.rtime)
        return (self.ua.UaStateFailed, self.ua.fail_cbs, resp.rtime, self.ua.origin, code)

    def genBYE(self):
        req = self.ua.genRequest('BYE')
        self.ua.newTransaction(req)

    def _recvEventDisconnectFailRedirect(self, event, eh):
        if not self._tr_done:
            self.ua.global_config['_sip_tm'].cancelTransaction(self.ua.tr, extra_headers = event.getExtraHeaders())
        self.ua.cancelExpireTimer()
        self.ua.cancelNoProgressTimer()
        self.ua.cancelNoReplyTimer()
        self.ua.setDisconnectTs(event.rtime)
        return (self.ua.UacStateCancelling, self.ua.disc_cbs, event.rtime, event.origin, self.ua.last_scode)

    def _recvEventUpdate(self, event, eh):
        body = event.getData()
        if body is not None and self.ua.lSDP is not None and \
          self.ua.lSDP.localStr('127.0.0.1') == body.localStr('127.0.0.1'):
            return None
        event.on_media_failure = partial(self._localMediaFailure, event)
        if self.procLocalSdpUpdate(event, body):
            return None
        req = self.ua.genRequest('UPDATE', body, extra_headers = eh)
        self.ua.lSDP = body
        self.ua.newTransaction(req)
        return None

    recv_event_handlers = {
      CCEventFail: _recvEventDisconnectFailRedirect,
      CCEventRedirect: _recvEventDisconnectFailRedirect,
      CCEventDisconnect: _recvEventDisconnectFailRedirect,
      CCEventUpdate: _recvEventUpdate,
    }

    def updateRoutes(self, resp):
        if resp.countHFs('contact') > 0:
            self.ua.rTarget = resp.getHFBody('contact').getUrl().getCopy()
        self.ua.routes = [x.getCopy() for x in resp.getHFBodys('record-route')]
        self.ua.routes.reverse()
        if len(self.ua.routes) > 0:
            if not self.ua.routes[0].getUrl().lr:
                self.ua.routes.append(SipRoute(address = SipAddress(url = self.ua.rTarget)))
                self.ua.rTarget = self.ua.routes.pop(0).getUrl()
                self.ua.rAddr = self.ua.rTarget.getTAddr()
            elif self.ua.outbound_proxy != None:
                self.ua.routes.append(SipRoute(address = SipAddress(url = self.ua.rTarget)))
                self.ua.rTarget = self.ua.routes[0].getUrl().getCopy()
                self.ua.rTarget.lr = False
                self.ua.rTarget.other = tuple()
                self.ua.rTarget.headers = tuple()
            else:
                self.ua.rAddr = self.ua.routes[0].getTAddr()
        else:
            self.ua.rAddr = self.ua.rTarget.getTAddr()
