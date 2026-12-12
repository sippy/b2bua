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

from sippy.Time.Timeout import Timeout
from sippy.UaStateGeneric import UaStateGeneric
from sippy.SipMaxForwards import SipMaxForwards
from sippy.SipHeader import SipHeader
from sippy.CCEvents import CCEventDisconnect, CCEventFail, CCEventRedirect, CCEventUpdate, CCEventInfo, CCEventConnect
from sippy.SdpBody import SdpBody
from sippy.SipTransactionManager import TRYING, RINGING
from sippy.Exceptions.SdpParseError import SdpHandlingErrors

class UaStateConnected(UaStateGeneric):
    sname = 'Connected'
    triedauth = None
    keepalives = None
    ka_tr = None
    connected = True

    def __init__(self, ua):
        self.keepalives = 0
        self.ka_tr = None
        super().__init__(ua)
        self.ua.branch = None
        if self.ua.kaInterval > 0:
            Timeout(self.keepAlive, self.ua.kaInterval)

    def _recvRequestRefer(self, req):
        if req.countHFs('refer-to') == 0:
            req.sendResponse(400, 'Bad Request')
            return None
        req.sendResponse(202, 'Accepted')
        also = req.getHFBody('refer-to').getCopy()
        self.ua.equeue.append(CCEventDisconnect(also, rtime = req.rtime, origin = self.ua.origin))
        self.ua.recvEvent(CCEventDisconnect(rtime = req.rtime, origin = self.ua.origin))
        return None

    def _inviteMediaDone(self, req, event, sip_t, body, ex = None):
        if sip_t.state not in (TRYING, RINGING):
            return
        if self.ua is None or self.ua.state != self:
            req.sendResponse(487, 'Request Terminated')
            return
        if ex is not None:
            if isinstance(ex, SdpHandlingErrors):
                resp, er = (ex.code, ex.msg), ex.getReason()
            else:
                resp, er = (502, 'Bad Gateway'), None
            req.sendResponse(*resp, ext_reason = er)
            self.ua.uasResp = None
            return
        # The state was still Connected while the media update was
        # pending; move to Updating now so that the events from the
        # application (and the 200 they trigger for the re-INVITE)
        # are processed by the right state.
        self.ua.changeState((self.ua.UasStateUpdating,), sip_t)
        self.ua.delayed_remote_sdp_update(event, body)

    def _recvRequestInvite(self, req, sip_t):
        self.ua.uasResp = req.genResponse(100, 'Trying', server = self.ua.local_ua)
        self.ua.global_config['_sip_tm'].sendResponse(self.ua.uasResp)
        body = req.getBody()
        if body is None:
            # Some brain-damaged stacks use body-less re-INVITE as a means
            # for putting session on hold. Quick and dirty hack to make this
            # scenario working.
            body = self.ua.rSDP
            if body is not None and body.getType() == 'application/sdp':
                body = body.getCopy()
                body.parse()
            if body is None or not isinstance(body.content, SdpBody):
                req.sendResponse(488, 'Not Acceptable Here')
                return None
            for sect in body.content.sections:
                sect.c_header.addr = '0.0.0.0'
        elif (self.ua.rSDP is not None and
              self.ua.rSDP.localStr(as_bytes=True) == body.localStr(as_bytes=True)):
            self.ua.sendUasResponse(200, 'OK', self.ua.lSDP, (self.ua.lContact,))
            return None
        event = CCEventUpdate(body, rtime = req.rtime, origin = self.ua.origin)
        self.ua.onReinvite(req, event)
        try:
            event.reason_rfc3326 = req.getHFBody('reason')
        except:
            pass
        try:
            event.max_forwards = req.getHFBody('max-forwards').getNum()
        except:
            pass
        cb = partial(self._inviteMediaDone, req, event, sip_t)
        if self.procRemoteSdpUpdate(event, body, req, callback = cb):
            return None
        self.ua.equeue.append(event)
        return (self.ua.UasStateUpdating,)

    recv_request_handlers = {
      'REFER': _recvRequestRefer,
      'INVITE': _recvRequestInvite,
      'BYE': UaStateGeneric._recvRequestBye,
      'INFO': UaStateGeneric._recvRequestInfo,
      'OPTIONS': UaStateGeneric._recvRequestOptions,
      'UPDATE': UaStateGeneric._recvRequestOptions,
    }

    def _recvEventUpdate(self, event, eh):
        body = event.getData()
        fake_laddr = (('127.0.0.1', None), None)
        if (self.ua.lSDP is not None and body is not None and
            self.ua.lSDP.localStr(fake_laddr, as_bytes=True) == body.localStr(fake_laddr, as_bytes=True)):
            if self.ua.rSDP is not None:
                self.ua.equeue.append(CCEventConnect((200, 'OK', self.ua.rSDP.getCopy()), \
                    rtime = event.rtime, origin = event.origin))
            else:
                self.ua.equeue.append(CCEventConnect((200, 'OK', None), rtime = event.rtime, \
                  origin = event.origin))
            return None
        event.on_media_failure = partial(self._localMediaFailure, event)
        if self.procLocalSdpUpdate(event, body):
            return None
        if event.max_forwards is not None:
            if event.max_forwards <= 0:
                self.ua.equeue.append(CCEventFail((483, 'Too Many Hops'), rtime = event.rtime))
                return None
            max_forwards_hf = SipMaxForwards(number = event.max_forwards - 1)
        else:
            max_forwards_hf = None
        req = self.ua.genRequest('INVITE', body, extra_headers = eh, \
          max_forwards = max_forwards_hf)
        self.ua.lSDP = body
        self.ua.newUacTransaction(req, req_extra_headers = eh)
        return (self.ua.UacStateUpdating,)

    def _recvEventConnect(self, event, eh):
        if self.ua.pending_tr is None:
            return None
        self.ua.cancelExpireTimer()
        code, reason, body = event.getData()
        if self.procLocalSdpUpdate(event, body):
            return None
        self.ua.cancelCreditTimer() # prevent timer leak on body-less re-INVITE
        self.ua.startCreditTimer(event.rtime)
        self.ua.connect_ts = event.rtime
        self.ua.lSDP = body
        self.ua.pending_tr.ack.setBody(body)
        # (Late offer, draft 13, UAC side): the dialog ACK carries the
        # accepted INVITE's Authorization UNMODIFIED (the same nc and
        # the same cnonce are REUSED -- no new challenge, no new client
        # nonce) plus the answer-proof, computed over the verified
        # offer/proof and the EXACT answer octets about to be
        # transmitted.  Fail closed: if the answer-proof cannot be
        # built, the ACK goes out body-less (no media) and the leg is
        # torn down.
        lo = self.ua._late_offer_uac
        if lo is not None and body is not None:
            self.ua._late_offer_uac = None
            try:
                answer = body.localStr(self.ua._wire_local_addr(),
                                       as_bytes = True)
                ack_auth = lo.build_ack_authorization(answer)
                # Build from the full "name: value" form so the body is a
                # SipAuthorization (a raw string body has no
                # getCanName/localStr).
                self.ua.pending_tr.ack.appendHeader(
                    SipHeader('Authorization: %s' % ack_auth))
            except Exception:
                self.ua.pending_tr.ack.setBody(None)
                self.ua.disconnect(origin = 'late-offer-auth')
        self.ua.global_config['_sip_tm'].sendACK(self.ua.pending_tr)
        self.ua.pending_tr = None
        for callback in self.ua.conn_cbs:
            callback(self.ua, event.rtime, self.ua.origin)
        return None

    recv_event_handlers = {
      CCEventDisconnect: UaStateGeneric._recvEventDisconnect,
      CCEventFail: UaStateGeneric._recvEventFail,
      CCEventRedirect: UaStateGeneric._recvEventRedirect,
      CCEventUpdate: _recvEventUpdate,
      CCEventInfo: UaStateGeneric._recvEventInfo,
      CCEventConnect: _recvEventConnect,
    }

    def keepAlive(self):
        if self.ua.state != self:
            return
        #self.ua.lSDP.parse()
        #self.ua.lSDP.content.m_header.port += 4
        req = self.ua.genRequest('INVITE', self.ua.lSDP)
        self.triedauth = False
        self.ka_tr = self.ua.newTransaction(req, resp_cb = self.keepAliveResp)

    def keepAliveResp(self, resp):
        if self.ua.state != self:
            return
        code, reason = resp.getSCode()
        if code == 401 and resp.countHFs('www-authenticate') != 0 and \
          self.ua.username != None and self.ua.password != None and not self.triedauth:
            challenge = resp.getHFBody('www-authenticate')
            req = self.ua.genRequest('INVITE', self.ua.lSDP, challenge)
            self.ka_tr = self.ua.newTransaction(req, resp_cb = self.keepAliveResp)
            self.triedauth = True
            return
        if code == 407 and resp.countHFs('proxy-authenticate') != 0 and \
          self.ua.username != None and self.ua.password != None and not self.triedauth:
            challenge = resp.getHFBody('proxy-authenticate')
            req = self.ua.genRequest('INVITE', self.ua.lSDP, challenge)
            self.ka_tr = self.ua.newTransaction(req, resp_cb = self.keepAliveResp)
            self.triedauth = True
            return
        if code < 200:
            return
        self.ka_tr = None
        self.keepalives += 1
        if code in (408, 481, 486):
            _h, _p = self.ua.rAddr[0]
            if self.keepalives == 1:
                print('%s: Remote UAS at %s:%d does not support re-INVITES, disabling keep alives' % (self.ua.cId, _h, _p))
                Timeout(self.ua.disconnect, 600)
                return
            print('%s: Received %d response to keep alive from %s:%d, disconnecting the call' % (self.ua.cId, code, _h, _p))
            self.ua.disconnect()
            return
        Timeout(self.keepAlive, self.ua.kaInterval)

    def onStateChange(self, newstate):
        if self.ka_tr != None:
            self.ua.global_config['_sip_tm'].cancelTransaction(self.ka_tr)
            self.ka_tr = None
        if self.ua.pending_tr != None:
            self.ua.global_config['_sip_tm'].sendACK(self.ua.pending_tr)
            self.ua.pending_tr = None
        self.ua.cancelExpireTimer()
