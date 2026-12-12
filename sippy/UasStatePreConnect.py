# Copyright (c) 2003-2005 Maxim Sobolev. All rights reserved.
# Copyright (c) 2021 Sippy Software, Inc. All rights reserved.
#
# Warning: This computer program is protected by copyright law and
# international treaties. Unauthorized reproduction or distribution of this
# program, or any portion of it, may result in severe civil and criminal
# penalties, and will be prosecuted under the maximum extent possible under
# law.

from sippy.UaStateGeneric import UaStateGeneric
from sippy.CCEvents import (CCEventConnect, CCEventDisconnect, CCEventFail,
                            CCEventInfo, CCEventRedirect, CCEventUpdate)

class UasStatePreConnect(UaStateGeneric):
    sname = 'PreConnect(UAS)'
    connected = True

    def __init__(self, ua):
        super().__init__(ua)
        self.ua.branch = None
        self.pending_ev_update = None

    def confirm_ack(self, req):
        body = req.getBody()
        scode = ('ACK', 'ACK', body)
        event = CCEventConnect(scode, rtime = req.rtime, origin = self.ua.origin)
        self.ua.cancelExpireTimer()
        self.ua.cancelCreditTimer()
        self.ua.startCreditTimer(req.rtime)
        self.ua.connect_ts = req.rtime
        for callback in self.ua.conn_cbs:
            callback(self.ua, req.rtime, self.ua.origin)
        if self.procRemoteSdpUpdate(event, body, req):
            return None
        return event

    recv_request_handlers = {
      'INVITE': UaStateGeneric._recvRequestInvitePending,
      'BYE': UaStateGeneric._recvRequestBye,
      'INFO': UaStateGeneric._recvRequestInfo,
      'OPTIONS': UaStateGeneric._recvRequestOptions,
      'UPDATE': UaStateGeneric._recvRequestUpdate,
    }

    def recvACK(self, req):
        if self.ua.state is not self:
            return
        # (Late offer, draft 13, UAS side): the dialog ACK of a dialog
        # whose 2xx carried an offer-proof MUST carry an Authorization
        # that preserves the accepted INVITE credentials UNMODIFIED
        # (the same nc and the same cnonce are reused; a STALE or
        # modified credential set, a missing credential, an unexpected
        # extra parameter, or a duplicate/foreign proof is rejected)
        # plus exactly one answer-proof, verified over the UAS's OWN
        # transmitted offer-proof, its exact offer, and the exact
        # received answer.  Fail closed: on missing/invalid the answer
        # is discarded (no media applied), the ACK is NEVER answered,
        # and the dialog is torn down (BYE).
        lo = self.ua.late_offer_uas
        lo_failed = False
        if lo is not None and lo.has_pending():
            self.ua.late_offer_uas = None   # one-shot context
            from sip25519_km.late_offer import VALID
            auth = req.getHFBody('authorization') \
                if req.countHFs('authorization') > 0 else None
            if auth is None:
                ack_wire = None
            else:
                ack_wire = auth.body if (auth.parsed == False
                                         and isinstance(auth.body, str)) \
                    else str(auth)
            body = req.getBody()
            if body is not None:
                answer = body.localStr(self.ua._wire_local_addr(),
                                       as_bytes = True)
            else:
                answer = b''
            status, reason = lo.verify_ack(ack_wire, answer)
            if status != VALID:
                # reject the media (the SDP answer is never applied);
                # the ACK itself is never answered.
                if body is not None:
                    req.setBody(None)
                lo_failed = True
        elif lo is not None:
            # The 2xx carried no offer-proof (baseline dialog): the
            # extension is out of effect; release the context.
            lo.release()
            self.ua.late_offer_uas = None
        event = self.confirm_ack(req)
        # confirm_ack may change state through a callback (e.g. disconnect).
        if self.ua.state is not self:
            if lo_failed:
                self.ua.disconnect(origin = 'late-offer-auth')
            return
        self.ua.changeState((self.ua.UaStateConnected,))
        if event is not None:
            self.ua.emitEvent(event)
        if self.pending_ev_update is not None:
            pending = self.pending_ev_update
            self.pending_ev_update = None
            self.ua.recvEvent(pending)
        if lo_failed:
            self.ua.disconnect(origin = 'late-offer-auth')

    def _recvEventUpdate(self, event, eh):
        # Only the latest requested media description is needed after ACK.
        self.pending_ev_update = event

    recv_event_handlers = {
      CCEventDisconnect: UaStateGeneric._recvEventDisconnect,
      CCEventFail: UaStateGeneric._recvEventFail,
      CCEventRedirect: UaStateGeneric._recvEventRedirect,
      CCEventUpdate: _recvEventUpdate,
      CCEventInfo: UaStateGeneric._recvEventInfo,
    }

    def onStateChange(self, newstate):
        self.ua.cancelExpireTimer()
