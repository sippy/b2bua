# Copyright (c) 2003-2005 Maxim Sobolev. All rights reserved.
# Copyright (c) 2021 Sippy Software, Inc. All rights reserved.
#
# Warning: This computer program is protected by copyright law and
# international treaties. Unauthorized reproduction or distribution of this
# program, or any portion of it, may result in severe civil and criminal
# penalties, and will be prosecuted under the maximum extent possible under
# law.

from functools import partial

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
        self._ack_connected_state = None

    def _ackMediaDone(self, event, body, ex = None):
        if self.ua is None or self.ua.state is None or self.ua.state not in (self, self._ack_connected_state):
            return
        if ex is not None:
            self.ua.state._lateMediaFailure(event, body, ex)
            return
        self.ua.delayed_remote_sdp_update(event, body)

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
        cb = partial(self._ackMediaDone, event)
        if self.procRemoteSdpUpdate(event, body, req, callback = cb):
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
        event = self.confirm_ack(req)
        # confirm_ack may change state through a callback (e.g. disconnect).
        if self.ua.state is not self:
            return
        self.ua.changeState((self.ua.UaStateConnected,))
        self._ack_connected_state = self.ua.state
        if event is not None:
            self.ua.emitEvent(event)
        if self.pending_ev_update is not None:
            pending = self.pending_ev_update
            self.pending_ev_update = None
            self.ua.recvEvent(pending)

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
