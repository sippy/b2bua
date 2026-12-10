"""Focused tests for the media-update handling:

- malformed downstream SDP during a re-INVITE (502 + Reason + BYE);
- delayed (deferred) media update callbacks, success and failure;
- in-dialog UPDATE with an SDP body (UAS) and CCEventUpdate (UAC);
- INVITE/CANCEL robustness (stale cancel() must be a no-op);
- late-media ACK timing (pending_tr uack handling).
"""

import unittest
from functools import partial
from unittest.mock import Mock

from sippy.UA import UA
from sippy.SipResponse import SipResponse
from sippy.SipRequest import SipRequest
from sippy.SipURL import SipURL
from sippy.SipTo import SipTo
from sippy.SipFrom import SipFrom
from sippy.SipAddress import SipAddress
from sippy.SipContact import SipContact
from sippy.SipCallId import SipCallId
from sippy.SipCSeq import SipCSeq
from sippy.SipReason import SipReason
from sippy.Time.MonoTime import MonoTime
from sippy.CCEvents import (CCEventRing, CCEventConnect, CCEventPreConnect,
                            CCEventTry, CCEventFail, CCEventDisconnect,
                            CCEventUpdate)
from sippy.UacStateProgressing import UacStateProgressing
from sippy.UacStateTrying import UacStateTrying
from sippy.UacStateRinging import UacStateRinging
from sippy.UacStateUpdating import UacStateUpdating
from sippy.UasStateIdle import UasStateIdle
from sippy.UasStateTrying import UasStateTrying
from sippy.UasStateRinging import UasStateRinging
from sippy.UasStateUpdating import UasStateUpdating
from sippy.UaStateConnected import UaStateConnected
from sippy.UaStateFailed import UaStateFailed
from sippy.UaStateDisconnected import UaStateDisconnected
from sippy.SipTransactionManager import TRYING, RINGING, COMPLETED
from sippy.MsgBody import MsgBody
from sippy.SipContentType import SipContentType
from sippy.Exceptions.SdpParseError import SdpParseError
from sippy.Exceptions.RtpProxyError import RtpProxyError

SDP = ('v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=session\r\nt=0 0\r\n'
       'c=IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n')


def _ct(text):
    c = SipContentType(text)
    c.parse()
    return c


class FakeTr(object):
    def __init__(self):
        self.uack = False


class FakeTM(object):
    """Records transaction operations instead of talking UDP."""
    def __init__(self):
        self.consumers = []
        self.cancelled = []
        self.new_tx = []
        self.responses = []
        self.acks = []
        self.sent = []

    def regConsumer(self, ua, callid, compact = False):
        self.consumers.append(callid)

    def cancelTransaction(self, tr, extra_headers = None):
        self.cancelled.append(tr)
        return tr

    def newTransaction(self, req, laddress = None, compact = False, **kwa):
        self.sent.append(req.getMethod())
        self.new_tx.append(req)
        return FakeTr()

    def sendResponse(self, resp, t = None, ack_cb = None, lossemul = None, **kwa):
        self.responses.append(resp)
        return resp

    def sendACK(self, t):
        assert t.uack, f'BUG: sendACK() wrong state: {t.state=}'
        self.sent.append('ACK')
        self.acks.append(t)
        t.uack = False


def make_ua(events = None, fail_cbs = None, ring_cbs = None,
            conn_cbs = None, disc_cbs = None):
    """A real UA pre-configured the way UacStateIdle configures it on
    CCEventTry (call leg identity), so the states can be driven directly
    through UA.recvResponse()/UA.recvEvent()."""
    if events is None:
        events = []
    tm = FakeTM()
    ua = UA({'_sip_tm': tm}, event_cb = lambda e, u: events.append(e),
            conn_cbs = conn_cbs, disc_cbs = disc_cbs,
            fail_cbs = fail_cbs, ring_cbs = ring_cbs)
    ua.origin = 'callee'
    ua.cId = SipCallId()
    ua.rAddr0 = ('127.0.0.1', 5060)
    ua.rAddr = ua.rAddr0
    ua.rTarget = SipURL(username = 'bob', host = '127.0.0.1', port = 5060,
                        transport = 'udp')
    rurl = SipURL(username = 'bob', host = '127.0.0.1', port = None)
    ua.rUri = SipTo(address = SipAddress(url = rurl, hadbrace = True))
    lurl = SipURL(username = 'alice')
    lurl.port = lurl.transport = None
    ua.lUri = SipFrom(address = SipAddress(url = lurl, hadbrace = True))
    ua.lUri.setTag(ua.lTag)
    ua.lCSeq = SipCSeq.genRandCSeq()
    ua.lContact = SipContact()
    ua.routes = []
    ua.tr = FakeTr()
    return ua, tm, events


def make_response(code, reason, body = None, to_tag = None):
    hdrs = [
        'SIP/2.0 %d %s' % (code, reason),
        'Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKtest1',
        'From: <sip:alice@127.0.0.1>;tag=alice1',
        'To: <sip:bob@127.0.0.1>' + (';tag=%s' % to_tag if to_tag else ''),
        'Call-ID: test-call-id-1',
        'CSeq: 1 INVITE',
        'Contact: <sip:bob@127.0.0.1:5060>',
    ]
    msg = '\r\n'.join(hdrs) + '\r\n\r\n'
    if body is not None:
        hdrs += ['Content-Type: application/sdp',
                 'Content-Length: %d' % len(body)]
        msg += body
    resp = SipResponse(msg)
    resp.rtime = MonoTime()
    return resp


def make_update_req(ua, tm, body = None):
    """An in-dialog UPDATE request with the req.sendResponse binding
    installed, as UA.recvRequest() would install it."""
    hdrs = [
        'UPDATE sip:bob@127.0.0.1:5060 SIP/2.0',
        'Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKtest3',
        'From: <sip:alice@127.0.0.1>;tag=alice1',
        'To: <sip:bob@127.0.0.1>;tag=bob1',
        'Call-ID: test-call-id-1',
        'CSeq: 2 UPDATE',
    ]
    msg = '\r\n'.join(hdrs) + '\r\n\r\n'
    if body is not None:
        hdrs += ['Content-Type: application/sdp',
                 'Content-Length: %d' % len(body)]
        msg += body
    req = SipRequest(msg)
    req.rtime = MonoTime()

    def sendResponse(*rcode, **kwa):
        resp = req.genResponse(*rcode, server = ua.local_ua, **kwa)
        tm.sendResponse(resp)
    req.sendResponse = sendResponse
    return req


def fail_events(events):
    return [e for e in events if isinstance(e, CCEventFail)]


class TestMalformedDownstreamSdp(unittest.TestCase):
    """A broken SDP in the 200 of a re-INVITE (UAC Updating) must result
    in 502 'Malformed SDP Body received from downstream', a BYE carrying
    the SDP error reason and a disconnect with the refresh error reason,
    not a confusing 488."""

    def _make_uas_updating(self, cb):
        ua, tm, events = make_ua()
        ua.state = UacStateUpdating(ua)
        ua.late_media = False
        ua.lSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.rSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.on_remote_sdp_change = cb
        return ua, tm, events

    def test_valueerror(self):
        def cb(body, c):
            raise ValueError('boom')
        ua, tm, events = self._make_uas_updating(cb)
        ua.recvResponse(make_response(200, 'OK', SDP, to_tag = 'bob1'), ua.tr)
        self.assertIsInstance(ua.state, UaStateDisconnected)
        fails = fail_events(events)
        self.assertEqual(len(fails), 1)
        scode = fails[0].getData()
        self.assertEqual(scode[:2], (502, 'Bad Gateway'))
        # Generic errors carry the problem in a Warning, not a Reason.
        self.assertIsNotNone(fails[0].warning)
        # Note: SipWarning replaces '"' with "'" (the warning text is
        # double-quoted on the wire), so the stored text uses single quotes.
        self.assertIn("Malformed SDP Body received from downstream: 'boom'",
                      fails[0].warning.body.text)
        # The disconnect carries the 'Fatal Dialog Refresh Error' reason.
        discs = [e for e in events if isinstance(e, CCEventDisconnect)]
        self.assertEqual(len(discs), 1)
        self.assertIsNone(discs[0].reason_rfc3326)
        # A BYE was sent.
        self.assertEqual(len(tm.new_tx), 1)
        self.assertEqual(tm.new_tx[0].getMethod(), 'BYE')

    def test_sdp_error(self):
        def cb(body, c):
            raise SdpParseError('bad sdp')
        ua, tm, events = self._make_uas_updating(cb)
        ua.recvResponse(make_response(200, 'OK', SDP, to_tag = 'bob1'), ua.tr)
        self.assertIsInstance(ua.state, UaStateDisconnected)
        fails = fail_events(events)
        self.assertEqual(len(fails), 1)
        self.assertEqual(fails[0].getData()[:2], (502, 'Bad Gateway'))
        # The BYE reason is the SDP error reason (488), not the 502.
        bye_reason = tm.new_tx[0].getHFBody('reason')
        self.assertEqual(bye_reason.cause, 488)
        self.assertEqual(bye_reason.reason, 'bad sdp')


class TestDelayedMediaCallbacks(unittest.TestCase):
    """Deferred (delayed) remote SDP updates: the response processing is
    suspended until the media callback fires; the exception path must
    still be handled at the UA level."""

    def test_deferred_success_updating(self):
        deferred = []
        def cb(body, c):
            deferred.append(c)
            return None
        ua, tm, events = make_ua()
        ua.state = UacStateUpdating(ua)
        ua.late_media = False
        ua.lSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.rSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.on_remote_sdp_change = cb
        newbody = MsgBody(SDP.replace('127.0.0.1', '10.0.0.1'),
                          _ct('application/sdp'))
        newbody.parse()
        ua.recvResponse(make_response(200, 'OK', SDP, to_tag = 'bob1'), ua.tr)
        self.assertEqual(len(deferred), 1)
        # No state change and no failure while the update is pending.
        self.assertIsInstance(ua.state, UacStateUpdating)
        self.assertEqual(fail_events(events), [])
        self.assertEqual(ua.rSDP.localStr(as_bytes = True), SDP.encode())
        deferred[0](newbody, None)
        self.assertIsNotNone(ua.rSDP)
        self.assertEqual(ua.rSDP.content.sections[0].c_header.addr, '10.0.0.1')
        # The state moves to Connected when the update completes.
        self.assertIsInstance(ua.state, UaStateConnected)
        self.assertTrue(any(isinstance(e, CCEventConnect) for e in events))
        self.assertEqual(fail_events(events), [])

    def test_deferred_failure_updating(self):
        deferred = []
        def cb(body, c):
            deferred.append(c)
            return None
        ua, tm, events = make_ua()
        ua.state = UacStateUpdating(ua)
        ua.late_media = False
        ua.lSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.rSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.on_remote_sdp_change = cb
        ua.recvResponse(make_response(200, 'OK', SDP, to_tag = 'bob1'), ua.tr)
        self.assertEqual(len(deferred), 1)
        self.assertIsInstance(ua.state, UacStateUpdating)
        deferred[0](None, ex = RtpProxyError('rtpproxy died'))
        self.assertIsInstance(ua.state, UaStateDisconnected)
        fails = fail_events(events)
        self.assertEqual(len(fails), 1)
        self.assertEqual(fails[0].getData()[:2], (502, 'Bad Gateway'))
        self.assertEqual(fails[0].reason_rfc3326.cause, 502)
        self.assertEqual(len(tm.new_tx), 1)
        self.assertEqual(tm.new_tx[0].getMethod(), 'BYE')
        discs = [e for e in events if isinstance(e, CCEventDisconnect)]
        self.assertEqual(discs[0].reason_rfc3326.cause, 500)


class TestDelayedMediaContract(unittest.TestCase):
    def test_rtpproxy_returns_body_when_no_stream_needs_proxying(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from sippy.Rtp_proxy.session import Rtp_proxy_session

        client = SimpleNamespace(online=True, notify_socket=None)
        session = Rtp_proxy_session({'rtp_proxy_client': client})
        for change in (session.on_caller_sdp_change, session.on_callee_sdp_change):
            with self.subTest(side=change.__name__):
                body = MsgBody(SDP.replace('RTP/AVP', 'TCP/RTP/AVP'), _ct('application/sdp'))
                done = Mock()
                self.assertIs(change(body, done), body)
                self.assertFalse(body.needs_update)
                done.assert_not_called()

    def test_rtpproxy_parse_failure_uses_completion_callback(self):
        from unittest.mock import Mock, patch
        from sippy.Rtp_proxy.Session.side import _rtpps_side

        for error in (SdpParseError('invalid SDP'), ValueError('bad field')):
            with self.subTest(error=error):
                body = MsgBody(SDP, _ct('application/sdp'))
                callback = Mock()
                with patch.object(body, 'parse', side_effect=error), \
                     patch('sippy.Rtp_proxy.Session.side.dump_exception'):
                    result = _rtpps_side('caller')._on_sdp_change(None, body, callback)
                self.assertIsNone(result)
                callback.assert_called_once()
                reported = callback.call_args.kwargs['ex']
                callback.assert_called_with(None, ex=reported)
                if isinstance(error, SdpParseError):
                    self.assertIs(reported, error)
                else:
                    self.assertIsInstance(reported, SdpParseError)
                    self.assertEqual(str(reported), str(error))

    def test_unhandled_failure_never_emits_success(self):
        for method in ('delayed_remote_sdp_update', 'delayed_local_sdp_update'):
            with self.subTest(method=method):
                ua, _, events = make_ua()
                event = CCEventUpdate(None)
                ex = RtpProxyError('media processing failed')
                with self.assertRaises(RtpProxyError) as raised:
                    getattr(ua, method)(event, None, ex)
                self.assertIs(raised.exception, ex)
                self.assertEqual(events, [])
                self.assertEqual(ua.equeue, [])

    def test_failure_handler_is_consumed_once(self):
        ua, _, events = make_ua()
        event = CCEventUpdate(None)
        calls = []
        event.on_media_failure = lambda body, ex: calls.append(ex)
        ex = RtpProxyError('media processing failed')
        ua.delayed_remote_sdp_update(event, None, ex)
        with self.assertRaises(RtpProxyError):
            ua.delayed_remote_sdp_update(event, None, ex)
        self.assertEqual(calls, [ex])
        self.assertEqual(events, [])


class TestUpdateWithBody(unittest.TestCase):
    """In-dialog UPDATE with an SDP body in the UAS progressing states."""

    def _make_uas(self, cb):
        ua, tm, events = make_ua()
        ua.state = UasStateTrying(ua, FakeTr())
        ua.changeState((UasStateRinging,))
        ua.local_ua = 'TestSIP'
        ua.lSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.rSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.on_remote_sdp_change = cb
        return ua, tm, events

    def test_sync(self):
        def cb(body, c):
            return body
        ua, tm, events = self._make_uas(cb)
        ua.state.recvRequest(make_update_req(ua, tm, SDP), FakeTr())
        # 200 OK with the local SDP.
        self.assertEqual([r.getSCode()[0] for r in tm.responses], [200])
        body = tm.responses[0].getBody()
        self.assertIsNotNone(body)
        self.assertEqual(body.localStr(as_bytes = True), SDP.encode('utf-8'))
        # CCEventUpdate queued for the application.
        self.assertEqual(len(ua.equeue), 1)
        self.assertIsInstance(ua.equeue[0], CCEventUpdate)
        # State stays Ringing.
        self.assertIsInstance(ua.state, UasStateRinging)

    def test_bodyless(self):
        ua, tm, events = self._make_uas(lambda b, c: b)
        ua.state.recvRequest(make_update_req(ua, tm), FakeTr())
        self.assertEqual([r.getSCode()[0] for r in tm.responses], [200])
        self.assertIsNone(tm.responses[0].getBody())
        self.assertEqual(ua.equeue, [])

    def test_malformed(self):
        def cb(body, c):
            raise ValueError('boom')
        ua, tm, events = self._make_uas(cb)
        ua.state.recvRequest(make_update_req(ua, tm, SDP), FakeTr())
        self.assertEqual([r.getSCode()[0] for r in tm.responses], [502])
        self.assertIsNone(tm.responses[0].getBody())
        self.assertEqual(ua.equeue, [])

    def test_deferred(self):
        deferred = []
        def cb(body, c):
            deferred.append(c)
            return None
        ua, tm, events = self._make_uas(cb)
        ua.state.recvRequest(make_update_req(ua, tm, SDP), FakeTr())
        self.assertEqual(tm.responses, [], 'no response until media is done')
        self.assertEqual(len(deferred), 1)
        newbody = MsgBody(SDP.replace('127.0.0.1', '10.0.0.2'),
                          _ct('application/sdp'))
        newbody.parse()
        deferred[0](newbody, None)
        self.assertEqual([r.getSCode()[0] for r in tm.responses], [200])
        self.assertIsNotNone(tm.responses[0].getBody())
        self.assertEqual(ua.rSDP.content.sections[0].c_header.addr, '10.0.0.2')


class TestUacUpdateEvent(unittest.TestCase):
    """CCEventUpdate in the UAC progressing state sends an outgoing
    UPDATE with the new local SDP."""

    def test_update_sends_update_request(self):
        ua, tm, events = make_ua()
        ua.state = UacStateProgressing(ua)
        ua.lSDP = MsgBody(SDP, _ct('application/sdp'))
        newbody = MsgBody(SDP.replace('127.0.0.1', '10.0.0.3'),
                          _ct('application/sdp'))
        newbody.needs_update = True
        ua.on_local_sdp_change = lambda body, cb: body
        ev = CCEventUpdate(newbody, rtime = MonoTime(), origin = 'callee')
        ua.recvEvent(ev)
        self.assertEqual(len(tm.new_tx), 1)
        self.assertEqual(tm.new_tx[0].getMethod(), 'UPDATE')
        rbody = tm.new_tx[0].getBody()
        self.assertEqual(rbody.localStr(as_bytes = True),
                         newbody.localStr(as_bytes = True))
        # The local SDP is advanced to the sent body.
        self.assertEqual(ua.lSDP.localStr(as_bytes = True),
                         newbody.localStr(as_bytes = True))

    def test_update_unchanged_sdp_noop(self):
        ua, tm, events = make_ua()
        ua.state = UacStateProgressing(ua)
        same = MsgBody(SDP, _ct('application/sdp'))
        ua.lSDP = same
        ua.on_local_sdp_change = lambda body, cb: body
        ev = CCEventUpdate(same, rtime = MonoTime(), origin = 'callee')
        ua.recvEvent(ev)
        self.assertEqual(tm.new_tx, [])


class TestExpireTimer(unittest.TestCase):
    def test_deadlines_on_both_legs(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        for from_setup in (True, False):
            for deferred in (False, True):
                with self.subTest(from_setup=from_setup, deferred=deferred):
                    tm = FakeTM()
                    uac, uas = (UA({'_sip_tm': tm}, nh_address=('127.0.0.1', 5060),
                                   expire_time=60, no_progress_time=20 if deferred else None)
                                for _ in range(2))
                    if not from_setup:
                        uac.expire_starts_on_setup = uas.expire_starts_on_setup = False
                    setup = MonoTime()
                    ring = setup.getOffsetCopy(8)
                    with patch('sippy.UA.TimeoutAbsMono') as timer:
                        uac.recvEvent(CCEventTry((None, 'alice', 'bob', None, None, None), rtime=setup))
                        invite, = tm.new_tx
                        invite.rtime = setup
                        uas.recvRequest(invite, SimpleNamespace(noack_cb=None))
                        if deferred:
                            timer.assert_not_called()
                            uas.recvEvent(CCEventRing((180, 'Ringing', None), rtime=ring))
                            resp = tm.responses[-1]
                            resp.rtime = ring
                            uac.recvResponse(resp, uac.tr)
                        deadline = (ring if deferred and not from_setup else setup).getOffsetCopy(60)
                        self.assertCountEqual([c.args for c in timer.call_args_list],
                                              [(uac.expires, deadline), (uas.expires, deadline)])

    def test_ringing_starts_expiry_once_when_both_timers_are_active(self):
        from unittest.mock import Mock, patch

        tm = FakeTM()
        ua = UA({'_sip_tm': tm}, nh_address=('127.0.0.1', 5060), expire_time=60)
        ua.no_reply_time = 10
        event = CCEventTry((None, 'alice', 'bob', None, None, None))
        with patch('sippy.UacStateIdle.TimeoutAbsMono') as no_reply, patch('sippy.UA.TimeoutAbsMono') as expiry:
            ua.recvEvent(event)
            no_progress = ua.no_progress_timer = Mock(spec_set=['cancel'])
            resp = tm.new_tx[0].genResponse(180, 'Ringing')
            resp.rtime = event.rtime.getOffsetCopy(3)
            ua.recvResponse(resp, ua.tr)
            no_reply.return_value.cancel.assert_called_once_with()
            no_progress.cancel.assert_called_once_with()
            expiry.assert_called_once_with(ua.expires, event.rtime.getOffsetCopy(60))

    def test_trying_prefers_eligible_no_progress_deadline(self):
        from unittest.mock import patch

        for delay in (20, 60):
            with self.subTest(delay=delay):
                tm = FakeTM()
                ua = UA({'_sip_tm': tm}, nh_address=('127.0.0.1', 5060),
                        expire_time=60, no_progress_time=delay)
                ua.no_reply_time = 10
                event = CCEventTry((None, 'alice', 'bob', None, None, None))
                with patch('sippy.UacStateTrying.TimeoutAbsMono') as progress, patch('sippy.UA.TimeoutAbsMono') as expiry:
                    ua.recvEvent(event)
                    resp = tm.new_tx[0].genResponse(100, 'Trying')
                    resp.rtime = event.rtime.getOffsetCopy(3)
                    ua.recvResponse(resp, ua.tr)
                    ua.recvResponse(resp, ua.tr)
                    if delay < 60:
                        progress.assert_called_once_with(ua.no_progress_expires, event.rtime.getOffsetCopy(delay))
                        expiry.assert_not_called()
                    else:
                        progress.assert_not_called()
                        expiry.assert_called_once_with(ua.expires, event.rtime.getOffsetCopy(60))

    def test_uac_no_reply_handoff_uses_response_time(self):
        from unittest.mock import patch

        tm = FakeTM()
        ua = UA({'_sip_tm': tm}, nh_address=('127.0.0.1', 5060), expire_time=60)
        ua.expire_starts_on_setup = False
        ua.no_reply_time = 10
        event = CCEventTry((None, 'alice', 'bob', None, None, None))
        with patch('sippy.UA.TimeoutAbsMono') as timer:
            ua.recvEvent(event)
            timer.assert_not_called()
            resp = tm.new_tx[0].genResponse(100, 'Trying')
            resp.rtime = event.rtime.getOffsetCopy(3)
            ua.recvResponse(resp, ua.tr)
            timer.assert_called_once_with(ua.expires, resp.rtime.getOffsetCopy(60))


class TestUacCancel(unittest.TestCase):
    def test_trying_stops_setup_timers_even_after_final_response(self):
        from unittest.mock import Mock
        from sippy.CCEvents import CCEventRedirect

        for event_type in (CCEventDisconnect, CCEventFail, CCEventRedirect):
            for tr_done in (False, True):
                with self.subTest(event=event_type.name, tr_done=tr_done):
                    ua, tm, _ = make_ua()
                    ua.state = UacStateTrying(ua)
                    ua.state._tr_done = tr_done
                    timers = (Mock(), Mock(), Mock())
                    ua.no_reply_timer, ua.no_progress_timer, ua.expire_timer = timers
                    transition = ua.state.recvEvent(event_type())
                    self.assertIs(transition[0], ua.UacStateCancelling)
                    self.assertEqual(tm.cancelled, [] if tr_done else [ua.tr])
                    for timer in timers:
                        timer.cancel.assert_called_once_with()
                    self.assertEqual((ua.no_reply_timer, ua.no_progress_timer, ua.expire_timer),
                                     (None, None, None))

    def test_cancel_headers_before_and_after_first_response(self):
        from unittest.mock import Mock, patch
        from sippy.SipHeader import SipHeader
        from sippy.SipTransactionManager import SipTransactionManager

        for deferred in (False, True):
            with self.subTest(deferred=deferred), patch('sippy.SipTransactionManager.Timeout'):
                ua, _, _ = make_ua()
                tm = object.__new__(SipTransactionManager)
                tm.tclient, tm.l1rcache = {}, {}
                tm.transmitData = Mock()
                server = Mock()
                server.getSIPaddr.return_value = (('127.0.0.1', 5060), 'udp')
                ua.rAddr = ua.rTarget.getTAddr()
                ua.global_config['_sip_tm'] = tm
                invite = ua.genRequest('INVITE')
                ua.tr = tm.newTransaction(invite, userv = server)
                tm.transmitData.reset_mock()
                ringing = invite.genResponse(180, 'Ringing')
                if not deferred:
                    tm.incomingResponse(ringing, ua.tr, '180')
                ua.state = UacStateTrying(ua) if deferred else UacStateRinging(ua)
                timer = ua.expire_timer = Mock()
                event = CCEventDisconnect()
                event.extra_headers = (SipHeader('X-Test: cancel'),)
                event.reason_rfc3326 = SipReason(protocol = 'SIP', cause = 487)
                with patch.object(event, 'getExtraHeaders', wraps=event.getExtraHeaders) as headers:
                    ua.state.recvEvent(event)
                    headers.assert_called_once_with()
                timer.cancel.assert_called_once_with()
                if deferred:
                    tm.transmitData.assert_not_called()
                    tm.incomingResponse(ringing, ua.tr, '180')
                self.assertEqual(tm.transmitData.call_count, 1)
                cancel = SipRequest(tm.transmitData.call_args.args[1])
                self.assertEqual(cancel.getMethod(), 'CANCEL')
                self.assertEqual([h.cause for h in cancel.getHFBodys('reason')], [487])
                self.assertEqual([str(h) for h in cancel.getHFBodys('x-test')], ['cancel'])


class TestCancelRobustness(unittest.TestCase):
    """A cancel() callback bound to an INVITE transaction can fire after
    the UA moved on; it must be a no-op in that case."""

    def test_stale_cancel_is_noop(self):
        ua, tm, events = make_ua()
        ua.local_ua = 'TestSIP'
        ua.lContact = SipContact()
        ua.state = UasStateTrying(ua, FakeTr())
        ua.changeState((UasStateRinging,))
        cancel = ua.state.cancel
        # The UA moves on before the CANCEL arrives.
        ua.changeState((UaStateFailed,))
        self.assertIsNone(cancel(MonoTime(), None),
                          'stale cancel must not return a new state')
        self.assertIsInstance(ua.state, UaStateFailed)
        self.assertEqual(ua.equeue, [])

    def test_cancel_preserves_disconnect_callback_signature(self):
        calls = []
        def disconnected(ua, rtime, origin, result=0):
            calls.append((ua, rtime, origin, result))

        ua, _, events = make_ua(disc_cbs=(disconnected,))
        tr = FakeTr()
        ua.state = UasStateTrying(ua, tr)
        req = ua.genRequest('CANCEL')
        now = MonoTime()
        tr.cancel_cb(now, req)
        self.assertEqual(calls, [(ua, now, ua.origin, 0)])
        self.assertIsInstance(ua.state, UaStateDisconnected)
        self.assertIsInstance(events[-1], CCEventDisconnect)

    def test_current_cancel_updates_state(self):
        ua, tm, events = make_ua()
        ua.local_ua = 'TestSIP'
        ua.lContact = SipContact()
        ua.state = UasStateUpdating(ua, FakeTr())
        req = SipRequest(
            'CANCEL sip:bob@127.0.0.1:5060 SIP/2.0'
            '\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKtest9'
            '\r\nFrom: <sip:alice@127.0.0.1>;tag=alice1'
            '\r\nTo: <sip:bob@127.0.0.1>;tag=bob1'
            '\r\nCall-ID: test-call-id-1'
            '\r\nCSeq: 2 CANCEL'
            '\r\nReason: SIP;cause=487;text="Request Terminated"'
            '\r\n\r\n')
        req.rtime = MonoTime()
        ua.state.cancel(req.rtime, req)
        self.assertIsInstance(ua.state, UaStateDisconnected)
        # BYE sent to terminate the in-progress dialog.
        self.assertEqual([r.getMethod() for r in tm.new_tx], ['BYE'])
        discs = [e for e in events if isinstance(e, CCEventDisconnect)]
        self.assertEqual(len(discs), 1)
        self.assertEqual(discs[0].reason_rfc3326.cause, 487)


class TestLateMediaAck(unittest.TestCase):
    """Late-media ACK generation: the INVITE transaction is marked uack,
    kept in ua.pending_tr, and ACKed when leaving the Updating state or
    when the late-media connection fails."""

    def test_preconnect_marks_uack(self):
        ua, tm, events = make_ua()
        ua.state = UacStateProgressing(ua)
        ua.late_media = True
        ua.tr = FakeTr()
        ua.on_remote_sdp_change = lambda body, c: body
        ua.recvResponse(make_response(200, 'OK', SDP, to_tag = 'bob1'), ua.tr)
        self.assertTrue(any(isinstance(e, CCEventPreConnect) for e in events))
        self.assertTrue(ua.tr.uack)
        self.assertIs(ua.pending_tr, ua.tr)
        self.assertIsInstance(ua.state, UaStateConnected)

    def test_connected_ack_answer_failure_acks_before_bye(self):
        for mode in ('inline', 'deferred', 'malformed'):
            with self.subTest(mode=mode):
                ua, tm, events = make_ua()
                ua.state = UaStateConnected(ua)
                tr = FakeTr()
                tr.ack = Mock(spec=SipRequest)
                offer = MsgBody(SDP + 'm=video 4002 RTP/AVP 96\r\na=ice-pwd:secret\r\n')
                ua.deferACK(tr, offer)
                callbacks = []
                def hook(body, done):
                    if mode == 'inline':
                        raise ValueError('bad answer')
                    callbacks.append(done)
                ua.on_local_sdp_change = hook
                body = MsgBody('v=0\r\n' if mode == 'malformed' else SDP)
                ua.recvEvent(CCEventConnect((200, 'OK', body)))
                if mode == 'deferred':
                    self.assertEqual(tm.sent, [])
                    done, = callbacks
                    done(None, ex=ValueError('bad answer'))
                    done(None, ex=ValueError('duplicate'))
                self.assertEqual(tm.sent, ['ACK', 'BYE'])
                self.assertEqual([type(e) for e in events], [CCEventFail])
                self.assertIsNone(ua.pending_tr)
                self.assertIsInstance(ua.state, UaStateDisconnected)
                tr.ack.setBody.assert_called_once()
                answer, = tr.ack.setBody.call_args.args
                answer.parse()
                self.assertEqual([str(s.m_header) for s in answer.content.sections],
                                 ['audio 0 RTP/AVP 0', 'video 0 RTP/AVP 96'])
                self.assertNotIn('ice-pwd', answer.localStr())

    def test_ack_on_state_change_from_updating(self):
        ua, tm, events = make_ua()
        ua.state = UacStateUpdating(ua)
        tr = FakeTr()
        tr.uack = True
        ua.pending_tr = tr
        # A failure takes the UA out of Updating to a non-Connected state;
        # the pending late-media ACK must go out.
        ua.changeState((UaStateFailed,))
        self.assertEqual(tm.acks, [tr])
        self.assertIsNone(ua.pending_tr)

    def test_ack_before_bye_on_failure(self):
        ua, tm, events = make_ua()
        state = UacStateProgressing(ua)
        ua.state = state
        ua.late_media = True
        tr = FakeTr()
        tr.uack = True
        ua.pending_tr = tr
        resp = make_response(200, 'OK', SDP, to_tag = 'bob1')
        event = CCEventPreConnect((200, 'OK', None), rtime = resp.rtime,
                                  origin = ua.origin)
        # Simulate the delayed media callback failing after the 200.
        state._responseMediaDone(resp, (ua.UaStateConnected,), event, None, ex = ValueError('boom'))
        # The ACK went out before the BYE.
        self.assertEqual(tm.acks, [tr])
        self.assertIsNone(ua.pending_tr)
        self.assertEqual([r.getMethod() for r in tm.new_tx], ['BYE'])
        self.assertIsInstance(ua.state, UaStateFailed)


class TestDialogRouting(unittest.TestCase):
    def test_record_route_order_and_target(self):
        from sippy.SipHeader import SipHeader

        ua, _, _ = make_ua()
        resp = make_response(183, 'Session Progress', to_tag='bob1')
        for host in ('first.example', 'last.example'):
            resp.appendHeader(SipHeader('Record-Route: <sip:%s;lr>' % host))

        # UAS keeps the request Contact and the order in the received INVITE.
        target = ua.rTarget
        ua.updateRouting(resp, update_rtarget=False, reverse_routes=False)
        self.assertIs(ua.rTarget, target)
        self.assertEqual([r.getUrl().host for r in ua.routes], ['first.example', 'last.example'])
        self.assertEqual(ua.rAddr, ua.routes[0].getTAddr())

        # UAC installs Contact and the reversed route set on the first 1xx > 100.
        ua.state = UacStateTrying(ua)
        ua.recvResponse(resp, ua.tr)
        self.assertIsNot(ua.rTarget, target)
        self.assertEqual(str(ua.rTarget), str(resp.getHFBody('contact').getUrl()))
        self.assertEqual([r.getUrl().host for r in ua.routes], ['last.example', 'first.example'])
        self.assertEqual(ua.rAddr, ua.routes[0].getTAddr())


class TestDeferredCallbackFailures(unittest.TestCase):
    def test_deferred_provisional_ring_notification(self):
        for initial in (UacStateTrying, UacStateRinging):
            with self.subTest(initial=initial):
                rings, completions = [], []
                ua, tm, events = make_ua(ring_cbs=(lambda u, t, o, c: rings.append((u.state, c)),))
                state = ua.state = initial(ua)
                ua.on_remote_sdp_change = lambda body, done: completions.append(done)
                resp = make_response(183, 'Session Progress', SDP)
                ua.recvResponse(resp, ua.tr)
                self.assertIs(ua.state, state)
                self.assertEqual(rings, [])
                self.assertEqual(events, [])
                done, = completions
                done(resp.getBody())
                self.assertIsInstance(ua.state, UacStateRinging)
                self.assertEqual(rings, [(ua.state, 183)])
                self.assertEqual([type(e) for e in events], [CCEventRing])

    def test_200_deferred_success(self):
        deferred = []
        def cb(body, c):
            deferred.append(c)
            return None
        ua, tm, events = make_ua()
        ua.state = UacStateRinging(ua)
        ua.late_media = False
        ua.on_remote_sdp_change = cb
        ua.recvResponse(make_response(200, 'OK', SDP, to_tag = 'bob1'), ua.tr)
        self.assertIsInstance(ua.state, UacStateRinging)
        self.assertEqual(fail_events(events), [])
        newbody = MsgBody(SDP.replace('127.0.0.1', '10.0.0.1'),
                          _ct('application/sdp'))
        newbody.parse()
        deferred[0](newbody, None)
        self.assertIsInstance(ua.state, UaStateConnected)
        self.assertEqual(ua.rSDP.content.sections[0].c_header.addr, '10.0.0.1')
        self.assertTrue(any(isinstance(e, CCEventConnect) for e in events))
        self.assertEqual(fail_events(events), [])

    def test_200_deferred_failure(self):
        deferred = []
        def cb(body, c):
            deferred.append(c)
            return None
        ua, tm, events = make_ua()
        ua.state = UacStateRinging(ua)
        ua.late_media = False
        ua.on_remote_sdp_change = cb
        ua.recvResponse(make_response(200, 'OK', SDP, to_tag = 'bob1'), ua.tr)
        self.assertIsInstance(ua.state, UacStateRinging)
        deferred[0](None, ex = ValueError('boom'))
        self.assertIsInstance(ua.state, UaStateFailed)
        self.assertEqual(len(fail_events(events)), 1)
        self.assertEqual(fail_events(events)[0].getData()[0], 502)
        self.assertEqual([r.getMethod() for r in tm.new_tx], ['BYE'])

    def test_180_deferred_failure(self):
        deferred = []
        def cb(body, c):
            deferred.append(c)
            return None
        ua, tm, events = make_ua()
        ua.state = UacStateTrying(ua)
        ua.late_media = False
        ua.on_remote_sdp_change = cb
        ua.recvResponse(make_response(180, 'Ringing', SDP), ua.tr)
        self.assertIsInstance(ua.state, UacStateTrying)
        deferred[0](None, ex = ValueError('boom'))
        self.assertIsInstance(ua.state, UaStateFailed)
        self.assertEqual(len(fail_events(events)), 1)
        self.assertEqual(tm.cancelled, [ua.tr])

    def test_200_stale_callback_is_noop(self):
        deferred = []
        def cb(body, c):
            deferred.append(c)
            return None
        ua, tm, events = make_ua()
        ua.state = UacStateRinging(ua)
        ua.late_media = False
        ua.on_remote_sdp_change = cb
        ua.recvResponse(make_response(200, 'OK', SDP, to_tag = 'bob1'), ua.tr)
        # The dialog is gone before the delayed update completes.
        ua.changeState((UaStateDisconnected,))
        deferred[0](None, ex = ValueError('boom'))
        self.assertIsInstance(ua.state, UaStateDisconnected)
        self.assertEqual(fail_events(events), [])
        self.assertEqual(tm.new_tx, [])


class TestDeferredInviteMedia(unittest.TestCase):
    """Deferred media update on the initial INVITE (UAS) and on the
    re-INVITE (UAS Connected): the completion callback must move the UA
    to the state that will process the event and the application's
    response to it (Trying / Updating)."""

    class FakeSipT(object):
        state = TRYING
        cancel_cb = None
        noack_cb = None

    def _make_invite_req(self, ua, tm):
        req = SipRequest(
            'INVITE sip:bob@127.0.0.1:5060 SIP/2.0'
            '\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKtest7'
            '\r\nFrom: <sip:alice@127.0.0.1>;tag=alice1'
            '\r\nTo: <sip:bob@127.0.0.1>'
            '\r\nCall-ID: test-call-id-1'
            '\r\nCSeq: 1 INVITE'
            '\r\nContact: <sip:alice@127.0.0.1:5060>'
            '\r\n\r\n')
        req.rtime = MonoTime()

        def sendResponse(*rcode, **kwa):
            resp = req.genResponse(*rcode, server = ua.local_ua, **kwa)
            tm.sendResponse(resp)
        req.sendResponse = sendResponse
        return req

    def _defer(self, ua, state, event, sip_t, req):
        """Install a deferring on_remote_sdp_change and run the same
        procRemoteSdpUpdate call as recvRequest(); returns the list with
        the pending completion callback."""
        deferred = []
        def cb(body, c):
            deferred.append(c)
            return None
        ua.on_remote_sdp_change = cb
        state.procRemoteSdpUpdate(event, MsgBody(SDP, _ct('application/sdp')),
                                  req, callback = partial(
                state._inviteMediaDone, req, event, sip_t))
        self.assertEqual(len(deferred), 1)
        return deferred

    def test_uas_invite_deferred_success(self):
        ua, tm, events = make_ua()
        ua.local_ua = 'TestSIP'
        state = UasStateIdle(ua)
        ua.state = state
        sip_t = self.FakeSipT()
        req = self._make_invite_req(ua, tm)
        event = CCEventTry(('cid', 'bob', 'alice', None, None, None),
                           rtime = req.rtime, origin = 'caller')
        deferred = self._defer(ua, state, event, sip_t, req)
        # While the update is pending the UA is still Idle.
        self.assertIsInstance(ua.state, UasStateIdle)
        newbody = MsgBody(SDP.replace('127.0.0.1', '10.0.0.1'),
                          _ct('application/sdp'))
        newbody.parse()
        deferred[0](newbody)
        self.assertIsInstance(ua.state, UasStateTrying)
        self.assertEqual(sip_t.cancel_cb, ua.state.cancel)
        self.assertEqual(sip_t.noack_cb, ua.disconnect)
        self.assertEqual(ua.rSDP.content.sections[0].c_header.addr, '10.0.0.1')
        self.assertTrue(any(isinstance(e, CCEventTry) for e in events))

    def _pending_initial_invite(self, ua, tm):
        deferred = []
        ua.on_remote_sdp_change = lambda body, cb: deferred.append(cb)
        req = self._make_invite_req(ua, tm)
        req.setBody(MsgBody(SDP, _ct('application/sdp')))
        sip_t = self.FakeSipT()
        ua.recvRequest(req, sip_t)
        self.assertIsInstance(ua.state, UasStateIdle)
        self.assertEqual(len(deferred), 1)
        return req, sip_t, deferred[0]

    def test_uas_invite_deferred_failure(self):
        from unittest.mock import Mock
        for ex, code in ((ValueError('boom'), 502), (SdpParseError('bad SDP'), 488)):
            with self.subTest(code=code):
                failed = Mock()
                ua, tm, events = make_ua(fail_cbs = (failed,))
                req, sip_t, done = self._pending_initial_invite(ua, tm)
                done(None, ex = ex)
                self.assertIsInstance(ua.state, UaStateFailed)
                failed.assert_called_once_with(ua, req.rtime, 'caller', code)
                self.assertEqual([r.getSCode()[0] for r in tm.responses], [100, code])
                final = tm.responses[-1]
                self.assertEqual(final.getHFBody('to').getTag(), ua.lTag)
                self.assertEqual([h.reason for h in final.getHFBodys('reason')],
                                 ['bad SDP'] if code == 488 else [])
                self.assertEqual([type(e) for e in events], [CCEventFail])
                self.assertIsNone(sip_t.noack_cb)

    def test_uas_invite_media_completion_after_final_response_is_noop(self):
        ua, tm, events = make_ua()
        _, sip_t, done = self._pending_initial_invite(ua, tm)
        sip_t.state = COMPLETED
        done(None, ex = SdpParseError('too late'))
        self.assertEqual([r.getSCode()[0] for r in tm.responses], [100])
        self.assertEqual(events, [])
        self.assertIsInstance(ua.state, UasStateIdle)

    def test_uas_reinvite_deferred_success(self):
        ua, tm, events = make_ua()
        ua.local_ua = 'TestSIP'
        state = UaStateConnected(ua)
        ua.state = state
        sip_t = self.FakeSipT()
        req = self._make_invite_req(ua, tm)
        event = CCEventUpdate(None, rtime = req.rtime, origin = 'caller')
        deferred = self._defer(ua, state, event, sip_t, req)
        # While the update is pending the UA is still Connected.
        self.assertIsInstance(ua.state, UaStateConnected)
        newbody = MsgBody(SDP.replace('127.0.0.1', '10.0.0.1'),
                          _ct('application/sdp'))
        newbody.parse()
        deferred[0](newbody)
        self.assertIsInstance(ua.state, UasStateUpdating)
        self.assertEqual(sip_t.cancel_cb, ua.state.cancel)

    def test_uas_reinvite_deferred_failure(self):
        ua, tm, events = make_ua()
        ua.local_ua = 'TestSIP'
        state = UaStateConnected(ua)
        ua.state = state
        sip_t = self.FakeSipT()
        req = self._make_invite_req(ua, tm)
        event = CCEventUpdate(None, rtime = req.rtime, origin = 'caller')
        deferred = self._defer(ua, state, event, sip_t, req)
        deferred[0](None, ex = ValueError('boom'))
        # The dialog stays up with the old media; the re-INVITE gets 502.
        self.assertIsInstance(ua.state, UaStateConnected)
        self.assertEqual([r.getSCode()[0] for r in tm.responses], [502])


class TestReinviteMalformedSdp(unittest.TestCase):
    """The exact CI path: a re-INVITE whose SDP body fails to parse (the
    test UAC sends an SDP without the mandatory 'c=' line) must be answered
    with the SDP error status and an RFC3326 Reason header through the real
    req.sendResponse()/SipRequest.genResponse() chain, keep the dialog up and
    must not let any exception escape UA.recvRequest()."""

    BAD_SDP = ('v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=session\r\nt=0 0\r\n'
               'm=audio 1 RTP/AVP 0\r\n')  # no 'c=' line

    class FakeSipT(object):
        state = TRYING
        cancel_cb = None
        noack_cb = None

    def _make_reinvite(self, ua, tm, body):
        req = SipRequest(
            'INVITE sip:bob@127.0.0.1:5060 SIP/2.0'
            '\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKtest9'
            '\r\nFrom: <sip:alice@127.0.0.1>;tag=alice1'
            '\r\nTo: <sip:bob@127.0.0.1>;tag=bob1'
            '\r\nCall-ID: test-call-id-1'
            '\r\nCSeq: 2 INVITE'
            '\r\nUser-Agent: TestUA'
            '\r\nContent-Type: application/sdp'
            '\r\nContent-Length: %d'
            '\r\n\r\n' % len(body) + body)
        req.rtime = MonoTime()
        return req

    def _connected_uas(self, ua):
        ua.local_ua = 'TestSIP'
        ua.origin = 'callee'
        ua.state = UaStateConnected(ua)
        ua.lSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.lSDP.parse()
        ua.rSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.rSDP.parse()
        # The generic UA filter: parses the body (raising SdpParseError on
        # the malformed input) before handing it to the application.
        ua.on_remote_sdp_change = lambda body, cb: body

    def test_late_reinvite_media_result(self):
        for transaction_state, expected_codes in ((RINGING, [100, 487]),
                                                  (COMPLETED, [100])):
            for error in (None, RtpProxyError('late failure')):
                with self.subTest(transaction_state=transaction_state, error=error):
                    ua, tm, events = make_ua()
                    self._connected_uas(ua)
                    callbacks = []
                    ua.on_remote_sdp_change = lambda body, cb: callbacks.append(cb)
                    req = self._make_reinvite(ua, tm, SDP.replace('127.0.0.1', '10.0.0.1'))
                    sip_t = self.FakeSipT()
                    self.assertIsNone(ua.recvRequest(req, sip_t))
                    self.assertIsNone(sip_t.cancel_cb)
                    ua.changeState((UaStateFailed,))
                    # A CANCEL may already have finalized the INVITE before completion.
                    sip_t.state = transaction_state
                    done, = callbacks
                    done(req.getBody() if error is None else None, ex=error)
                    self.assertEqual([r.getSCode()[0] for r in tm.responses], expected_codes)
                    self.assertIsInstance(ua.state, UaStateFailed)
                    self.assertEqual(events, [])

    def test_malformed_reinvite_body(self):
        ua, tm, events = make_ua()
        self._connected_uas(ua)
        req = self._make_reinvite(ua, tm, self.BAD_SDP)
        sip_t = self.FakeSipT()
        rval = ua.recvRequest(req, sip_t)
        codes = [r.getSCode()[0] for r in tm.responses]
        self.assertEqual(codes, [100, 488])
        resp = tm.responses[1]
        self.assertEqual(resp.getSCode(), (488, 'Not Acceptable Here'))
        self.assertEqual(resp.countHFs('reason'), 1)
        reason = resp.getHFBody('reason')
        self.assertEqual((reason.protocol, reason.cause), ('SIP', 488))
        self.assertIn('Mandatory "c=" media header is missing', reason.reason)
        # The dialog stays up with the old media; no state change, so
        # recvRequest() reports no new cancel/no-ACK callbacks.
        self.assertIsInstance(ua.state, UaStateConnected)
        self.assertIsNone(ua.uasResp)
        self.assertIsNone(rval)

    def test_on_reinvite_hook(self):
        """UA.onReinvite() must be invoked with the re-INVITE and the media
        update event so applications can inspect/annotate it."""
        calls = []
        class HookedUA(UA):
            def onReinvite(self, req, event_update):
                calls.append((req, event_update))
        tm = FakeTM()
        ua = HookedUA({'_sip_tm': tm}, event_cb = lambda e, u: None)
        ua.local_ua = 'TestSIP'
        ua.origin = 'callee'
        ua.cId = SipCallId()
        ua.state = UaStateConnected(ua)
        ua.lSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.lSDP.parse()
        ua.rSDP = MsgBody(SDP, _ct('application/sdp'))
        ua.rSDP.parse()
        ua.on_remote_sdp_change = lambda body, cb: body
        body = SDP.replace('127.0.0.1', '10.0.0.1')
        req = self._make_reinvite(ua, tm, body)
        sip_t = self.FakeSipT()
        self.assertIsNone(ua.recvRequest(req, sip_t))
        self.assertEqual(sip_t.cancel_cb, ua.state.cancel)
        self.assertEqual(sip_t.noack_cb, ua.disconnect)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][0], req)
        self.assertIsInstance(calls[0][1], CCEventUpdate)
        # A well-formed re-INVITE moves the UA to Updating.
        self.assertIsInstance(ua.state, UasStateUpdating)


if __name__ == '__main__':
    unittest.main()
