"""Drive UAS ACK waits through the callback registered with the transaction manager."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from sippy.CCEvents import (CCEventConnect, CCEventDisconnect, CCEventFail, CCEventInfo, CCEventPreConnect,
                            CCEventRedirect, CCEventRing, CCEventUpdate)
from sippy.MsgBody import MsgBody
from sippy.SipAddress import SipAddress
from sippy.SipHeader import SipHeader
from sippy.SipRequest import SipRequest
from sippy.SipTransactionManager import SipTransactionManager, TRYING
from sippy.Time.MonoTime import MonoTime
from sippy.UA import UA
from sippy.UaStateConnected import UaStateConnected
from sippy.UacStateUpdating import UacStateUpdating
from sippy.UasStatePreConnect import UasStatePreConnect
from sippy.UasStatePreConnectNoWait import UasStatePreConnectNoWait
from sippy.UasStateRinging import UasStateRinging
from sippy.UasStateTrying import UasStateTrying
from sippy.UasStateUpdating import UasStateUpdating


def sdp(port):
    return MsgBody('v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=test\r\n'
                   f'c=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n')


class TestUasPreConnect(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.connected = Mock()
        self.tm = Mock(spec=SipTransactionManager)
        self.ua = UA({'_sip_tm': self.tm}, conn_cbs=(self.connected,),
                     event_cb=lambda event, ua: self.events.append(event))
        self.ua.startCreditTimer = Mock()

    def request(self, method, cseq, body=None):
        tag = '' if self.ua.state is None else f';tag={self.ua.lTag}'
        req = SipRequest(f'{method} sip:bob@127.0.0.1 SIP/2.0\r\n'
                         f'Via: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK{cseq}{method}\r\n'
                         'From: <sip:alice@127.0.0.1>;tag=alice1\r\n'
                         f'To: <sip:bob@127.0.0.1>{tag}\r\n'
                         'Call-ID: preconnect-test\r\n'
                         f'CSeq: {cseq} {method}\r\n'
                         'Contact: <sip:alice@127.0.0.1:5060>\r\n\r\n')
        req.setBody(body)
        req.rtime = MonoTime()
        return req

    def invite(self, cseq, body=None):
        tr = SimpleNamespace(state=TRYING, noack_cb=None, cancel_cb=None)
        self.ua.recvRequest(self.request('INVITE', cseq, body), tr)

    def final_response(self, event, state):
        self.ua.recvEvent(event)
        # NoWait is a subclass of PreConnect: check the precise transition.
        self.assertIs(type(self.ua.state), state)
        self.assertTrue(self.ua.isConnected())
        sent = self.tm.sendResponse.call_args
        resp = sent.args[0]
        self.assertEqual(resp.getSCode()[:2], event.getData()[:2])
        self.assertEqual(resp.getHFBody('cseq').getCSeqNum(), self.ua.rCSeq)
        ack_cb = sent.kwargs.get('ack_cb')
        self.assertTrue(callable(ack_cb), 'the INVITE final must register an ACK callback')
        return ack_cb

    def test_early_disconnect_uses_ua_hook(self):
        self.invite(1)
        event = CCEventDisconnect()
        self.assertEqual(self.ua.onEarlyUasDisconnect(event), (500, 'Disconnected'))
        self.ua.onEarlyUasDisconnect = Mock(return_value=(480, 'Temporarily Unavailable'))
        event.extra_headers = (SipHeader('X-Test: disconnect'),)
        self.ua.recvEvent(event)
        self.ua.onEarlyUasDisconnect.assert_called_once_with(event)
        resp = self.tm.sendResponse.call_args.args[0]
        self.assertEqual(resp.getSCode(), (480, 'Temporarily Unavailable'))
        self.assertEqual(str(resp.getHFBody('x-test')), 'disconnect')
        self.assertIsInstance(self.ua.state, self.ua.UaStateDisconnected)

    def test_ringing_info_in_both_directions(self):
        self.invite(1)
        self.ua.recvEvent(CCEventRing((180, 'Ringing', None)))
        self.tm.sendResponse.reset_mock()
        self.ua.recvEvent(CCEventRing((100, 'Trying', None)))
        self.tm.sendResponse.assert_not_called()

        req = self.request('INFO', 2, sdp(4000))
        self.ua.recvRequest(req, SimpleNamespace())
        self.assertEqual(self.tm.sendResponse.call_args.args[0].getSCode(), (200, 'OK'))
        info = self.events[-1]
        self.assertIsInstance(info, CCEventInfo)
        self.assertIs(info.getData(), req.getBody())

        info.extra_headers = (SipHeader('X-Test: info'),)
        self.ua.recvEvent(info)
        self.tm.newTransaction.assert_called_once()
        sent = self.tm.newTransaction.call_args.args[0]
        self.assertEqual(sent.getMethod(), 'INFO')
        self.assertIs(sent.getBody(), req.getBody())
        self.assertEqual(str(sent.getHFBody('x-test')), 'info')
        self.assertIsInstance(self.ua.state, UasStateRinging)

    def test_initial_preconnect_confirms_at_ack(self):
        self.invite(1)
        self.assertIsInstance(self.ua.state, UasStateTrying)
        self.events.clear()
        self.ua.expire_timer = expiry = Mock()
        self.ua.no_progress_timer = no_progress = Mock()
        ack_cb = self.final_response(CCEventPreConnect((200, 'OK', sdp(4000))),
                                     UasStatePreConnect)
        no_progress.cancel.assert_called_once_with()
        expiry.cancel.assert_not_called()
        self.connected.assert_not_called()
        self.ua.startCreditTimer.assert_not_called()
        self.assertIsNone(self.ua.connect_ts)
        self.assertEqual(self.events, [])

        self.ua.on_remote_sdp_change = Mock(side_effect=lambda body, done: body)
        ack = self.request('ACK', 1, sdp(4002))
        ack_cb(ack)
        self.assertIsInstance(self.ua.state, UaStateConnected)
        expiry.cancel.assert_called_once_with()
        self.ua.startCreditTimer.assert_called_once_with(ack.rtime)
        self.connected.assert_called_once_with(self.ua, ack.rtime, 'caller')
        self.assertEqual(self.ua.connect_ts, ack.rtime)
        self.ua.on_remote_sdp_change.assert_called_once()
        self.assertEqual(self.ua.rSDP.localStr(), ack.getBody().localStr())
        event, = self.events
        self.assertIsInstance(event, CCEventConnect)
        self.assertEqual(event.getData(), ('ACK', 'ACK', ack.getBody()))
        self.assertEqual((event.rtime, event.origin), (ack.rtime, 'caller'))

        ack_cb(ack)
        self.assertEqual(self.events, [event])
        self.connected.assert_called_once()
        self.ua.startCreditTimer.assert_called_once()
        self.ua.on_remote_sdp_change.assert_called_once()

    def test_initial_no_wait_connects_at_final_not_ack(self):
        offer = sdp(4000)
        self.invite(1, offer)
        self.ua.recvEvent(CCEventRing((180, 'Ringing', None)))
        self.assertIsInstance(self.ua.state, UasStateRinging)
        self.events.clear()
        self.ua.expire_timer = expiry = Mock()
        answer = CCEventConnect((200, 'OK', sdp(4002)), origin='callee')
        ack_cb = self.final_response(answer, UasStatePreConnectNoWait)
        expiry.cancel.assert_called_once_with()
        self.connected.assert_called_once_with(self.ua, answer.rtime, 'callee')
        self.ua.startCreditTimer.assert_called_once_with(answer.rtime)
        self.assertEqual(self.ua.connect_ts, answer.rtime)

        self.ua.on_remote_sdp_change = Mock()
        ack_cb(self.request('ACK', 1, sdp(4999)))
        self.assertIsInstance(self.ua.state, UaStateConnected)
        self.assertEqual(self.events, [])
        self.ua.on_remote_sdp_change.assert_not_called()
        self.assertEqual(self.ua.rSDP.localStr(), offer.localStr())
        self.connected.assert_called_once()
        self.ua.startCreditTimer.assert_called_once()
        self.assertEqual(self.ua.connect_ts, answer.rtime)

    def test_491_and_only_latest_outbound_update_replayed(self):
        self.invite(1)
        ack_cb = self.final_response(CCEventPreConnect((200, 'OK', sdp(4000))),
                                     UasStatePreConnect)
        waiting = self.ua.state
        self.events.clear()
        self.invite(2, sdp(4002))
        rejected = self.tm.sendResponse.call_args.args[0]
        self.assertEqual(rejected.getSCode()[0], 491)
        self.assertEqual(rejected.getHFBody('cseq').getCSeqNum(), 2)
        latest = sdp(4006)
        for body in (sdp(4004), latest):
            self.ua.recvEvent(CCEventUpdate(body))
        self.assertIs(self.ua.state, waiting)
        self.assertEqual(self.events, [])
        self.tm.newTransaction.assert_not_called()

        # ACK is for the original INVITE, not the one that received 491.
        ack = self.request('ACK', 1, sdp(4008))
        ack_cb(ack)
        self.assertIsNone(waiting.pending_ev_update)
        self.assertIsInstance(self.ua.state, UacStateUpdating)
        self.tm.newTransaction.assert_called_once()
        replay = self.tm.newTransaction.call_args.args[0]
        self.assertEqual(replay.getMethod(), 'INVITE')
        self.assertEqual(replay.getBody().localStr(), latest.localStr())
        self.assertEqual([type(e) for e in self.events], [CCEventConnect])

        waiting.recvACK(ack)  # a stale state must not confirm again
        ack_cb(ack)  # dispatched to UAC Updating; neither confirm nor replay again
        self.assertIsInstance(self.ua.state, UacStateUpdating)
        self.tm.newTransaction.assert_called_once()
        self.connected.assert_called_once()
        self.assertEqual([type(e) for e in self.events], [CCEventConnect])

    def test_connect_callback_can_disconnect_during_ack(self):
        self.invite(1)
        ack_cb = self.final_response(CCEventPreConnect((200, 'OK', sdp(4000))),
                                     UasStatePreConnect)
        self.events.clear()
        self.ua.recvEvent(CCEventUpdate(sdp(4002)))
        waiting = self.ua.state

        def disconnect_on_connect(ua, rtime, origin):
            self.assertIs(ua.state, waiting)
            ua.disconnect(rtime, origin)

        self.connected.side_effect = disconnect_on_connect
        ack_cb(self.request('ACK', 1, sdp(4004)))
        self.assertIsInstance(self.ua.state, self.ua.UaStateDisconnected)
        self.assertEqual([e.name for e in self.events], ['CCEventDisconnect'])
        self.tm.newTransaction.assert_called_once()
        self.assertEqual(self.tm.newTransaction.call_args.args[0].getMethod(), 'BYE')

    def begin_ack_media(self, hook):
        self.invite(1)
        ack_cb = self.final_response(CCEventPreConnect((200, 'OK', sdp(4000))),
                                     UasStatePreConnect)
        self.events.clear()
        self.ua.on_remote_sdp_change = hook
        ack = self.request('ACK', 1, sdp(4002))
        ack_cb(ack)
        return ack_cb, ack

    def test_pending_ack_media_owns_dialog_until_success(self):
        callbacks = []
        ack_cb, ack = self.begin_ack_media(lambda body, done: callbacks.append(done))
        ack_cb(ack)
        done, = callbacks
        self.connected.assert_called_once()
        self.ua.startCreditTimer.assert_called_once()
        self.ua.recvEvent(CCEventUpdate(sdp(4004)))
        latest = sdp(4006)
        self.ua.recvEvent(CCEventUpdate(latest))
        self.invite(2, sdp(4008))
        self.assertEqual(self.tm.sendResponse.call_args.args[0].getSCode()[0], 491)
        self.assertIs(type(self.ua.state), UasStatePreConnect)
        self.tm.newTransaction.assert_not_called()
        self.assertEqual(self.events, [])
        self.ua.recvRequest(self.request('INFO', 3), SimpleNamespace())
        filtered = sdp(4010)
        done(filtered)
        done(None, ex=ValueError('duplicate'))
        self.assertEqual([type(e) for e in self.events], [CCEventInfo, CCEventConnect])
        connect = self.events[-1]
        self.assertEqual(connect.getData(), ('ACK', 'ACK', ack.getBody()))
        self.assertEqual((connect.rtime, connect.origin), (ack.rtime, 'caller'))
        self.assertEqual(self.ua.rSDP.localStr(), filtered.localStr())
        self.assertIsInstance(self.ua.state, UacStateUpdating)
        self.tm.newTransaction.assert_called_once()
        replay = self.tm.newTransaction.call_args.args[0]
        self.assertEqual(replay.getBody().localStr(), latest.localStr())

    def test_stale_ack_completion_after_disconnect(self):
        callbacks = []
        self.begin_ack_media(lambda body, done: callbacks.append(done))
        self.ua.recvEvent(CCEventUpdate(sdp(4004)))
        self.ua.disconnect()
        before = self.ua.rSDP
        callbacks[0](sdp(4006))
        self.assertIs(self.ua.rSDP, before)
        self.assertIsInstance(self.ua.state, self.ua.UaStateDisconnected)
        self.assertEqual([type(e) for e in self.events], [CCEventDisconnect])
        self.tm.newTransaction.assert_called_once()
        self.assertEqual(self.tm.newTransaction.call_args.args[0].getMethod(), 'BYE')

    def test_inline_ack_completion_emits_in_connected_state(self):
        states = []

        def inline(body, done):
            done(body)
            states.append(type(self.ua.state))
            return body

        self.begin_ack_media(inline)
        self.assertEqual(states, [UaStateConnected])
        self.assertEqual([type(e) for e in self.events], [CCEventConnect])
        self.connected.assert_called_once()

    def test_deferred_ack_media_failure_disconnects_once(self):
        self.invite(1)
        ack_cb = self.final_response(CCEventPreConnect((200, 'OK', sdp(4000))),
                                     UasStatePreConnect)
        callbacks = []
        self.ua.on_remote_sdp_change = lambda body, done: callbacks.append(done)
        self.events.clear()
        ack_cb(self.request('ACK', 1, sdp(4002)))
        self.assertIs(type(self.ua.state), UasStatePreConnect)
        done, = callbacks
        self.ua.recvEvent(CCEventUpdate(sdp(4004)))
        done(None, ex=ValueError('invalid ACK media'))
        done(sdp(4004))
        self.assertIsInstance(self.ua.state, self.ua.UaStateDisconnected)
        self.assertEqual([type(e) for e in self.events], [CCEventFail])
        self.assertEqual(self.events[0].getData()[0], 502)
        self.tm.newTransaction.assert_called_once()
        self.assertEqual(self.tm.newTransaction.call_args.args[0].getMethod(), 'BYE')

    def reinvite(self, body):
        self.invite(1, sdp(4000))
        ack_cb = self.final_response(CCEventConnect((200, 'OK', sdp(4002))),
                                     UasStatePreConnectNoWait)
        ack_cb(self.request('ACK', 1))
        self.invite(2, body)
        self.assertIsInstance(self.ua.state, UasStateUpdating)
        self.assertIsInstance(self.events[-1], CCEventUpdate)
        self.connected.reset_mock()
        self.ua.startCreditTimer.reset_mock()
        self.events.clear()

    def test_reinvite_preconnect_replaces_credit_timer_at_ack(self):
        self.reinvite(None)
        self.ua.credit_timer = old_credit = Mock()
        ack_cb = self.final_response(CCEventPreConnect((200, 'OK', sdp(4004))),
                                     UasStatePreConnect)
        self.connected.assert_not_called()
        self.ua.startCreditTimer.assert_not_called()
        old_credit.cancel.assert_not_called()
        ack = self.request('ACK', 2, sdp(4006))
        ack_cb(ack)
        self.assertIsInstance(self.ua.state, UaStateConnected)
        old_credit.cancel.assert_called_once_with()
        self.ua.startCreditTimer.assert_called_once_with(ack.rtime)
        self.connected.assert_called_once_with(self.ua, ack.rtime, 'caller')
        self.assertEqual(self.ua.connect_ts, ack.rtime)
        self.assertEqual([type(e) for e in self.events], [CCEventConnect])
        self.assertEqual(self.ua.rSDP.localStr(), ack.getBody().localStr())

    def check_reinvite_no_wait(self, event):
        self.reinvite(sdp(4004))
        established = self.ua.connect_ts
        self.ua.credit_timer = old_credit = Mock()
        ack_cb = self.final_response(event, UasStatePreConnectNoWait)
        final = self.tm.sendResponse.call_args.args[0]
        ack_cb(self.request('ACK', 2))
        self.assertIsInstance(self.ua.state, UaStateConnected)
        self.assertEqual(self.ua.connect_ts, established)
        old_credit.cancel.assert_not_called()
        self.connected.assert_not_called()
        self.ua.startCreditTimer.assert_not_called()
        self.assertEqual(self.events, [])
        self.tm.newTransaction.assert_not_called()
        return final

    def test_reinvite_connect_does_not_reconnect(self):
        self.check_reinvite_no_wait(CCEventConnect((200, 'OK', sdp(4006))))

    def test_reinvite_fail_waits_for_ack(self):
        self.check_reinvite_no_wait(CCEventFail((488, 'Not Acceptable Here')))
        self.assertIsNone(self.ua.rSDP)

    def test_reinvite_redirect_waits_for_ack(self):
        target = SipAddress('<sip:carol@127.0.0.1>')
        event = CCEventRedirect((302, 'Moved Temporarily', None, (target,)))
        final = self.check_reinvite_no_wait(event)
        self.assertEqual(str(final.getHFBody('contact').getUrl()), 'sip:carol@127.0.0.1')
