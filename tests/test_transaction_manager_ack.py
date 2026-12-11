import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from sippy.MsgBody import MsgBody
from sippy.SipRequest import SipRequest
from sippy.SipResponse import SipResponse
from sippy.SipTransactionManager import SipTransactionManager, UACK


class TestFinalResponseACK(unittest.TestCase):
    def setUp(self):
        self.tm = object.__new__(SipTransactionManager)
        self.tm.global_config = {'_sip_logger': Mock()}
        self.tm.tclient, self.tm.l1rcache, self.tm.l2rcache = {}, {}, {}
        self.tm.nat_traversal = False
        self.server = Mock(transport='udp')
        self.peer = SimpleNamespace(address=('127.0.0.1', 5060), transport='udp')
        self.server.getSIPaddr.return_value = (self.peer.address, 'udp')
        timer_patch = patch('sippy.SipTransactionManager.Timeout', side_effect=lambda *args: Mock())
        self.timeout = timer_patch.start()
        self.addCleanup(timer_patch.stop)

    def start(self, callback, method='INVITE', status='200 OK', version=2):
        headers = ('Via: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bKoriginal\r\n'
                   'From: <sip:a@localhost>;tag=local\r\n'
                   f'Call-ID: ack-test\r\nCSeq: 1 {method}\r\n')
        req = SipRequest(f'{method} sip:b@localhost SIP/2.0\r\n' + headers +
                         'To: <sip:b@localhost>\r\nContent-Length: 0\r\n\r\n')
        req.setTarget((self.peer.address, 'udp'))
        self.t = self.tm.newTransaction(req, callback, userv=self.server, cb_ifver=version)
        self.server.send_to.reset_mock()
        self.timeout.reset_mock()
        self.response = (f'SIP/2.0 {status}\r\n' + headers + 'To: <sip:b@localhost>;tag=remote\r\n'
                         'Contact: <sip:b@127.0.0.2>\r\nRecord-Route: <sip:127.0.0.3;lr>\r\n'
                         'Content-Length: 0\r\n\r\n').encode()

    def receive(self):
        self.tm.handleIncoming(self.response, self.peer, self.server, SimpleNamespace(realt=0))

    def test_inline_ack_precedes_callback_continuation(self):
        def callback(msg, t):
            t.uack = True
            t.ack.setBody(MsgBody('answer', mtype='text/plain'))
            self.tm.sendACK(t)
            self.server.send_to.assert_called_once()  # before upper layer can send BYE

        self.start(callback)
        self.receive()
        self.timeout.assert_not_called()
        self.assertFalse(self.tm.tclient)
        self.assertIsNone(self.t.ack)
        sent = self.server.send_to.call_args
        data, address = sent.args
        self.assertEqual(address, ('127.0.0.3', 5060))
        self.assertTrue(data.startswith(b'ACK sip:b@127.0.0.2 SIP/2.0'))
        self.assertIn(b';tag=remote', data)
        self.assertIn(b'Route: <sip:127.0.0.3;lr>', data)
        self.assertNotIn(b'z9hG4bKoriginal', data)
        self.assertTrue(data.endswith(b'\r\n\r\nanswer'))
        self.receive()
        self.assertEqual(self.server.send_to.call_args_list, [sent, sent])

    def test_deferred_ack_from_ringing(self):
        callback = Mock()
        self.start(callback)
        provisional = SipResponse(self.response.replace(b'200 OK', b'180 Ringing', 1))
        self.tm.incomingResponse(provisional, self.t, 'provisional')
        callback.side_effect = lambda msg, t: setattr(t, 'uack', True)
        self.receive()
        self.assertIs(self.t.state, UACK)
        timer = self.t.teG
        self.receive()
        self.server.send_to.assert_not_called()
        self.assertEqual(callback.call_count, 2)
        self.tm.sendACK(self.t)
        timer.cancel.assert_called()
        self.assertFalse(self.tm.tclient)
        self.server.send_to.assert_called_once()
        sent = self.server.send_to.call_args
        self.receive()
        self.assertEqual(self.server.send_to.call_args_list, [sent, sent])

    def test_ordinary_invite_final(self):
        self.start(lambda msg: self.server.send_to.assert_not_called(), status='486 Busy Here', version=1)
        self.receive()
        self.server.send_to.assert_called_once()
        self.assertIn(b'z9hG4bKoriginal', self.server.send_to.call_args.args[0])
        self.assertFalse(self.tm.tclient)

    def test_non_invite_final(self):
        callback = Mock()
        self.start(callback, method='BYE')
        self.receive()
        self.receive()
        callback.assert_called_once()
        self.server.send_to.assert_not_called()
        self.assertFalse(self.tm.tclient)
