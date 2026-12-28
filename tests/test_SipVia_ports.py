import unittest
from hashlib import md5
from types import SimpleNamespace
from unittest.mock import Mock, patch

from sippy.Exceptions.SipParseError import SipParseError
from sippy.SipTransactionManager import SipTransactionManager
from sippy.SipVia import SipVia
from sippy.Udp_server import Udp_server


class TestViaPorts(unittest.TestCase):
    def test_port_range(self):
        for host in ('192.0.2.1', '[2001:db8::1]'):
            for port in ('1', '5060', '65535', '5060:5060'):
                with self.subTest(host=host, port=port):
                    via = SipVia(f'SIP/2.0/UDP {host}:{port}')
                    via.parse()
                    self.assertEqual(via.port, int(port.split(':')[0]))
            for port in ('0', '-1', '65536', '99999', '99999:99999'):
                with self.subTest(host=host, port=port):
                    via = SipVia(f'SIP/2.0/UDP {host}:{port}')
                    with self.assertRaises(SipParseError):
                        via.parse()
                    self.assertFalse(via.parsed)
            via = SipVia(f'SIP/2.0/UDP {host}')
            via.parse()
            self.assertIsNone(via.port)

    def test_invalid_invite_is_dropped_and_cached(self):
        packet = (b'INVITE sip:bob@example.com SIP/2.0\r\n'
                  b'Via: SIP/2.0/UDP 192.0.2.1:99999;branch=z9hG4bK-test\r\n'
                  b'From: <sip:alice@example.com>;tag=test\r\n'
                  b'To: <sip:bob@example.com>\r\n'
                  b'Call-ID: invalid-port\r\nCSeq: 1 INVITE\r\n'
                  b'Content-Length: 0\r\n\r\n')
        tm = object.__new__(SipTransactionManager)
        tm.global_config = {'_sip_logger': Mock(spec=['write'])}
        tm.l1rcache, tm.l2rcache = {}, {}
        tm.transmitMsg = Mock()
        peer = SimpleNamespace(address=('192.0.2.1', 5060), transport='udp')
        with patch('sippy.SipTransactionManager.dump_exception') as diagnostic:
            for _ in range(2):
                tm.handleIncoming(packet, peer, None, SimpleNamespace(realt=0))
            diagnostic.assert_called_once()
        tm.transmitMsg.assert_not_called()
        self.assertIn(md5(packet).digest(), tm.l1rcache)

    def test_invalid_destination_rejected_before_queueing(self):
        server = object.__new__(Udp_server)
        for port in (0, -1, 65536, 99999):
            with self.subTest(port=port), self.assertRaises(AssertionError):
                server.send_to(b'test', ('192.0.2.1', port))
