import queue
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from sippy.Exceptions.SipParseError import SipParseError
from sippy.Network_server import Remote_address
from sippy.SipRequest import SipRequest
from sippy.SipResponse import SipResponse
from sippy.SipTransactionManager import SipTransactionManager, TRYING
from sippy.SipURL import SipURL
from sippy.SipVia import SipVia
from sippy.Udp_server import Udp_server, Udp_server_opts
from sippy.UA import UA


def packet(start='INVITE sip:bob@example.com SIP/2.0', extra='', via_extra=''):
    return (start + '\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-test' +
            via_extra + '\r\nFrom: <sip:alice@example.com>;tag=test\r\n'
            'To: <sip:bob@example.com>\r\nCall-ID: port-test\r\nCSeq: 1 INVITE\r\n' +
            extra + 'Content-Length: 0\r\n\r\n').encode()


class TestDestinationPorts(unittest.TestCase):
    def setUp(self):
        self.tm = object.__new__(SipTransactionManager)
        self.tm.global_config = {'_sip_logger': Mock(spec=['write'])}
        self.tm.tclient, self.tm.tserver = {}, {}
        self.tm.l1rcache, self.tm.l2rcache = {}, {}
        self.tm.req_consumers = {}
        self.server = object.__new__(Udp_server)
        self.server.uopts = Udp_server_opts(('192.0.2.2', 5060), None)
        self.server.uopts.family = socket.AF_INET
        self.server.sendqueue = queue.Queue()
        self.peer = Remote_address(('192.0.2.1', 5090), 'udp')
        self.now = SimpleNamespace(realt=0)
        diagnostic = patch('sippy.SipTransactionManager.dump_exception')
        self.diagnostic = diagnostic.start()
        self.addCleanup(diagnostic.stop)

    def receive(self, data):
        self.tm.handleIncoming(data, self.peer, self.server, self.now)

    def test_uri_ports(self):
        for host in ('192.0.2.1', '[2001:db8::1]'):
            for port in ('1', '5060', '65535', '05060', '5060:5060'):
                with self.subTest(host=host, port=port):
                    url = SipURL('sip:x@%s:%s' % (host, port))
                    self.assertEqual(url.getAddr(), (host, int(port.split(':')[0])))
            for port in ('-1', '65536', '99999', '99999:99999', 'abc',
                         '+5060', '1_000', '１２', '1:2'):
                with self.subTest(host=host, port=port), self.assertRaises(SipParseError):
                    SipURL('sip:x@%s:%s' % (host, port))
            for suffix in ('', ':'):
                self.assertEqual(SipURL('sip:x@' + host + suffix).getAddr(), (host, 5060))

    def test_bracket_delimiters(self):
        for host in ('[2001:db8::1', '[2001:db8::1]junk', '[2001:db8::1]junk:5060'):
            with self.subTest(host=host):
                with self.assertRaises(SipParseError):
                    SipURL('sip:x@' + host)
                with self.assertRaises(SipParseError):
                    SipVia('SIP/2.0/UDP ' + host).parse()

    def test_rport(self):
        for suffix, expected in (('', 5060), (';rport', 5060), (';rport=1', 1),
                                 (';rport=65535', 65535)):
            via = SipVia('SIP/2.0/UDP 192.0.2.1' + suffix)
            via.parse()
            self.assertEqual(via.getTAddr()[1], expected)
        for port in ('', 'abc', '0', '-1', '65536', '99999', '+5060', '1_000', '１２'):
            via = SipVia('SIP/2.0/UDP 192.0.2.1;rport=' + port)
            via.parse()
            with self.subTest(port=port), self.assertRaises(SipParseError):
                via.getTAddr()

    def test_request_rport_is_replaced_before_server_transaction(self):
        # Exercise real allocation, sendResponse and timer-D cleanup, not just getTAddr.
        for value in ('', '=abc', '=99999', '=0', '=-1'):
            with self.subTest(value=value), patch('sippy.SipTransactionManager.Timeout'):
                self.tm.l1rcache = {}
                self.tm.req_cb = lambda req, t: (req.genResponse(200, 'OK'), None, None)
                self.receive(packet(via_extra=';rport' + value))
                data, address = self.server.sendqueue.get_nowait()
                self.assertEqual(address, self.peer.address)
                self.assertIn(b'rport=5090', data)
                self.assertEqual(len(self.tm.tserver), 1)
                transaction = next(iter(self.tm.tserver.values()))
                self.tm.timerD(transaction)
                self.assertEqual(self.tm.tserver, {})

    def test_bad_request_routing_rejected_before_allocation(self):
        self.tm.req_cb = Mock()
        for name in ('Contact', 'Record-Route', 'RURI'):
            for target in ('sip:x@192.0.2.1:99999', 'sip:x@192.0.2.1:abc',
                           'sip:x@[2001:db8::1'):
                with self.subTest(name=name, target=target):
                    data = packet(extra='%s: <%s>\r\n' % (name, target)) if name != 'RURI' else \
                        packet(start='INVITE %s SIP/2.0' % target)
                    self.receive(data)
                    response, address = self.server.sendqueue.get_nowait()
                    self.assertTrue(response.startswith(b'SIP/2.0 400 '))
                    self.assertEqual(address, self.peer.address)
                    self.assertEqual(self.tm.tserver, {})
        self.tm.req_cb.assert_not_called()

    def test_bad_response_routing_keeps_timeout_and_callback_untouched(self):
        # A malformed response is discarded; the outstanding request can still time out.
        for name in ('Contact', 'Record-Route'):
            for target in ('sip:x@192.0.2.1:99999', 'sip:x@192.0.2.1:abc',
                           'sip:x@[2001:db8::1'):
                with self.subTest(name=name, target=target):
                    data = packet('SIP/2.0 200 OK', '%s: <%s>\r\n' % (name, target))
                    tid = SipResponse(data).getTId(True, True)
                    t = SimpleNamespace(state=TRYING, needack=True, teA=Mock(spec=['cancel']),
                                        teB=Mock(spec=['cancel']), resp_cb=Mock())
                    self.tm.tclient = {tid: t}
                    self.receive(data)
                    t.teA.cancel.assert_not_called()
                    t.teB.cancel.assert_not_called()
                    t.resp_cb.assert_not_called()
                    self.assertIs(self.tm.tclient[tid], t)
                    self.assertTrue(self.server.sendqueue.empty())

    def test_bad_ack_is_not_answered(self):
        self.tm.req_cb = Mock()
        for data in (packet(start='ACK sip:x@192.0.2.1:99999 SIP/2.0'),
                     packet(start='ACK sip:x@example.com SIP/2.0',
                            extra='Route: <sip:x@192.0.2.1:99999>\r\n')):
            self.receive(data)
        self.assertTrue(self.server.sendqueue.empty())
        self.assertEqual(self.tm.tserver, {})
        self.tm.req_cb.assert_not_called()

    def test_valid_final_response_routes_ack_and_cleans_up(self):
        for code in (200, 302):
            with self.subTest(code=code), patch('sippy.SipTransactionManager.Timeout'):
                self.tm.l1rcache = {}
                request = SipRequest(packet())
                request.setTarget((('192.0.2.1', 5060), 'udp'))
                callback = Mock()
                self.tm.newTransaction(request, callback, userv=self.server)
                self.server.sendqueue.get_nowait()  # Outgoing INVITE, queued only.
                response = packet('SIP/2.0 %d Test' % code,
                                  'Contact: <sip:x@192.0.2.3:5070>\r\n'
                                  'Record-Route: <sip:192.0.2.4:5080;lr>\r\n')
                self.receive(response)
                data, address = self.server.sendqueue.get_nowait()
                self.assertTrue(data.startswith(b'ACK sip:x@192.0.2.3:5070 '))
                self.assertEqual(address, ('192.0.2.4', 5080))
                self.assertEqual(self.tm.tclient, {})
                callback.assert_called_once()

    def test_nat_contact_zero_repaired_before_validation(self):
        for nat in (False, True):
            with self.subTest(nat=nat), patch('sippy.SipTransactionManager.Timeout'):
                self.tm.nat_traversal = nat
                self.tm.l1rcache = {}
                seen = []
                def accept(req, t):
                    seen.append(req.getHFBody('contact').getUrl().getTAddr())
                    return req.genResponse(200, 'OK'), None, None
                self.tm.req_cb = accept
                self.receive(packet(extra='Contact: <sip:x@203.0.113.5:0>\r\n'))
                response, address = self.server.sendqueue.get_nowait()
                self.assertNotEqual(address[1], 0)
                if nat:
                    self.assertEqual(seen, [(self.peer.address, 'udp')])
                    self.assertTrue(response.startswith(b'SIP/2.0 200 '))
                    self.tm.timerD(next(iter(self.tm.tserver.values())))
                else:
                    self.assertEqual(seen, [])
                    self.assertTrue(response.startswith(b'SIP/2.0 400 '))
                    self.assertEqual(self.tm.tserver, {})
        url = SipURL('sip:x@203.0.113.5:0')
        self.assertEqual(url.port, 0)
        with self.assertRaises(SipParseError):
            url.getTAddr()

    def test_unused_response_headers_stay_lazy(self):
        for method, code in (('REGISTER', 200), ('INVITE', 180), ('INVITE', 200)):
            with self.subTest(method=method, code=code), patch('sippy.SipTransactionManager.Timeout'):
                self.tm.l1rcache = {}
                reqdata = packet(start=method + ' sip:x@example.com SIP/2.0').replace(
                    b'CSeq: 1 INVITE', ('CSeq: 1 ' + method).encode())
                request = SipRequest(reqdata)
                request.setTarget((('192.0.2.1', 5060), 'udp'))
                callback = Mock()
                t = self.tm.newTransaction(request, callback, userv=self.server)
                self.server.sendqueue.get_nowait()
                extra = ('Contact: <sip:x@192.0.2.3:5070>\r\n'
                         'Contact: <tel:+15551234>\r\nRoute: <urn:uuid:1234>\r\n')
                if code == 180:
                    extra = 'Contact: <tel:+15551234>\r\nRecord-Route: <urn:uuid:1234>\r\n'
                data = packet('SIP/2.0 %d Test' % code, extra).replace(
                    b'CSeq: 1 INVITE', ('CSeq: 1 ' + method).encode())
                self.receive(data)
                callback.assert_called_once()
                if code == 180:
                    self.tm.timerC(t)
                else:
                    self.assertEqual(self.tm.tclient, {})
                if method == 'INVITE' and code == 200:
                    self.server.sendqueue.get_nowait()

    def test_consumed_request_parse_errors_get_400(self):
        for target in ('sip:x@192.0.2.3;ttl=abc', 'urn:uuid:1234', 'tel:+15551234'):
            with self.subTest(target=target):
                self.tm.req_cb = Mock()
                self.receive(packet(extra='Contact: <%s>\r\n' % target))
                response, address = self.server.sendqueue.get_nowait()
                self.assertTrue(response.startswith(b'SIP/2.0 400 '))
                self.assertEqual(address, self.peer.address)
                self.assertEqual(self.tm.tserver, {})
                self.tm.req_cb.assert_not_called()
        with patch('sippy.SipTransactionManager.Timeout'):
            self.tm.req_cb = lambda req, t: (req.genResponse(200, 'OK'), None, None)
            self.receive(packet('OPTIONS sip:x@example.com SIP/2.0',
                                'Contact: <tel:+15551234>\r\nRoute: <urn:uuid:1234>\r\n').replace(
                                    b'CSeq: 1 INVITE', b'CSeq: 1 OPTIONS'))
            response, _ = self.server.sendqueue.get_nowait()
            self.assertTrue(response.startswith(b'SIP/2.0 200 '))
            self.assertEqual(self.tm.tserver, {})

    def test_malformed_consumed_ruri_and_nat_contact(self):
        for target in ('sip:x@192.0.2.3;ttl=abc', 'urn:uuid:1234'):
            with self.subTest(target=target):
                self.receive(packet('INVITE %s SIP/2.0' % target))
                response, _ = self.server.sendqueue.get_nowait()
                self.assertTrue(response.startswith(b'SIP/2.0 400 '))
                self.receive(packet('ACK %s SIP/2.0' % target))
                self.assertTrue(self.server.sendqueue.empty())
        self.tm.nat_traversal = True
        self.tm.req_cb = Mock()
        for method in ('OPTIONS', 'ACK'):
            self.receive(packet('%s sip:x@example.com SIP/2.0' % method,
                                'Contact: <sip:x@192.0.2.3;ttl=abc>\r\n'))
            if method != 'ACK':
                response, _ = self.server.sendqueue.get_nowait()
                self.assertTrue(response.startswith(b'SIP/2.0 400 '))
        self.assertTrue(self.server.sendqueue.empty())
        self.tm.req_cb.assert_not_called()
        self.assertEqual(self.tm.tserver, {})

    def test_response_nat_repair_precedes_destination_validation(self):
        with patch('sippy.SipTransactionManager.Timeout'):
            self.tm.nat_traversal = True
            request = SipRequest(packet())
            request.setTarget((('192.0.2.1', 5060), 'udp'))
            callback = Mock()
            self.tm.newTransaction(request, callback, userv=self.server)
            self.server.sendqueue.get_nowait()
            self.receive(packet('SIP/2.0 200 OK', 'Contact: <sip:x@10.0.0.1:0>\r\n'))
            response, address = self.server.sendqueue.get_nowait()
            self.assertTrue(response.startswith(b'ACK '))
            self.assertEqual(address, self.peer.address)
            callback.assert_called_once()
            self.assertEqual(self.tm.tclient, {})

    def test_via_legal_colon_whitespace(self):
        for host in ('192.0.2.1', '[2001:db8::1]'):
            for sep in (' : ', ': ', '\t:\t'):
                via = SipVia('SIP/2.0/UDP ' + host + sep + '5060;branch=test')
                via.parse()
                self.assertEqual(via.getAddr(), (host, 5060))

    def test_dropped_response_reaches_real_timeout_408_and_cleanup(self):
        with patch('sippy.SipTransactionManager.Timeout'):
            request = SipRequest(packet())
            request.setTarget((('192.0.2.1', 5060), 'udp'))
            callback = Mock()
            t = self.tm.newTransaction(request, callback, userv=self.server)
            self.server.sendqueue.get_nowait()
            timer_b = t.teB
            self.receive(packet('SIP/2.0 200 OK', 'Contact: <sip:x@192.0.2.1:0>\r\n'))
            timer_b.cancel.assert_not_called()
            callback.assert_not_called()
            self.tm.timerB(t)
            self.assertEqual(callback.call_args.args[0].getSCode()[0], 408)
            self.tm.timerC(t)
            self.assertEqual(self.tm.tclient, {})
            self.assertTrue(self.server.sendqueue.empty())

    def test_addr_spec_whitespace_before_parameters(self):
        for host, suffix in (('192.0.2.1', ':5060'),
                             ('[2001:db8::1]', ''), ('[2001:db8::1]', ':5060')):
            for sws in (' ', '\t'):
                with self.subTest(host=host, suffix=suffix, sws=sws), \
                        patch('sippy.SipTransactionManager.Timeout'):
                    uri = 'sip:a@' + host + suffix + sws
                    data = packet(extra='Contact: %s;expires=60\r\n' % uri)
                    data = data.replace(b'From: <sip:alice@example.com>;tag=test',
                                        ('From: %s;tag=test' % uri).encode())
                    seen = []
                    def accept(req, t):
                        seen.append((req.getHFBody('from').getUrl().getAddr(),
                                     req.getHFBody('contact').getUrl().getAddr()))
                        return req.genResponse(200, 'OK'), None, None
                    self.tm.req_cb = accept
                    self.receive(data)
                    self.assertEqual(seen, [((host, 5060), (host, 5060))])
                    self.server.sendqueue.get_nowait()
                    self.tm.timerD(next(iter(self.tm.tserver.values())))

    def test_only_selected_route_must_be_sendable(self):
        for loose in ('', ';lr'):
            with self.subTest(loose=loose), patch('sippy.SipTransactionManager.Timeout'):
                self.tm.l1rcache = {}
                request = SipRequest(packet())
                request.setTarget((('192.0.2.1', 5060), 'udp'))
                callback = Mock()
                self.tm.newTransaction(request, callback, userv=self.server)
                self.server.sendqueue.get_nowait()
                self.receive(packet('SIP/2.0 200 OK',
                    'Contact: <sip:x@192.0.2.3:0>\r\n'
                    'Record-Route: <sip:192.0.2.5:0;lr>\r\n'
                    'Record-Route: <sip:192.0.2.4:5080%s>\r\n' % loose))
                ack, address = self.server.sendqueue.get_nowait()
                self.assertEqual(address, ('192.0.2.4', 5080))
                self.assertIn(b'192.0.2.5:0', ack)
                self.assertIn(b'x@192.0.2.3:0', ack)
                callback.assert_called_once()
                self.assertEqual(self.tm.tclient, {})

                seen = []
                def accept(req, t):
                    seen.append(req.getHFBody('contact').getUrl().port)
                    ua = SimpleNamespace(rTarget=req.getHFBody('contact').getUrl(),
                                         outbound_proxy=None)
                    UA.updateRouting(ua, req, update_rtarget=False, reverse_routes=False)
                    self.assertEqual(ua.rAddr, (('192.0.2.4', 5080), 'udp'))
                    return req.genResponse(200, 'OK'), None, None
                self.tm.req_cb = accept
                self.receive(packet('INVITE sip:x@192.0.2.2:0 SIP/2.0',
                    'Contact: <sip:x@192.0.2.3:0>\r\n'
                    'Record-Route: <sip:192.0.2.4:5080%s>\r\n'
                    'Record-Route: <sip:192.0.2.5:0;lr>\r\n' % loose))
                self.assertEqual(seen, [0])
                self.server.sendqueue.get_nowait()
                self.tm.timerD(next(iter(self.tm.tserver.values())))

    def test_selected_zero_route_rejected(self):
        for loose in ('', ';lr'):
            with self.subTest(loose=loose), patch('sippy.SipTransactionManager.Timeout'):
                self.tm.l1rcache = {}
                self.tm.req_cb = Mock()
                extra = ('Contact: <sip:x@192.0.2.3:5060>\r\n'
                         'Record-Route: <sip:192.0.2.4:0%s>\r\n' % loose)
                self.receive(packet(extra=extra))
                response, _ = self.server.sendqueue.get_nowait()
                self.assertTrue(response.startswith(b'SIP/2.0 400 '))
                self.tm.req_cb.assert_not_called()
                request = SipRequest(packet())
                request.setTarget((('192.0.2.1', 5060), 'udp'))
                callback = Mock()
                t = self.tm.newTransaction(request, callback, userv=self.server)
                self.server.sendqueue.get_nowait()
                self.receive(packet('SIP/2.0 200 OK', extra))
                callback.assert_not_called()
                t.teB.cancel.assert_not_called()
                self.assertTrue(self.server.sendqueue.empty())
                self.tm.timerC(t)

    def test_routing_error_preserves_vias_and_compact_correlation(self):
        for compact in (False, True):
            data = packet(extra='Contact: <sip:x@192.0.2.3:0>\r\n')
            data = data.replace(b'From:',
                b'Via: SIP/2.0/UDP 198.51.100.7:5060;branch=z9hG4bK-other\r\nFrom:')
            if compact:
                for full, short in ((b'Via:', b'v:'), (b'From:', b'f:'),
                                    (b'To:', b't:'), (b'Call-ID:', b'i:'), (b'Contact:', b'm:')):
                    data = data.replace(full, short)
            self.receive(data)
            raw, address = self.server.sendqueue.get_nowait()
            response = SipResponse(raw)
            self.assertEqual(response.getSCode()[0], 400)
            self.assertEqual(response.countHFs('via'), 2)
            self.assertEqual(response.getHFBody('via', 1).hostname, '198.51.100.7')
            self.assertEqual(str(response.getHFBody('call-id')), 'port-test')
            self.assertEqual(address, self.peer.address)
            self.assertEqual(self.tm.tserver, {})

    def test_wildcard_contact_is_rejected_only_when_inappropriate(self):
        with patch('sippy.SipTransactionManager.Timeout'):
            self.tm.req_cb = Mock()
            self.receive(packet(extra='Contact: *\r\n'))
            raw, _ = self.server.sendqueue.get_nowait()
            self.assertTrue(raw.startswith(b'SIP/2.0 400 '))
            self.tm.req_cb.assert_not_called()
            request = SipRequest(packet())
            request.setTarget((('192.0.2.1', 5060), 'udp'))
            callback = Mock()
            t = self.tm.newTransaction(request, callback, userv=self.server)
            self.server.sendqueue.get_nowait()
            self.receive(packet('SIP/2.0 200 OK', 'Contact: *\r\n'))
            t.teB.cancel.assert_not_called()
            callback.assert_not_called()
            self.tm.timerC(t)
            self.tm.req_cb = lambda req, t: (req.genResponse(200, 'OK'), None, None)
            self.receive(packet('REGISTER sip:example.com SIP/2.0',
                                'Contact: *\r\nExpires: 0\r\n').replace(
                                    b'CSeq: 1 INVITE', b'CSeq: 1 REGISTER'))
            raw, _ = self.server.sendqueue.get_nowait()
            self.assertTrue(raw.startswith(b'SIP/2.0 200 '))
            self.assertEqual(self.tm.tserver, {})

    def test_finish_ack_cleans_up_on_send_failure(self):
        t = SimpleNamespace(state=TRYING, teG=Mock(spec=['cancel']), ack=object(),
                            ack_rAddr=(('192.0.2.1', 99999), 'udp'),
                            ack_checksum=b'ack', tid=('test',), cleanup=Mock())
        self.tm.tclient[t.tid] = t
        self.tm.transmitReq = Mock(side_effect=ValueError('invalid destination'))
        with self.assertRaises(ValueError):
            self.tm._finishACK(t)
        self.assertEqual(self.tm.tclient, {})
        t.cleanup.assert_called_once_with()
        self.assertIsNone(t.teG)

    def test_transport_guard_and_valid_queue(self):
        for port in (0, -1, 65536, 99999, '5060', 5060.0, True, None):
            with self.subTest(port=port), self.assertRaises(ValueError):
                self.server.send_to(b'test', ('192.0.2.1', port))
        self.assertTrue(self.server.sendqueue.empty())
        for port in (1, 5060, 65535):
            self.server.send_to(b'test', ('192.0.2.1', port))
            self.assertEqual(self.server.sendqueue.get_nowait(), (b'test', ('192.0.2.1', port)))


if __name__ == '__main__':
    unittest.main()
