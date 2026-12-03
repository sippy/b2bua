#
# Unit tests for sippy/Security/Sip25519/wire.py: exact wire-octet
# framing of SIP entity bodies with byte-count Content-Length.
#
import unittest

from sippy.Security.Sip25519.wire import extract_wire_framing

HEAD = (b'INVITE sip:dst@127.0.0.1 SIP/2.0\r\n'
        b'Via: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-1\r\n'
        b'From: <sip:alice@127.0.0.1>;tag=t1\r\n'
        b'To: <sip:dst@127.0.0.1>\r\n'
        b'Call-ID: c1@127.0.0.1\r\n'
        b'CSeq: 1 INVITE\r\n'
        b'Content-Type: application/sdp\r\n')

class TestWireFraming(unittest.TestCase):
    def test_no_body(self):
        msg = HEAD + b'Content-Length: 0\r\n\r\n'
        ok, body, trailing = extract_wire_framing(msg)
        self.assertTrue(ok)
        self.assertEqual(body, b'')
        self.assertEqual(trailing, 0)

    def test_exact_body_non_ascii_octets(self):
        # Body octets that are not valid UTF-8 (0x80, 0xff, 0xfe): the
        # framed body must be these EXACT octets -- the classic decode
        # path (errors='backslashreplace') would mangle them.
        body = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n\xff\x80\xfe\r\nm=audio 1 RTP'
        msg = (HEAD + b'Content-Length: %d\r\n\r\n' % len(body)) + body
        ok, got, trailing = extract_wire_framing(msg)
        self.assertTrue(ok)
        self.assertEqual(got, body)
        self.assertEqual(trailing, 0)

    def test_content_length_larger_than_wire(self):
        msg = (HEAD + b'Content-Length: 100\r\n\r\n'
               b'v=0\r\n')
        ok, got, trailing = extract_wire_framing(msg)
        self.assertFalse(ok)
        self.assertEqual(got, b'v=0\r\n')

    def test_content_length_smaller_than_wire(self):
        # Trailing octets: the framed body is the CL count of octets,
        # the rest is reported as trailing (rejected by the
        # authenticated path, ignored by the classic path).
        msg = (HEAD + b'Content-Length: 3\r\n\r\n' b'v=0\r\nEXTRA')
        ok, got, trailing = extract_wire_framing(msg)
        self.assertTrue(ok)
        self.assertEqual(got, b'v=0')
        self.assertEqual(trailing, 7)

    def test_content_length_not_numeric(self):
        msg = HEAD + b'Content-Length: abc\r\n\r\n' + b'v=0'
        ok, got, trailing = extract_wire_framing(msg)
        self.assertFalse(ok)

    def test_content_length_negative(self):
        msg = HEAD + b'Content-Length: -1\r\n\r\n'
        ok, got, trailing = extract_wire_framing(msg)
        self.assertFalse(ok)

    def test_missing_content_length(self):
        # No Content-Length: RFC 3261 defaults the body to zero; octets
        # after the headers are unframed garbage (reported, not dropped).
        msg = HEAD + b'\r\n' + b'v=0'
        ok, got, trailing = extract_wire_framing(msg)
        self.assertTrue(ok)
        self.assertEqual(got, b'')
        self.assertEqual(trailing, 3)

    def test_case_insensitive_header(self):
        head = (b'INVITE sip:dst@127.0.0.1 SIP/2.0\r\n'
                b'Via: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-2\r\n'
                b'From: <sip:a@x>;tag=t\r\nTo: <sip:d@x>\r\n'
                b'Call-ID: c2@x\r\nCSeq: 2 INVITE\r\n'
                b'CONTENT-LENGTH: 2\r\n\r\n')
        ok, got, trailing = extract_wire_framing(head + b'ab')
        self.assertTrue(ok)
        self.assertEqual(got, b'ab')
        self.assertEqual(trailing, 0)

    def test_non_bytes_input(self):
        ok, got, trailing = extract_wire_framing('not-bytes')
        self.assertFalse(ok)
        self.assertEqual(got, b'')

    def test_compact_l_content_length(self):
        # RFC 3261 7.1: Content-Length compact name is 'l'.
        head = (b'INVITE sip:d@x SIP/2.0\r\n'
                b'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z1\r\n'
                b'l: 5\r\n'
                b'\r\n')
        ok, got, trailing = extract_wire_framing(head + b'abcde')
        self.assertTrue(ok)
        self.assertEqual(got, b'abcde')
        self.assertEqual(trailing, 0)

    def test_multiple_content_length_invalid(self):
        # Multiple Content-Length headers: reject rather than picking one.
        head = (b'INVITE sip:d@x SIP/2.0\r\n'
                b'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z2\r\n'
                b'Content-Length: 5\r\n'
                b'l: 5\r\n'
                b'\r\n')
        ok, got, trailing = extract_wire_framing(head + b'abcde')
        self.assertFalse(ok)

    def test_multiple_content_length_same_value_invalid(self):
        # Even identical values: multiple CL headers are rejected for
        # authenticated verification (classic path unaffected).
        head = (b'INVITE sip:d@x SIP/2.0\r\n'
                b'Via: SIP/2.0/UDP 127.0.0.1:1;branch=z3\r\n'
                b'Content-Length: 5\r\n'
                b'Content-Length: 5\r\n'
                b'\r\n')
        ok, got, trailing = extract_wire_framing(head + b'abcde')
        self.assertFalse(ok)

if __name__ == '__main__':
    unittest.main()
