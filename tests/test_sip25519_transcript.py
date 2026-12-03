#
# Tests for sippy.Security.Sip25519.transcript (draft section 5 framing).
#

import unittest

from sippy.Security.Sip25519.transcript import (
    Transcript, TranscriptError, encode_string_field, body_hash)


class TestTranscriptFraming(unittest.TestCase):
    def test_simple_vector(self):
        t = Transcript('T', [('a', b'123'), ('b', b'')])
        self.assertEqual(bytes(t), b'T\na:3:123\nb:0:\n')

    def test_salt_transcript_vector(self):
        # Hand-built per draft 5: label + LF, then name:LEN:value + LF each.
        t = Transcript('SIP-Digest-X25519-HKDF-SHA256-salt-v1',
                       [('nonce', b'NQ7x0vR3VnP0aK9fW6tDHA'),
                        ('cnonce', b'cafe')])
        self.assertEqual(bytes(t),
            b'SIP-Digest-X25519-HKDF-SHA256-salt-v1\n'
            b'nonce:22:NQ7x0vR3VnP0aK9fW6tDHA\n'
            b'cnonce:4:cafe\n')

    def test_binary_field_and_final_lf(self):
        t = Transcript('Z-field', [('Z', bytes(32))])
        out = bytes(t)
        self.assertEqual(out, b'Z-field\nZ:32:' + bytes(32) + b'\n')
        self.assertTrue(out.endswith(b'\n'))

    def test_length_no_leading_zeroes(self):
        t = Transcript('L', [('v', bytes(100))])
        self.assertEqual(bytes(t), b'L\nv:100:' + bytes(100) + b'\n')

    def test_field_order_preserved(self):
        t = Transcript('O', [('b', b'1'), ('a', b'2')])
        self.assertEqual(bytes(t), b'O\nb:1:1\na:1:2\n')

    def test_label_rejects_non_ascii_and_breaks(self):
        for bad in ('la\nbel', 'lbel\r', 'l\u00e9bel'):
            with self.assertRaises(TranscriptError):
                Transcript(bad)

    def test_name_rejects_colon_breaks_empty(self):
        t = Transcript('T')
        for bad in ('a:b', 'a\nb', '', 'a\rb'):
            with self.assertRaises(TranscriptError):
                t.add(bad, b'x')

    def test_value_must_be_bytes(self):
        t = Transcript('T')
        with self.assertRaises(TranscriptError):
            t.add('a', 'x')          # str is not allowed: encode explicitly
        with self.assertRaises(TranscriptError):
            t.add('a', 1)


class TestStringFieldEncoding(unittest.TestCase):
    def test_ascii_and_bytes_passthrough(self):
        self.assertEqual(encode_string_field('abc'), b'abc')
        self.assertEqual(encode_string_field(b'\x01\x02'), b'\x01\x02')

    def test_non_ascii_utf8_working_assumption(self):
        # Documented working assumption, NOT a frozen interop convention.
        self.assertEqual(encode_string_field('h\u00e9llo'), b'h\xc3\xa9llo')

    def test_other_types_rejected(self):
        with self.assertRaises(TranscriptError):
            encode_string_field(1)


class TestBodyHash(unittest.TestCase):
    def test_auth_zero_length(self):
        self.assertEqual(body_hash('auth', b'whatever'), b'')
        self.assertEqual(body_hash('auth', b''), b'')

    def test_auth_int(self):
        self.assertEqual(
            body_hash('auth-int', b'INVITE').hex(),
            '96bfc81cd68fea2f36260a09be214a22ddb6954eafa9d1398bdea255b33132c5')
        self.assertEqual(
            body_hash('auth-int', b'').hex(),
            'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')

    def test_bad_qop_and_type(self):
        with self.assertRaises(TranscriptError):
            body_hash('bogus', b'x')
        with self.assertRaises(TranscriptError):
            body_hash('auth-int', 'not-bytes')




class TestDuplicateNamesAndBytesAscii(unittest.TestCase):
    """US-ASCII bytes labels/names enforced; duplicate normalized
    names (str/bytes equivalent) rejected."""

    def test_distinct_names_positive(self):
        t = Transcript('T', [('a', b'1'), ('b', b'2'), ('A', b'3')])
        self.assertEqual(bytes(t), b'T\na:1:1\nb:1:2\nA:1:3\n')

    def test_duplicate_same_form(self):
        t = Transcript('T', [('a', b'1')])
        with self.assertRaises(TranscriptError):
            t.add('a', b'2')
        t2 = Transcript('T')
        t2.add(b'a', b'1')
        with self.assertRaises(TranscriptError):
            t2.add(b'a', b'2')

    def test_duplicate_str_bytes_equivalence(self):
        t = Transcript('T')
        t.add('a', b'1')
        with self.assertRaises(TranscriptError):
            t.add(b'a', b'2')          # bytes form of the same name
        t2 = Transcript('T')
        t2.add(b'a', b'1')
        with self.assertRaises(TranscriptError):
            t2.add('a', b'2')          # str form of the same name

    def test_duplicate_in_constructor_list(self):
        with self.assertRaises(TranscriptError):
            Transcript('T', [('a', b'1'), ('a', b'2')])
        with self.assertRaises(TranscriptError):
            Transcript('T', [('a', b'1'), (b'a', b'2')])

    def test_bytes_label_non_ascii_rejected(self):
        with self.assertRaises(TranscriptError):
            Transcript(b'l\xe9bel')
        with self.assertRaises(TranscriptError):
            Transcript(b'TR\xE0NS')

    def test_bytes_name_non_ascii_rejected(self):
        t = Transcript('T')
        with self.assertRaises(TranscriptError):
            t.add(b'f\xe9ld', b'x')

    def test_bytes_label_linebreak_still_rejected(self):
        with self.assertRaises(TranscriptError):
            Transcript(b'A\rB')
        with self.assertRaises(TranscriptError):
            Transcript(b'A\nB')
        t = Transcript('T')
        with self.assertRaises(TranscriptError):
            t.add(b'x\ny', b'1')

if __name__ == '__main__':
    unittest.main()
