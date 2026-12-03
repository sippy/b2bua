#
# Tests for sippy.Security.Sip25519.digest_ext: strict base64url, extension
# parameter parsing, quoted-string escaping, pre-challenge shape, header
# round-trips through all four Digest header classes, classic regressions,
# and draft section 13 syntactic fixtures.
#

import unittest

from sippy.SipWWWAuthenticate import SipWWWAuthenticate
from sippy.SipAuthorization import SipAuthorization
from sippy.SipProxyAuthenticate import SipProxyAuthenticate
from sippy.SipProxyAuthorization import SipProxyAuthorization
from sippy.Security.Sip25519 import digest_ext
from sippy.Security.Sip25519.digest_ext import (
    DigestExtError, b64url_decode_canonical, b64url_encode_canonical,
    decode_pubkey, decode_server_response, decode_client_challenge,
    sip_escape, sip_unescape, sip_quote, sip_unquote, get_ext_params,
    is_prechallenge, validate_challenge_ext, validate_response_format)
from sippy.Security.Sip25519.registry import (
    strategy_registry, X25519_HKDF_SHA256, R25519_SCHNORR_SHA256)

KEY32 = b'\x01' * 32
KEY32_B64 = 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE'
CC16 = b'\x02' * 16
CC16_B64 = 'AgICAgICAgICAgICAgICAg'
CC64_B64 = 'AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw'
CC65_B64 = 'BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ'
PROOF64_B64 = 'BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ'
PROOF63_B64 = 'BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYG'
RESP_HEX = ('0123456789abcdef0123456789abcdef'
            '0123456789abcdef0123456789abcdef')


def _parsed(cls, body):
    hf = cls(body=body)
    hf.parse()
    return hf


class TestBase64UrlStrict(unittest.TestCase):
    def test_canonical_roundtrip(self):
        self.assertEqual(b64url_decode_canonical(KEY32_B64), KEY32)
        self.assertEqual(b64url_encode_canonical(KEY32), KEY32_B64)

    def test_rejects_padding(self):
        for v in ('QQ==', 'QQQ=', 'QQQQ='):
            with self.assertRaises(DigestExtError):
                b64url_decode_canonical(v)

    def test_rejects_bad_alphabet(self):
        for v in ('AB+C', 'AB/D', 'AB C', 'A B', '\nQQ'):
            with self.assertRaises(DigestExtError):
                b64url_decode_canonical(v)

    def test_rejects_non_canonical_pad_bits(self):
        # 2-char (1-byte) value: the low four bits must be zero.
        self.assertEqual(b64url_decode_canonical('QQ'), b'A')
        with self.assertRaises(DigestExtError):
            b64url_decode_canonical('QR')
        # 3-char (2-byte) value: last char's low 2 bits are pad and must be
        # zero; 'AAB' has them set (0x01 low bits).
        with self.assertRaises(DigestExtError):
            b64url_decode_canonical('AAB')
        # 43-char (32-byte) value: same rule on the last char.
        bad_key = KEY32_B64[:-1] + 'B'   # 'B' has low 2 bits set
        self.assertNotEqual(bad_key, KEY32_B64)
        with self.assertRaises(DigestExtError):
            b64url_decode_canonical(bad_key)

    def test_rejects_empty_and_non_str(self):
        with self.assertRaises(DigestExtError):
            b64url_decode_canonical('')
        with self.assertRaises(DigestExtError):
            b64url_decode_canonical(b'QQ')

    def test_length_checks(self):
        with self.assertRaises(DigestExtError):
            decode_pubkey(b64url_encode_canonical(b'\x01' * 31), 'client-pubkey')
        with self.assertRaises(DigestExtError):
            decode_pubkey(b64url_encode_canonical(b'\x01' * 33), 'client-pubkey')
        self.assertEqual(decode_pubkey(KEY32_B64, 'server-pubkey'), KEY32)
        with self.assertRaises(DigestExtError):
            decode_server_response(PROOF63_B64)
        self.assertEqual(decode_server_response(PROOF64_B64), b'\x05' * 64)
        with self.assertRaises(DigestExtError):
            decode_client_challenge(b64url_encode_canonical(b'\x01' * 15))
        self.assertEqual(decode_client_challenge(CC16_B64), CC16)
        self.assertEqual(decode_client_challenge(CC64_B64), b'\x03' * 64)
        with self.assertRaises(DigestExtError):
            decode_client_challenge(CC65_B64)


class TestQuotedString(unittest.TestCase):
    def test_unescape(self):
        self.assertEqual(sip_unescape(r'a\"b'), 'a"b')
        self.assertEqual(sip_unescape(r'a\\b'), r'a\b')
        self.assertEqual(sip_unescape('plain'), 'plain')
        # Trailing backslash is not an escape: kept as-is.
        self.assertEqual(sip_unescape('abc\\'), 'abc\\')
        self.assertEqual(sip_unescape(r'a\qb'), r'a\qb')
        self.assertEqual(sip_unescape(r'\\\"'), '\\"')

    def test_escape_roundtrip(self):
        for v in ('plain', 'a"b', r'a\b', 'a"b\\c', ''):
            self.assertEqual(sip_unescape(sip_escape(v)), v)

    def test_unquote_both_forms(self):
        # Quote-retaining (SipAuthorization.parse) and quote-stripped
        # (SipWWWAuthenticate.parse) raw values both unquote to the value.
        self.assertEqual(sip_unquote('"a\\"b"'), 'a"b')
        self.assertEqual(sip_unquote('a"b'), 'a"b')
        self.assertEqual(sip_quote('a"b'), '"a\\"b"')


class TestHeaderRoundTrips(unittest.TestCase):
    def test_www_authenticate_ext_roundtrip(self):
        body = ('Digest realm="sip.example.net",nonce="NQ7x0vR3VnP0aK9fW6tDHA",'
                'algorithm=X25519-HKDF-SHA256,qop="auth,auth-int",'
                'server-pubkey="%s"' % KEY32_B64)
        h = _parsed(SipWWWAuthenticate, body)
        params = get_ext_params(h)
        self.assertEqual(params['server-pubkey'], KEY32_B64)
        pub = validate_challenge_ext(h, strategy_registry())
        self.assertEqual(pub, KEY32)
        # Semantic round-trip: re-parse the serialized form.
        h2 = _parsed(SipWWWAuthenticate, str(h))
        self.assertEqual(get_ext_params(h2), params)
        self.assertEqual(h2.realm, h.realm)
        self.assertEqual(h2.nonce, h.nonce)
        self.assertEqual(h2.algorithm, h.algorithm)
        self.assertEqual(h2.qop, h.qop)

    def test_authorization_ext_roundtrip(self):
        body = ('Digest username="alice",realm="sip.example.net",nonce="n",'
                'cnonce="c",nc="00000001",qop="auth",uri="sip:bob@example.net",'
                'algorithm=X25519-HKDF-SHA256,client-pubkey="%s",'
                'response="%s"' % (KEY32_B64, RESP_HEX))
        a = _parsed(SipAuthorization, body)
        params = get_ext_params(a)
        self.assertEqual(params['client-pubkey'], KEY32_B64)
        v = validate_response_format(a, strategy_registry())
        self.assertEqual(v['client-pubkey'], KEY32)
        self.assertEqual(v['response'], RESP_HEX)
        a2 = _parsed(SipAuthorization, str(a))
        self.assertEqual(get_ext_params(a2), params)
        self.assertEqual(a2.username, 'alice')
        self.assertEqual(a2.response, a.response)

    def test_r25519_response_format(self):
        body = ('Digest realm="sip.example.net",nonce="n",algorithm='
                'R25519-SCHNORR-SHA256,client-pubkey="%s",response="%s"'
                % (KEY32_B64, PROOF64_B64))
        a = _parsed(SipAuthorization, body)
        v = validate_response_format(a, strategy_registry())
        self.assertEqual(v['response'], b'\x05' * 64)
        # 63-octet proof rejected.
        body = body.replace(PROOF64_B64, PROOF63_B64)
        a = _parsed(SipAuthorization, body)
        with self.assertRaises(DigestExtError):
            validate_response_format(a, strategy_registry())

    def test_duplicate_params_rejected(self):
        body = ('Digest realm="r",nonce="n",algorithm=X25519-HKDF-SHA256,'
                'server-pubkey="%s",server-pubkey="%s"' % (KEY32_B64, KEY32_B64))
        h = _parsed(SipWWWAuthenticate, body)
        with self.assertRaises(DigestExtError):
            get_ext_params(h)

    def test_malformed_pubkey_rejected(self):
        body = ('Digest realm="r",nonce="n",algorithm=X25519-HKDF-SHA256,'
                'server-pubkey="QQ=="')
        h = _parsed(SipWWWAuthenticate, body)
        with self.assertRaises(DigestExtError):
            validate_challenge_ext(h, strategy_registry())

    def test_proxy_classes_roundtrip(self):
        cbody = ('Proxy-Authenticate realm="sip.example.net",nonce="n",'
                 'algorithm=X25519-HKDF-SHA256,server-pubkey="%s"' % KEY32_B64)
        c = _parsed(SipProxyAuthenticate, cbody)
        self.assertEqual(validate_challenge_ext(c, strategy_registry()), KEY32)
        abody = ('Proxy-Authorization username="a",realm="sip.example.net",'
                 'nonce="n",cnonce="c",nc="00000001",qop="auth",'
                 'uri="sip:x",algorithm=X25519-HKDF-SHA256,'
                 'client-pubkey="%s",response="%s"' % (KEY32_B64, RESP_HEX))
        a = _parsed(SipProxyAuthorization, abody)
        self.assertEqual(get_ext_params(a)['client-pubkey'], KEY32_B64)

    def test_unknown_algorithm_rejected(self):
        h = _parsed(SipWWWAuthenticate,
                    'Digest realm="r",nonce="n",algorithm=Bogus-1,server-pubkey="%s"'
                    % KEY32_B64)
        with self.assertRaises(DigestExtError):
            validate_challenge_ext(h, strategy_registry())


class TestPrechallengeShape(unittest.TestCase):
    def _auth(self, extra=''):
        body = ('Digest algorithm=R25519-SCHNORR-SHA256,'
                'client-challenge="%s"%s' % (CC16_B64, extra))
        return _parsed(SipAuthorization, body)

    def test_strict_shape_is_prechallenge(self):
        self.assertTrue(is_prechallenge(self._auth()))

    def test_username_allowed(self):
        a = self._auth()
        a.username = 'alice'
        self.assertTrue(is_prechallenge(a))

    def test_realm_nonce_response_uri_veto(self):
        for attr, val in (('realm', 'r'), ('nonce', 'n'),
                          ('response', 'x'), ('uri', 'sip:x')):
            a = self._auth()
            setattr(a, attr, val)
            self.assertFalse(is_prechallenge(a), attr)

    def test_bad_client_challenge_veto(self):
        body = ('Digest algorithm=R25519-SCHNORR-SHA256,'
                'client-challenge="QQ=="')
        self.assertFalse(is_prechallenge(_parsed(SipAuthorization, body)))

    def test_unknown_algorithm_veto(self):
        body = ('Digest algorithm=Bogus-1,client-challenge="%s"' % CC16_B64)
        self.assertFalse(is_prechallenge(_parsed(SipAuthorization, body)))

    def test_prechallenge_not_auth(self):
        # The pre-challenge shape must not pass response-format validation
        # (it has no response) and must not be usable as a credential.
        a = self._auth()
        with self.assertRaises(DigestExtError):
            validate_response_format(a, strategy_registry())


class TestSection13SyntacticFixtures(unittest.TestCase):
    """Draft section 13 examples are syntax-only fixtures: their response/proof
    lengths contradict the normative 32-octet/64-octet definitions.
    They must parse as syntax and fail strict authentication validation.
    Never use them as crypto vectors."""

    def test_draft_www_authenticate_example_parses(self):
        # draft 13 (section 7 example), values verbatim from the draft text.
        body = ('WWW-Authenticate: Digest realm="sip.example.net",'
                'algorithm=X25519-HKDF-SHA256,nonce="NQ7x0vR3VnP0aK9fW6tDHA",qop="auth",opaque="op123"')
        h = _parsed(SipWWWAuthenticate, body.replace('WWW-Authenticate: ', ''))
        self.assertEqual(h.realm, 'sip.example.net')
        self.assertEqual(h.algorithm, X25519_HKDF_SHA256)
        # No server-pubkey in the illustrative example -> not a usable
        # public-key challenge.
        with self.assertRaises(DigestExtError):
            validate_challenge_ext(h, strategy_registry())

    def test_draft_response_example_fails_strict_validation(self):
        # The draft's illustrative response is 48 hex chars, contradicting
        # the normative 64-hex (32-octet) definition: it must be rejected.
        a = _parsed(SipAuthorization,
                    'Digest username="alice",realm="sip.example.net",'
                    'nonce="NQ7x0vR3VnP0aK9fW6tDHA",cnonce="c1",nc="00000001",'
                    'qop="auth",uri="sip:bob@sip.example.net",'
                    'algorithm=X25519-HKDF-SHA256,'
                    'client-pubkey="AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",'
                    'response="0123456789abcdef0123456789abcdef0123456789abcdef"')
        with self.assertRaises(DigestExtError):
            validate_response_format(a, strategy_registry())


class TestClassicRegressions(unittest.TestCase):
    def test_classic_challenge_unchanged(self):
        h = _parsed(SipWWWAuthenticate,
                    'Digest realm="sip.example.net",nonce="n",qop="auth",opaque="op123"')
        self.assertEqual(h.realm, 'sip.example.net')
        self.assertEqual(h.qop, ['auth'])
        self.assertEqual(h.opaque, 'op123')
        # Unknown/generic params preserved in otherparams, untouched by
        # digest_ext.
        h2 = _parsed(SipWWWAuthenticate,
                     'Digest realm="r",nonce="n",foo="bar",baz="qux"')
        self.assertEqual(sorted(h2.otherparams), [('baz', 'qux'), ('foo', 'bar')])
        self.assertEqual(get_ext_params(h2), {})

    def test_classic_digest_generation_and_copy(self):
        c = _parsed(SipWWWAuthenticate,
                    'Digest realm="sip.example.net",nonce="n",'
                    'algorithm=MD5,qop="auth",opaque="op123"')
        self.assertEqual(c.supportedAlgorithm()[0], True)
        auth = c.genAuthHF('alice', 'secret', 'INVITE', 'sip:bob@sip.example.net', qop='auth')
        self.assertEqual(auth.username, 'alice')
        self.assertEqual(auth.nonce, 'n')
        self.assertEqual(auth.qop, 'auth')
        self.assertEqual(auth.nc, '00000001')
        self.assertIn('opaque', dict(auth.otherparams))
        self.assertTrue(len(auth.response) == 32)
        # Classic response is MD5 hex (128 bit).
        int(auth.response, 16)
        copy = c.getCopy()
        self.assertEqual(copy.realm, c.realm)
        self.assertEqual(copy.opaque, c.opaque)
        self.assertEqual(copy.otherparams, c.otherparams)




class TestFourKPlusOneLengths(unittest.TestCase):
    """Base64url strings whose length is 1 mod 4 are
    undecodable; the decoder and every wrapper that catches
    DigestExtError must reject them with a secret-safe DigestExtError (or
    the wrapper's own error type), never a leaked binascii.Error."""

    def test_decoder_raises_digest_ext_error(self):
        for v in ('a', 'abcde', 'AAAAA', 'A' * 9):
            with self.assertRaises(DigestExtError):
                b64url_decode_canonical(v)
        # secret-safe: the distinctive value never appears in the message
        try:
            b64url_decode_canonical('abcde')
            self.fail('expected DigestExtError')
        except DigestExtError as e:
            self.assertNotIn('abcde', str(e))
            self.assertNotIn('AAAAA', str(e))

    def test_decode_wrappers_reject(self):
        for v in ('a', 'abcde', 'AAAAA'):
            with self.assertRaises(DigestExtError):
                decode_pubkey(v, 'server-pubkey')
            with self.assertRaises(DigestExtError):
                decode_server_response(v)
            with self.assertRaises(DigestExtError):
                decode_client_challenge(v)

    def test_challenge_validation_wrapper(self):
        h = _parsed(SipWWWAuthenticate,
                    'Digest realm="r",nonce="n",'
                    'algorithm=X25519-HKDF-SHA256,server-pubkey="abcde"')
        with self.assertRaises(DigestExtError):
            validate_challenge_ext(h, strategy_registry())

    def test_response_validation_wrapper(self):
        a = _parsed(SipAuthorization,
                    'Digest realm="r",nonce="n",'
                    'algorithm=X25519-HKDF-SHA256,client-pubkey="abcde",'
                    'response="0123456789abcdef0123456789abcdef'
                    '0123456789abcdef0123456789abcdef"')
        with self.assertRaises(DigestExtError):
            validate_response_format(a, strategy_registry())

    def test_prechallenge_wrapper_no_leak(self):
        # 1-char client-challenge: is_prechallenge must return False (the
        # invalid challenge vetoes the shape), not raise out of contract.
        a = _parsed(SipAuthorization,
                    'Digest algorithm=R25519-SCHNORR-SHA256,'
                    'client-challenge="a"')
        self.assertFalse(is_prechallenge(a))

    def test_keyfile_wrapper(self):
        from sippy.Security.Sip25519 import trust
        with self.assertRaises(trust.TrustError):
            trust.parse_keyfile(
                'keyid=ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9 '
                'algo=X25519-HKDF-SHA256 pubkey=abcde identity=alice', 'r')

    def test_peerkeyfile_wrapper(self):
        from sippy.MyConfigParser import MyConfigParser
        from sippy.Security.Sip25519 import config
        import os, tempfile
        tmp = tempfile.mkdtemp(prefix='sip25519-fk1-')
        try:
            conf = os.path.join(tmp, 'b2bua.conf')
            keys = os.path.join(tmp, 'keys')
            pins = os.path.join(tmp, 'pins')
            with open(conf, 'w') as f:
                f.write('[general]\nauth_enable = False\n'
                        '[sip25519]\nmode = mixed\nrealm = r\n'
                        'keyfile = %s\npeerkeyfile = %s\n' % (keys, pins))
            with open(keys, 'w') as f:
                f.write('keyid=ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9 '
                        'algo=X25519-HKDF-SHA256 '
                        'pubkey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE identity=alice\n')
            with open(pins, 'w') as f:
                f.write('peer=x keyid=ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9 '
                        'pubkey=abcde\n')
            m = MyConfigParser()
            m.read(conf)
            with self.assertRaises(config.Sip25519ConfigError):
                config.sip25519_config(m)
        finally:
            for f in os.listdir(tmp):
                os.unlink(os.path.join(tmp, f))
            os.rmdir(tmp)

if __name__ == '__main__':
    unittest.main()
