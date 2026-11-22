#
# Strict SIP25519 Digest extension-parameter handling (draft sections 4-6,
# 9.1, 10).
#
# Extension parameters: server-pubkey, client-pubkey, client-challenge,
# server-response.  All are transported as (possibly quoted) Digest
# parameters carrying canonical unpadded base64url values.
#
# Strictness:
#   - base64url: alphabet [A-Za-z0-9_-] only, NO '=' padding, canonical
#     (unused trailing pad bits must be zero).
#   - server-pubkey / client-pubkey: decoded exactly 32 octets.
#   - server-response: base64url(R || s), decoded exactly 64 octets.
#   - client-challenge: at least 128 bits (16 octets); local policy upper
#     bound 64 octets.
#   - duplicate extension parameters are ambiguous: rejected.
#
# Error handling is secret-safe: exceptions and their messages never contain
# parameter values (only parameter names and the failure reason), so they
# are loggable per draft section 15.
#
# Quoted-string escaping (RFC 3261 section 2.3, Digest grammar): the
# unescaping/escaping helpers here follow \" and \\ only.  Extraction
# tolerates both the quote-stripped form (as produced by
# SipWWWAuthenticate.parse) and the quote-retaining form (as produced by
# SipAuthorization.parse) so the same code works across all four header
# classes (SipWWWAuthenticate, SipAuthorization and both proxy subclasses).
#

import base64
import re


class DigestExtError(Exception):
    pass

_B64URL_DIGITS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'
B64URL_ALPHABET = frozenset(_B64URL_DIGITS)

PUBKEY_LEN = 32
PROOF_LEN = 64            # server-response = R(32) || s(32)
CHALLENGE_MIN_LEN = 16    # draft: at least 128 bits
CHALLENGE_MAX_LEN = 64    # local policy: bound attacker-controlled input

# The four extension parameter names (lowercase; SIP Digest parameter names
# are matched case-insensitively, mirroring the classic parser).
EXT_PARAMS = ('server-pubkey', 'client-pubkey', 'client-challenge', 'server-response')

def b64url_decode_canonical(value):
    """Strict unpadded canonical base64url decode.  Returns bytes.

    Rejects: non-str, empty, padding ('='), invalid length (4k+1 is
    undecodable), non-alphabet characters, and non-canonical encodings
    (nonzero unused trailing bits). Malformed inputs raise DigestExtError
    without including the value in the message.
    """
    if not isinstance(value, str):
        raise DigestExtError('base64url value must be str')
    if len(value) == 0:
        raise DigestExtError('empty base64url value')
    pad = -len(value) % 4
    if pad == 3:
        raise DigestExtError('base64url value has invalid length')
    if not B64URL_ALPHABET.issuperset(value):
        raise DigestExtError('base64url value contains non-alphabet character')
    # One omitted '=' leaves two unused bits; two leave four.
    if pad and _B64URL_DIGITS.index(value[-1]) & ((1 << (2 * pad)) - 1):
        raise DigestExtError('non-canonical base64url value (unused pad bits)')
    return base64.urlsafe_b64decode(value + '=' * pad)

def b64url_encode_canonical(data):
    """Canonical unpadded base64url encode."""
    if not isinstance(data, (bytes, bytearray)):
        raise DigestExtError('data must be bytes')
    return base64.urlsafe_b64encode(bytes(data)).decode('ascii').rstrip('=')

def _decode_len(value, param, length):
    raw = b64url_decode_canonical(value)
    if len(raw) != length:
        raise DigestExtError('%s must decode to exactly %d octets' % (param, length))
    return raw

def decode_pubkey(value, param):
    return _decode_len(value, param, PUBKEY_LEN)

def decode_server_response(value):
    return _decode_len(value, 'server-response', PROOF_LEN)

def decode_client_challenge(value, min_len = CHALLENGE_MIN_LEN, max_len = CHALLENGE_MAX_LEN):
    raw = b64url_decode_canonical(value)
    if len(raw) < min_len:
        raise DigestExtError('client-challenge must decode to at least %d octets' % min_len)
    if len(raw) > max_len:
        raise DigestExtError('client-challenge must decode to at most %d octets' % max_len)
    return raw

_QUOTED_ESCAPE_RE = re.compile(r'\\(["\\])')


def sip_unescape(value):
    """Unescape quoted quotes/backslashes; preserve other backslashes."""
    return _QUOTED_ESCAPE_RE.sub(r'\1', value)

def sip_escape(value):
    """Digest quoted-string escaping: \\ -> \\\\, " -> \\"."""
    return value.replace('\\', '\\\\').replace('"', '\\"')

def sip_unquote(value):
    """Remove surrounding DQUOTE if present, then unescape.  Values without
    surrounding DQUOTE are returned unescaped as-is (lenient parse, strict
    downstream validation)."""
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return sip_unescape(value[1:-1])
    return sip_unescape(value)

def sip_quote(value):
    """Produce a quoted-string wire value with escaping."""
    return '"%s"' % sip_escape(value)

def _extract_raw_params(header, names):
    """Extract raw (case-insensitive) parameter values from a parsed Digest
    header's otherparams list.  Returns {lower_name: raw_value}; raises on
    duplicates (ambiguous).  Handles both quote-retaining and quote-stripped
    raw values transparently (unquotes before returning)."""
    if header.otherparams is None:
        return {}
    result = {}
    for name, value in header.otherparams:
        ci_name = name.lower()
        if ci_name in names:
            if ci_name in result:
                raise DigestExtError('duplicate extension parameter: %s' % ci_name)
            if not isinstance(value, str):
                raise DigestExtError('extension parameter value must be str')
            result[ci_name] = sip_unquote(value)
    return result

def get_ext_params(header):
    """Extract the four extension parameters from a parsed
    WWW-Authenticate / Authorization / Proxy-* header.

    Returns a dict (possibly empty) with keys from EXT_PARAMS mapped to the
    unquoted, unescaped wire values (still in their string form, e.g.
    base64url text or hex text).  Raises DigestExtError on duplicates or
    malformed values.  Classic/generic otherparams are untouched."""
    return _extract_raw_params(header, set(EXT_PARAMS))

def is_prechallenge(authorization):
    """Detect the R25519 pre-challenge Authorization shape (draft 9.1 /
    erratum E4): an initial Authorization carrying a registered algorithm
    and a valid client-challenge, with no response and no nonce.  It does
    NOT authenticate anything; callers MUST NOT treat it as a verified
    credential or as an authentication failure.

    Accepts only a strict shape: algorithm + client-challenge, with
    username optionally present; any of realm/nonce/response/uri present
    makes it NOT a prechallenge (ambiguous shape -> handled by the normal
    authorization path).
    """
    from sippy.Security.Sip25519.registry import is_registered
    if not is_registered(authorization.algorithm):
        return False
    if authorization.nonce is not None:
        return False
    if authorization.response is not None:
        return False
    if authorization.realm is not None:
        return False
    if authorization.uri is not None:
        return False
    try:
        params = get_ext_params(authorization)
    except DigestExtError:
        return False
    if 'client-challenge' not in params:
        return False
    try:
        decode_client_challenge(params['client-challenge'])
    except DigestExtError:
        return False
    if 'server-pubkey' in params or 'client-pubkey' in params or 'server-response' in params:
        return False
    return True

def validate_challenge_ext(challenge, registry):
    """Structural validation of a public-key challenge (WWW-Authenticate or
    Proxy-Authenticate).  No crypto: checks algorithm registration and the
    server-pubkey encoding/length.  Returns the decoded server-pubkey bytes.
    Raises DigestExtError on any failure."""
    if challenge.algorithm is None:
        raise DigestExtError('challenge has no algorithm')
    if not registry.is_supported_or_known(challenge.algorithm):
        raise DigestExtError('unknown algorithm in challenge')
    params = get_ext_params(challenge)
    if 'server-pubkey' not in params:
        raise DigestExtError('challenge missing server-pubkey')
    return decode_pubkey(params['server-pubkey'], 'server-pubkey')

def validate_response_format(authorization, registry):
    """Structural (pre-crypto) validation of an Authorization carrying a
    sip25519 algorithm: client-pubkey 32 octets, and response format per
    scheme family:
      - X25519-*: lowercase hex, 64 chars (32 octets).
      - R25519-*: canonical base64url, 64 octets.
    Returns {'client-pubkey': bytes, 'response': bytes-or-hexstr}.
    Raises DigestExtError on any failure.  This is NOT verification."""
    if authorization.algorithm is None:
        raise DigestExtError('authorization has no algorithm')
    if not registry.is_supported_or_known(authorization.algorithm):
        raise DigestExtError('unknown algorithm in authorization')
    params = get_ext_params(authorization)
    if 'client-pubkey' not in params:
        raise DigestExtError('authorization missing client-pubkey')
    cpub = decode_pubkey(params['client-pubkey'], 'client-pubkey')
    response = authorization.response
    if response is None:
        raise DigestExtError('authorization missing response')
    if not isinstance(response, str):
        raise DigestExtError('response must be str')
    if authorization.algorithm.startswith('R25519-'):
        resp = b64url_decode_canonical(response)
        if len(resp) != PROOF_LEN:
            raise DigestExtError('R25519 response must decode to exactly %d octets' % PROOF_LEN)
        return {'client-pubkey': cpub, 'response': resp}
    if authorization.algorithm.startswith('X25519-'):
        if len(response) != 2 * PUBKEY_LEN:
            raise DigestExtError('X25519 response must be %d hex chars' % (2 * PUBKEY_LEN))
        if response != response.lower() or not all(c in '0123456789abcdef' for c in response):
            raise DigestExtError('X25519 response must be lowercase hex')
        return {'client-pubkey': cpub, 'response': response}
    raise DigestExtError('unrecognized sip25519 algorithm family')
