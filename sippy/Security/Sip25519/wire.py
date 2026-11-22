#
# Exact wire-octet framing for SIP entity bodies. The qop=auth-int body
# hash MUST cover the exact transmitted entity-body octets (draft section 12).
# Raw request bytes retained at the transport/decode boundary are framed with
# byte-count Content-Length -- not with MsgBody.content (which is a
# decoded/reparsed string that SipMsg.init_body may repair or truncate).
#
# This module is pure (no I/O, no sippy imports) so the framing rules can
# be unit-tested directly on raw octets.
#

HEADER_TERMINATOR = b'\r\n\r\n'

def extract_wire_framing(wire_bytes):
    """Frame the entity body out of the exact request wire octets using
    byte-count Content-Length.

    Returns (framing_ok, body_octets, trailing):
      framing_ok  -- False when the framing is invalid for strict (i.e.
                    authenticated) verification: a present Content-Length
                    that is not a bare decimal integer, or that exceeds
                    the octets actually present on the wire.
      body_octets -- the exact body octets (b'' when no body; the body is
                    the Content-Length count of octets after the header
                    terminator, which is empty when Content-Length is
                    absent per RFC 3261 -- a request body without
                    Content-Length is not a valid body).
      trailing    -- number of octets present after the framed body
                    (0 for a clean frame).  Trailing garbage is reported,
                    not silently dropped: classic requests keep today's
                    behavior (it is ignored by the classic path), while
                    authenticated requests reject non-zero trailing.

    The function never raises on malformed input; it reports through
    framing_ok/trailing.  It only understands CRLF framing (SIP wire
    format); a message without a CRLF header terminator yields
    (True, b'', 0) -- such input is not a parseable SIP request anyway.
    """
    if not isinstance(wire_bytes, (bytes, bytearray)):
        return (False, b'', 0)
    wire_bytes = bytes(wire_bytes)
    head, sep, rest = wire_bytes.partition(HEADER_TERMINATOR)
    if not sep:
        # No body (no header terminator): a parseable SIP request always
        # has one; treat as an empty-body frame rather than an error.
        return (True, b'', 0)
    content_length = None
    cl_count = 0
    for line in head.split(b'\r\n'):
        if b':' not in line:
            continue
        hname = line.split(b':', 1)[0].strip().lower()
        # RFC 3261 7.1: Content-Length has the compact name 'l'.
        if hname in (b'content-length', b'l'):
            cl_count += 1
            if content_length is None:
                content_length = line.split(b':', 1)[1].strip()
    if cl_count > 1:
        # Multiple Content-Length headers: reject (rather than picking
        # one); an authenticated request with this framing gets 400.
        return (False, rest, 0)
    if content_length is None:
        # RFC 3261: Content-Length defaults to zero when absent.  Any
        # octets present after the headers are unframed garbage.
        return (True, b'', len(rest))
    try:
        count = int(content_length)
    except ValueError:
        return (False, rest, 0)
    if count < 0:
        return (False, rest, 0)
    if count == 0:
        return (True, b'', len(rest))
    if len(rest) < count:
        # Fewer body octets on the wire than Content-Length claims.
        return (False, rest, 0)
    return (True, rest[:count], len(rest) - count)
