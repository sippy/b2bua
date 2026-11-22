#
# Byte-exact Transcript framing per the SIP25519 draft, section 5.
#
# Transcript(label, field-list) is the octet string formed by concatenating:
#   1. the US-ASCII label,
#   2. a line feed (%x0A),
#   and then, for each field in order:
#   3. the US-ASCII field name,
#   4. a colon (%x3A),
#   5. the decimal octet length of the field value, US-ASCII, no leading
#      zeroes,
#   6. another colon,
#   7. the field value octets,
#   8. a line feed.
#
# The final line feed is part of the transcript.
#
# Unless otherwise stated, SIP and Digest string fields are encoded exactly
# as their field values appear after Digest quoted-string unescaping.  Binary
# fields (public keys, shared secrets, commitments, scalars, hash outputs)
# are encoded as their raw octets.
#
# IMPORTANT INTEROP NOTE: the draft leaves the exact wire encoding of
# non-ASCII / non-UTF8 field values undefined. This module takes *bytes*
# as the canonical field value, and provides a helper to encode a Digest unescaped string value to
# bytes using UTF-8 as the current working assumption.  That assumption is
# documented and NOT frozen; it must not be treated as interoperable until the
# draft pins it.  No silent normalization is performed on the bytes.
#

class TranscriptError(Exception):
    pass

def _is_ascii(b):
    return all(0x00 <= c <= 0x7F for c in b)

def _check_label(label):
    if isinstance(label, bytes):
        lbl = bytes(label)
        if not _is_ascii(lbl):
            raise TranscriptError('label must be US-ASCII')
    elif isinstance(label, str):
        try:
            lbl = label.encode('ascii')
        except UnicodeEncodeError:
            raise TranscriptError('label must be US-ASCII')
    else:
        raise TranscriptError('label must be str or bytes')
    if b'\r' in lbl or b'\n' in lbl:
        raise TranscriptError('label must not contain line breaks')
    return lbl

def _check_name(name):
    if isinstance(name, bytes):
        nm = bytes(name)
        if not _is_ascii(nm):
            raise TranscriptError('field name must be US-ASCII')
    elif isinstance(name, str):
        try:
            nm = name.encode('ascii')
        except UnicodeEncodeError:
            raise TranscriptError('field name must be US-ASCII')
    else:
        raise TranscriptError('field name must be str or bytes')
    if b'\r' in nm or b'\n' in nm or b':' in nm:
        raise TranscriptError('field name must not contain ":" or line breaks')
    if len(nm) == 0:
        raise TranscriptError('field name must be non-empty')
    return nm

class Transcript(object):
    """A deterministic transcript per draft section 5.

    Construct with a label and an ordered list of (name, value) fields where
    value is a bytes object (canonical).  Use .to_bytes() to get the octet
    string.  Fields are taken in the exact order given; no reordering or
    normalization occurs.  Field names are normalized to their US-ASCII
    bytes form, and duplicate names (including str/bytes equivalents such as
    'a' and b'a') are rejected: duplicate names would make the framing
    parseable but ambiguous.
    """
    def __init__(self, label, fields = None):
        self.label = _check_label(label)
        self.fields = []
        self._names = set()
        if fields is not None:
            for f in fields:
                if not isinstance(f, (list, tuple)) or len(f) != 2:
                    raise TranscriptError('each field must be a (name, value) pair')
                name, value = f
                self.add(name, value)

    def add(self, name, value):
        nm = _check_name(name)
        if nm in self._names:
            raise TranscriptError('duplicate transcript field name')
        self._names.add(nm)
        if not isinstance(value, (bytes, bytearray)):
            raise TranscriptError('field value must be bytes (encode strings first)')
        self.fields.append((nm, bytes(value)))
        return self

    def to_bytes(self):
        out = bytearray(self.label)
        out.append(0x0A)
        for nm, value in self.fields:
            out += nm
            out.append(0x3A)
            out += str(len(value)).encode('ascii')
            out.append(0x3A)
            out += value
            out.append(0x0A)
        return bytes(out)

    def __bytes__(self):
        return self.to_bytes()

    def __str__(self):
        return self.to_bytes().decode('latin-1')

def encode_string_field(value):
    """Encode a Digest quoted-string-unescaped string value to transcript
    bytes.  The current working assumption is UTF-8; this is NOT a frozen
    interoperable convention (see module docstring).  Raises on non-UTF8
    input rather than normalizing.
    """
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode('utf-8')
    raise TranscriptError('string field must be str or bytes')

def body_hash(qop, entity_body):
    """body-hash transcript field per draft sections 5 and 12.

    qop=auth     -> zero-length value.
    qop=auth-int -> raw 32-octet SHA-256 of the entity body octets.
    The caller MUST pass the exact transmitted entity-body octets.
    """
    import hashlib
    if qop == 'auth':
        return b''
    if qop == 'auth-int':
        if not isinstance(entity_body, (bytes, bytearray)):
            raise TranscriptError('entity body must be bytes')
        return hashlib.sha256(bytes(entity_body)).digest()
    raise TranscriptError('unsupported qop: %r' % (qop,))
