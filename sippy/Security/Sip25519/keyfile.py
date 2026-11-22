#
# Shared SIP25519 private-key file codec and loader.
#
# ONE load/decode path for private keys (32-octet X25519 secrets and
# canonical nonzero Ristretto255 scalars).  Used by:
#   - the runtime (b2bua [sip25519] clientkey / serverkey loading,
#     sippy.Security.Sip25519.config), and
#   - the offline provisioning CLI (sip25519-key,
#     sippy.Security.Sip25519.cli).
#
# Two accepted file forms (see documentation/sip25519-key-cli.md):
#   - typed v1 Sippy PEM-style envelope (the form `generate` writes):
#       -----BEGIN SIPPY X25519 PRIVATE KEY V1-----
#       <44 characters of standard padded base64>
#       -----END SIPPY X25519 PRIVATE KEY V1-----
#     (and -----BEGIN/END SIPPY RISTRETTO255 PRIVATE KEY V1-----).
#     The body encodes exactly 32 secret bytes using STANDARD base64
#     ('+'/'/' alphabet, one trailing '='), canonical (unused trailing
#     pad bits zero).  This is NOT PKCS#8, not OpenSSL, and does NOT
#     encrypt the key.  Readers accept LF or CRLF, with or without a
#     final newline; writers emit LF with a final newline.
#   - legacy raw: exactly 32 octets, no metadata.
#
# Rules (fail closed, no broad catches):
#   - A file beginning with '-----BEGIN ' is ALWAYS parsed as an
#     envelope; if envelope parsing fails it is rejected -- it is never
#     retried as raw.
#   - Envelopes require matching BEGIN/END labels, exactly three lines,
#     no extra text, one block, and a canonical 44-character body.
#     Unknown types/versions and mismatched labels are rejected.
#   - The typed form carries a key type; the raw form does not.  Callers
#     may pass expected_type (from the configured SIP algorithms):
#     a typed file of the wrong type is rejected, a raw file takes the
#     caller's expected type (it cannot provide a mismatch check).
#   - Private input is read only from a regular file with permissions
#     0600 or stricter, checked on the OPENED file (fstat of the fd),
#     not just the path.  Input is bounded (a valid file is <= 140
#     octets; anything above the bound is rejected).
#   - Secret safety: all error messages are secret-free (path/role +
#     reason only, never key bytes or file contents).
#
# Writing (`write_private_file`) is atomic and never clobbers:
# the complete key is written to a UNIQUE private staging file in the
# SAME operator-controlled directory (tempfile.mkstemp, mode 0600 from
# the first write; buffered write of the full payload + flush + fsync),
# and only then PUBLISHED by os.link(staging, destination): link(2)
# fails with EEXIST if anything (file, directory, or symlink — followed
# or not) occupies the destination at publish time, so an existing or
# racing path is always preserved and nothing partial is ever
# published.  link(2) requires both paths on the same filesystem; that
# always holds because the staging file is created in the destination's
# own directory.  The staging file is unlinked in a finally; the
# destination is NEVER unlinked on failure (on failure it either never
# existed or is someone else's path, preserved intact).
#

import base64
import errno
import os
import stat
import tempfile

KEY_TYPE_X25519 = 'x25519'
KEY_TYPE_RISTRETTO255 = 'ristretto255'
KEY_TYPES = (KEY_TYPE_X25519, KEY_TYPE_RISTRETTO255)

SECRET_LEN = 32

# Bounded input: the largest valid file is the Ristretto255 CRLF
# envelope without final newline (47 + 2 + 44 + 2 + 47 = 142 octets).
# Anything larger cannot be a valid key file; reject early.
MAX_INPUT_LEN = 512

_ENVELOPE_PREFIX = '-----BEGIN '
_BODY_LEN = 44
# Standard base64 alphabet (NOT base64url; the private form is the
# standard padded encoding, unlike the public b64url wire values).
_B64_STD_DIGITS_STR = (
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    'abcdefghijklmnopqrstuvwxyz'
    '0123456789+/')
_B64_STD_DIGITS = frozenset(_B64_STD_DIGITS_STR)

# Exact v1 labels (key type and format version are the ONLY metadata,
# both in the label).
_LABELS = {
    KEY_TYPE_X25519: 'SIPPY X25519 PRIVATE KEY V1',
    KEY_TYPE_RISTRETTO255: 'SIPPY RISTRETTO255 PRIVATE KEY V1',
}


class SecretFileError(Exception):
    """Private-key file error.  Messages are secret-free: path/role and
    reason only, never key bytes or file contents."""
    pass


def encode_private(key_type, secret):
    """Serialize a 32-octet secret as the typed v1 envelope (str).

    Writers emit exactly three ASCII lines (BEGIN label, 44-character
    canonical standard base64 body, END label) joined and terminated
    with LF.
    """
    if key_type not in _LABELS:
        raise SecretFileError('unknown key type %r' % (key_type,))
    if not isinstance(secret, (bytes, bytearray)) or len(secret) != SECRET_LEN:
        raise SecretFileError(
            'secret must be exactly %d octets' % SECRET_LEN)
    label = _LABELS[key_type]
    body = base64.b64encode(bytes(secret)).decode('ascii')
    return ('-----BEGIN %s-----\n%s\n-----END %s-----\n'
            % (label, body, label))


def _decode_body(body):
    """Decode the canonical 44-character standard base64 body to 32
    octets.  Rejects wrong length, non-alphabet characters, missing
    padding, and non-canonical encodings (nonzero unused pad bits)."""
    if len(body) != _BODY_LEN:
        raise SecretFileError(
            'keyfile envelope body must be exactly %d characters'
            % _BODY_LEN)
    if body[-1] != '=':
        raise SecretFileError(
            'keyfile envelope body must be standard padded base64')
    digits = body[:-1]
    if not _B64_STD_DIGITS.issuperset(digits):
        raise SecretFileError(
            'keyfile envelope body contains a non-base64 character')
    # 32 octets -> one 2-octet group: the last digit carries 4 data bits
    # plus 2 unused trailing bits; nonzero unused bits are non-canonical
    # (the stdlib decoder would silently drop them).
    if _B64_STD_DIGITS_STR.index(digits[-1]) & 0b11:
        raise SecretFileError(
            'keyfile envelope body is non-canonical base64 '
            '(unused pad bits set)')
    try:
        data = base64.b64decode(body, validate=True)
    except ValueError:
        raise SecretFileError('keyfile envelope body is not valid base64')
    if len(data) != SECRET_LEN:
        raise SecretFileError(
            'keyfile envelope body must decode to exactly %d octets'
            % SECRET_LEN)
    return data


def _parse_envelope(text):
    """Strictly parse a typed v1 envelope.  Returns (key_type, secret).

    Accepts LF or CRLF line endings, with or without a final newline;
    exactly three lines; matching BEGIN/END labels; a canonical body.
    Raises SecretFileError on anything else (including unknown versions
    and multiple/extra blocks)."""
    # Detect the line ending from the content (a file without a final
    # newline must still parse); mixed endings never split into exactly
    # three clean lines and are rejected.
    if '\r\n' in text:
        eol = '\r\n'
    elif '\n' in text:
        eol = '\n'
    else:
        raise SecretFileError(
            'keyfile envelope: expected exactly 3 lines '
            '(BEGIN label, base64 body, END label); '
            'extra text or multiple blocks are rejected')
    if text.endswith(eol):
        text = text[:-len(eol)]
    lines = text.split(eol)
    if len(lines) != 3:
        raise SecretFileError(
            'keyfile envelope: expected exactly 3 lines '
            '(BEGIN label, base64 body, END label); '
            'extra text or multiple blocks are rejected')
    begin, body, end = lines
    key_type = None
    for k, label in _LABELS.items():
        if begin == '-----BEGIN %s-----' % label:
            key_type = k
            break
    if key_type is None:
        raise SecretFileError(
            'keyfile envelope: unknown key type or format version')
    label = _LABELS[key_type]
    if end != '-----END %s-----' % label:
        raise SecretFileError('keyfile envelope: BEGIN/END labels do not match')
    return key_type, _decode_body(body)


def decode_private(data):
    """Decode a private key file (bytes) -> (key_type, secret).

    key_type is KEY_TYPE_X25519 / KEY_TYPE_RISTRETTO255 for a typed v1
    envelope and None for a legacy raw file (which carries no type
    metadata).  A file beginning with '-----BEGIN ' is parsed as an
    envelope ONLY -- on envelope failure it is rejected, never retried
    as raw."""
    if not isinstance(data, (bytes, bytearray)):
        raise SecretFileError('private key file data must be bytes')
    data = bytes(data)
    if len(data) == 0:
        raise SecretFileError('private key file is empty')
    if len(data) > MAX_INPUT_LEN:
        raise SecretFileError(
            'private key file exceeds the %d-octet input bound'
            % MAX_INPUT_LEN)
    if data.startswith(b'-----BEGIN '):
        # An envelope is pure ASCII; non-ASCII bytes make it invalid.
        # A legacy RAW file is never ASCII-decoded: it is 32 arbitrary
        # octets, exactly as the runtime has always accepted.
        try:
            text = data.decode('ascii')
        except UnicodeDecodeError:
            raise SecretFileError(
                'private key file contains non-ASCII bytes')
        return _parse_envelope(text)
    if len(data) != SECRET_LEN:
        raise SecretFileError(
            'raw private key file must contain exactly %d octets'
            % SECRET_LEN)
    return None, data


def load_private_file(path, expected_type = None, role = 'private key'):
    """Load a private key from a regular file -> (secret, key_type).

    The opened file (fstat of the fd, not just the path) must be a
    regular file with permissions 0600 or stricter.  expected_type (one
    of KEY_TYPES, or None) is enforced for typed files: a mismatch is
    rejected; a legacy raw file cannot carry a type and is accepted as
    the caller's expected type.  All failures raise SecretFileError with
    a secret-free message (path/role + reason).
    """
    if expected_type is not None and expected_type not in KEY_TYPES:
        raise SecretFileError('invalid expected key type %r' % (expected_type,))
    try:
        # O_NONBLOCK: a no-op for regular files; it prevents a FIFO from
        # blocking the open (it is then rejected by the fstat check
        # below, which runs on the OPENED file, not just the path).
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        raise SecretFileError(
            '%s %s: cannot open: %s' % (role, path, e.strerror or 'error'))
    try:
        try:
            st = os.fstat(fd)
        except OSError as e:
            # Normalize: the runtime maps SecretFileError to
            # Sip25519ConfigError; a raw OSError would escape that
            # config-error contract.
            raise SecretFileError(
                '%s %s: fstat failed: %s' % (role, path,
                                              e.strerror or 'error'))
        if not stat.S_ISREG(st.st_mode):
            raise SecretFileError('%s %s is not a regular file' % (role, path))
        if st.st_mode & 0o077:
            raise SecretFileError(
                '%s %s: permissions must be 0600 or stricter' % (role, path))
        data = b''
        while True:
            try:
                chunk = os.read(fd, 256)
            except OSError as e:
                raise SecretFileError(
                    '%s %s: read failed: %s' % (role, path,
                                                e.strerror or 'error'))
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_INPUT_LEN:
                raise SecretFileError(
                    '%s %s: file exceeds the %d-octet input bound'
                    % (role, path, MAX_INPUT_LEN))
    finally:
        os.close(fd)
    key_type, secret = decode_private(data)
    if (key_type is not None and expected_type is not None
            and key_type != expected_type):
        raise SecretFileError(
            '%s %s: key type mismatch (file is %s, expected %s)'
            % (role, path, key_type, expected_type))
    return secret, key_type


def write_private_file(path, key_type, secret):
    """Atomically write a new typed v1 private key file.

    - The complete key is written to a UNIQUE private staging file in
      the SAME directory (tempfile.mkstemp, 0600 from the first write;
      full payload written, flushed and fsync'd).
    - Publication is os.link(staging, destination): link(2) fails with
      EEXIST whenever the destination is occupied at publish time
      (existing file, directory, or symlink — a symlink is an existing
      path and is never followed), so an existing or racing path is
      always preserved; the destination never exists before the key is
      complete, and nothing partial is ever published.
    - On any failure the staging file is removed (finally); the
      destination is NEVER unlinked.
    """
    if key_type not in _LABELS:
        raise SecretFileError('unknown key type %r' % (key_type,))
    if not isinstance(secret, (bytes, bytearray)) or len(secret) != SECRET_LEN:
        raise SecretFileError(
            'secret must be exactly %d octets' % SECRET_LEN)
    directory = os.path.dirname(os.path.abspath(path))
    base = os.path.basename(os.path.abspath(path))
    if not base:
        raise SecretFileError('keyfile path has no filename component')
    try:
        os.lstat(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        raise SecretFileError(
            'cannot access keyfile %s: %s' % (path, e.strerror or 'error'))
    else:
        raise SecretFileError(
            'refusing to overwrite existing keyfile %s' % path)
    payload = encode_private(key_type, secret).encode('ascii')
    try:
        fd, staging = tempfile.mkstemp(
            prefix='.%s.' % base, suffix='.sip25519-tmp', dir=directory)
    except OSError as e:
        raise SecretFileError(
            'cannot create staging file for keyfile %s: %s'
            % (path, e.strerror or 'error'))
    try:
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
        except OSError as e:
            raise SecretFileError(
                'cannot write keyfile %s: %s' % (path, e.strerror or 'error'))
        try:
            os.link(staging, path)
        except OSError as e:
            if e.errno == errno.EEXIST:
                raise SecretFileError(
                    'refusing to overwrite existing keyfile %s' % path)
            raise SecretFileError(
                'cannot publish keyfile %s: %s'
                % (path, e.strerror or 'error'))
    finally:
        try:
            os.unlink(staging)
        except OSError:
            pass
    # Best-effort directory fsync (durability of the link); some
    # filesystems do not support directory fsync -- the key itself is
    # already fsync'd and published.
    try:
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
    return path
