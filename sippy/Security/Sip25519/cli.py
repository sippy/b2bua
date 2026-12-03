#
# sip25519-key — offline SIP25519 key provisioning CLI.
#
# Shipped as the Sippy console script `sip25519-key` (setup.py).
# Behavior is specified in documentation/sip25519-key-cli.md; file
# formats and the rotation procedure are in
# documentation/sip25519-operations.md.
#
# Commands:
#   generate --type {x25519,ristretto255} --out PRIVATE
#   public   --private PRIVATE [--type {x25519,ristretto255}]
#   trust-entry --algo ALGORITHM --pubkey PUBLIC --identity IDENTITY
#   peer-pin    --algo ALGORITHM --pubkey PUBLIC --peer PEER
#
# Offline: no B2BUA, no daemon, no management socket, no network.  It
# stages values for the operator to review; it never edits trust files,
# pin files, or configuration in place and never reloads the daemon.
#
# Private keys are read/written ONLY through the shared private-file
# path (sippy.Security.Sip25519.keyfile): regular private files,
# 0600-or-stricter checked on the opened file, bounded input, the
# typed v1 envelope or legacy raw 32 octets, atomic no-clobber 0600
# generation.  No private input via argv or stdin; no private output
# via stdout, logs, or diagnostics.  Public output is exactly one
# newline-terminated line on success.
#
# Exit codes: 0 success, 2 usage errors, 1 validation or I/O failures.
# Errors go to stderr and never include key material; failures emit no
# partial record on stdout.
#
# Reuses the core's registry (algorithm tokens), public-key validation
# and canonical base64url helpers, and the trust loaders' token rules;
# no format rules are duplicated here.
#

import argparse
import sys

from sippy.Security.Sip25519 import keyfile
from sippy.Security.Sip25519.digest_ext import (
    DigestExtError, b64url_decode_canonical, b64url_encode_canonical,
    PUBKEY_LEN)
from sippy.Security.Sip25519.registry import is_registered
from sippy.Security.Sip25519 import trust as _trust
from sippy.Security.Sip25519.config import R25519_ALGO
from sippy.Security.Sip25519.trust import _IDENTITY_RE
from sippy.Security.Sip25519.registry import _is_token

# Reuse the core token rules: identity (trust keyfile) and peer
# (peer-pin keyfile) must be single tokens so whitespace/control
# characters cannot inject fields or extra records.
_ENTRY_ALGOS_HELP = 'SIP25519 algorithm token (X25519-HKDF-SHA256, ' \
                    'X25519-HMAC-SHA256, R25519-SCHNORR-SHA256)'


class CliError(Exception):
    """Validation or I/O failure (exit 1).  Messages are secret-free."""
    pass


def _generate_secret(key_type):
    """Generate a fresh 32-octet secret for the key type.

    X25519: 32 bytes from the OS CSPRNG -- ANY 32 octets are a valid
    X25519 secret (the base-32 API clamps and derives from any
    length-correct input), so no redundant public derivation is needed
    at generation time.

    Ristretto255: 64 bytes from the OS CSPRNG reduced with eddsa
    scalar_reduce_wide, retrying on zero (the reduction output is a
    canonical scalar < L by construction); the narrow scalar validation
    (validate_secret -- no public derivation) mirrors the runtime's
    key-form check."""
    import secrets as _secrets
    if key_type == keyfile.KEY_TYPE_X25519:
        return _secrets.token_bytes(32)
    # Ristretto255 (lazy import: the X25519 and entry commands do not
    # need the Ristretto primitives).
    from eddsa import scalar_reduce_wide
    from sippy.Security.Sip25519 import ristretto_schnorr
    while True:
        secret = scalar_reduce_wide(_secrets.token_bytes(64))
        if secret != b'\0' * 32:
            break
    try:
        ristretto_schnorr.validate_secret(secret)
    except ristretto_schnorr.R25519Error:
        raise CliError('Ristretto255 secret generation failed validation')
    return secret


def _derive_public(key_type, secret):
    """Public key (32 octets) for a private key, via the algorithm API.

    The shared loader already supplies a length-validated 32-octet
    secret.  X25519 delegates directly (clamping makes every 32-octet
    input derivable -- no failure mode to catch).  Ristretto255
    validates the canonical scalar on the way (narrow R25519Error only).
    """
    if key_type == keyfile.KEY_TYPE_X25519:
        from sippy.Security.Sip25519 import x25519_algs
        return x25519_algs.derive_public_key(secret)
    from sippy.Security.Sip25519 import ristretto_schnorr
    try:
        return ristretto_schnorr.derive_public_key(secret)
    except ristretto_schnorr.R25519Error:
        raise CliError('private key is not a valid canonical nonzero '
                       'Ristretto255 scalar')


def _load_private(path, explicit_type):
    """Load a private file via the shared path -> (secret, key_type).

    Armored input infers the type from the envelope (a supplied --type
    must match); legacy raw input has no type metadata and REQUIRES
    --type."""
    try:
        secret, key_type = keyfile.load_private_file(
            path, explicit_type, role='sip25519 private key')
    except keyfile.SecretFileError as e:
        raise CliError(str(e))
    if key_type is None and explicit_type is None:
        raise CliError('raw private key file has no type metadata: '
                       'pass --type {x25519,ristretto255}')
    return secret, (key_type or explicit_type)


def _validate_pubkey(algo, pubkey_text):
    """Validate the public-key input of the entry commands.

    Accepts only supported SIP25519 algorithm tokens; the value must be
    canonical unpadded base64url decoding to exactly 32 octets, and the
    key-form check applicable to the algorithm must hold (R25519: a
    valid Ristretto255 point).  Returns the decoded bytes.
    """
    if not is_registered(algo):
        raise CliError('--algo %r is not a supported SIP25519 '
                       'algorithm token' % algo)
    try:
        raw = b64url_decode_canonical(pubkey_text)
    except DigestExtError:
        raise CliError('--pubkey is not a canonical unpadded base64url '
                       'value')
    if len(raw) != PUBKEY_LEN:
        raise CliError('--pubkey must decode to exactly %d octets'
                       % PUBKEY_LEN)
    if algo == R25519_ALGO:
        from eddsa import schnorr_validate_public_key
        try:
            schnorr_validate_public_key(raw)
        except ValueError:
            raise CliError('--pubkey is not a valid Ristretto255 point '
                           'for %s' % algo)
    return raw


def _cmd_generate(args):
    secret = _generate_secret(args.type)
    try:
        keyfile.write_private_file(args.out, args.type, secret)
    except keyfile.SecretFileError as e:
        raise CliError(str(e))
    return 0   # no stdout on success


def _cmd_public(args):
    secret, key_type = _load_private(args.private, args.type)
    public = _derive_public(key_type, secret)
    sys.stdout.write(b64url_encode_canonical(public) + '\n')
    return 0


def _cmd_trust_entry(args):
    pubkey = _validate_pubkey(args.algo, args.pubkey)
    if not _IDENTITY_RE.fullmatch(args.identity):
        raise CliError('--identity must be a single valid trust keyfile '
                       'token (no whitespace or control characters)')
    keyid = _trust.keyid_of(pubkey)
    line = 'keyid=%s algo=%s pubkey=%s identity=%s' % (
        keyid, args.algo, args.pubkey, args.identity)
    sys.stdout.write(line + '\n')
    return 0


def _cmd_peer_pin(args):
    pubkey = _validate_pubkey(args.algo, args.pubkey)
    if not _is_token(args.peer):
        raise CliError('--peer must be a single valid token (no '
                       'whitespace or control characters)')
    keyid = _trust.keyid_of(pubkey)
    line = 'peer=%s keyid=%s algo=%s pubkey=%s' % (
        args.peer, keyid, args.algo, args.pubkey)
    sys.stdout.write(line + '\n')
    return 0


def main(argv = None):
    """Console entry point.  Returns the process exit code: 0 success,
    2 usage errors, 1 validation or I/O failures."""
    parser = argparse.ArgumentParser(
        prog='sip25519-key',
        description='Offline SIP25519 key provisioning (generate, public, '
                    'trust-entry, peer-pin).  See documentation/'
                    'sip25519-key-cli.md.')
    sub = parser.add_subparsers(dest='command', required=True)

    g = sub.add_parser('generate',
                       help='generate a new private key file (no stdout)')
    g.add_argument('--type', required=True, choices=keyfile.KEY_TYPES,
                   help='key type: x25519 (X25519-* algorithms) or '
                        'ristretto255 (R25519-SCHNORR-SHA256)')
    g.add_argument('--out', required=True,
                   help='destination private key file (must not exist; '
                        'created 0600, atomically, in an operator-'
                        'controlled directory)')

    p = sub.add_parser('public', help='print the public key (one line)')
    p.add_argument('--private', required=True,
                   help='private key file (0600 or stricter; typed v1 '
                        'envelope or legacy raw 32 octets)')
    p.add_argument('--type', choices=keyfile.KEY_TYPES, default=None,
                   help='key type; required for legacy raw files, must '
                        'match the envelope for armored files')

    t = sub.add_parser('trust-entry',
                       help='print a client trust keyfile entry (one line)')
    t.add_argument('--algo', required=True, help=_ENTRY_ALGOS_HELP)
    t.add_argument('--pubkey', required=True,
                   help='public key: the base64url token printed by the '
                        'public command (a value, not a filename)')
    t.add_argument('--identity', required=True,
                   help='client identity (single trust keyfile token)')

    pp = sub.add_parser('peer-pin',
                        help='print a server peer-pin line (one line)')
    pp.add_argument('--algo', required=True, help=_ENTRY_ALGOS_HELP)
    pp.add_argument('--pubkey', required=True,
                    help='public key: the base64url token printed by the '
                         'public command (a value, not a filename)')
    pp.add_argument('--peer', required=True,
                    help='peer realm/host (single token)')

    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        # argparse: usage errors exit 2, --help exits 0 (both already
        # reported to stderr/stdout by argparse).
        return e.code if e.code is not None else 0
    try:
        if args.command == 'generate':
            return _cmd_generate(args)
        if args.command == 'public':
            return _cmd_public(args)
        if args.command == 'trust-entry':
            return _cmd_trust_entry(args)
        return _cmd_peer_pin(args)
    except CliError as e:
        sys.stderr.write('sip25519-key: %s\n' % e)
        return 1


if __name__ == '__main__':
    sys.exit(main())
