#
# X25519-HKDF-SHA256 protocol core (draft section 7), SIP-message-independent.
#
# Computations (draft 7.3/7.4, byte-exact):
#   Z        = X25519(local private scalar, remote public key)
#   [MUST]   reject the exchange when Z is the all-zero value (draft 7.3)
#   salt     = Transcript("<label-salt>", nonce, cnonce)
#   info     = Transcript("<label-info>", algorithm, username, realm,
#                         nonce, cnonce, server-pubkey, client-pubkey)
#   K        = HKDF-SHA256(IKM=Z, salt, info, L=32)
#   HA1      = SHA-256(Transcript("<label-ha1>", username, realm, K))
#   HA2      = SHA-256(Transcript("<label-ha2>", method, digest-uri, qop,
#                         body-hash))
#   response = SHA-256(Transcript("<label-response>", HA1, nonce, nc,
#                         cnonce, qop, HA2))  -> lowercase hex, 64 chars
#
# Transcript framing: draft section 5 via the transcript module
# (label LF name:len:value LF ... with the final LF included).
#
# Provisional transcript field names use the identifiers in the draft
# formulas. Labels and field names are isolated in PROTOCOL_TEXTS
# so any interoperability adjustment is a single-table change.
#
# username absent == zero-length string (draft section 6): pass b'' /
# '' and no special-casing is needed anywhere.
#
# No SIP message classes are imported here; inputs are plain bytes /
# strings / dicts.
#

import hashlib
import hmac

from eddsa import x25519

from sippy.Security.Sip25519.transcript import Transcript, encode_string_field
from sippy.Security.Sip25519.hkdf import hkdf
from sippy.Security.Sip25519.registry import (
    AuthStrategy, AuthStrategyRegistry, STATUS_IMPLEMENTED)

# ---------------------------------------------------------------------------
# Provisional labels and transcript field names are centralized here.
# ---------------------------------------------------------------------------
ALGORITHM = 'X25519-HKDF-SHA256'

PROTOCOL_TEXTS = {
    'salt_label':   'SIP-Digest-X25519-HKDF-SHA256-salt-v1',
    'info_label':   'SIP-Digest-X25519-HKDF-SHA256-info-v1',
    'ha1_label':    'SIP-Digest-X25519-HKDF-SHA256-HA1-v1',
    'ha2_label':    'SIP-Digest-X25519-HKDF-SHA256-HA2-v1',
    'resp_label':   'SIP-Digest-X25519-HKDF-SHA256-response-v1',
    'salt_fields':  ('nonce', 'cnonce'),
    'info_fields':  ('algorithm', 'username', 'realm', 'nonce', 'cnonce',
                     'server-pubkey', 'client-pubkey'),
    'ha1_fields':   ('username', 'realm', 'K'),
    'ha2_fields':   ('method', 'digest-uri', 'qop', 'body-hash'),
    'resp_fields':  ('HA1', 'nonce', 'nc', 'cnonce', 'qop', 'HA2'),
}

# Draft section 6: sip25519 nonces carry their
# own versioned namespace, separate from the classic ones.
NONCE_VERSION = 1

ALL_ZERO_Z = bytes(32)


class X25519Error(Exception):
    """Protocol-level failure (all-zero Z, malformed inputs, ...)."""


class _S(object):
    """Frozen namespace over PROTOCOL_TEXTS (read-only convenience)."""
    def __init__(self):
        for k, v in PROTOCOL_TEXTS.items():
            object.__setattr__(self, k, v)
    def __setattr__(self, k, v):
        raise AttributeError('PROTOCOL_TEXTS namespace is read-only')
    def __delattr__(self, k):
        raise AttributeError('PROTOCOL_TEXTS namespace is read-only')


T = _S()


def _s(value):
    """String Digest field -> transcript bytes (draft 6: quoted-string
    unescaped value; absent username == zero-length)."""
    if value is None:
        return b''
    return encode_string_field(value)


def _pubkey(raw, name):
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        raise X25519Error('%s must be exactly 32 octets' % name)
    return bytes(raw)


def compute_z(private_key, peer_pubkey):
    """Z = X25519(private scalar, peer public key) (draft 7.3).

    [MUST] raises X25519Error when Z is the all-zero value (small-order
    peer key, draft 7.3).
    """
    _pubkey(bytes(private_key), 'private_key')
    pub = _pubkey(peer_pubkey, 'peer_pubkey')
    z = x25519(bytes(private_key), pub)
    if z == ALL_ZERO_Z:
        raise X25519Error('X25519 shared secret is all-zero (small-order '
                          'peer key); exchange rejected per draft 7.3')
    return z


def compute_key(z, algorithm, username, realm, nonce, cnonce,
                server_pubkey, client_pubkey):
    """K = HKDF-SHA256(IKM=Z, salt, info, 32) (draft 7.3)."""
    z = _pubkey(z, 'z')
    server_pubkey = _pubkey(server_pubkey, 'server_pubkey')
    client_pubkey = _pubkey(client_pubkey, 'client_pubkey')
    salt = Transcript(T.salt_label, [
        (T.salt_fields[0], _s(nonce)),
        (T.salt_fields[1], _s(cnonce))]).to_bytes()
    info = Transcript(T.info_label, [
        (T.info_fields[0], _s(algorithm)),
        (T.info_fields[1], _s(username)),
        (T.info_fields[2], _s(realm)),
        (T.info_fields[3], _s(nonce)),
        (T.info_fields[4], _s(cnonce)),
        (T.info_fields[5], server_pubkey),
        (T.info_fields[6], client_pubkey)]).to_bytes()
    return hkdf(z, salt, info, 32)


def _ha1(z, algorithm, username, realm, nonce, cnonce, server_pubkey,
         client_pubkey):
    k = compute_key(z, algorithm, username, realm, nonce, cnonce,
                    server_pubkey, client_pubkey)
    return hashlib.sha256(Transcript(T.ha1_label, [
        (T.ha1_fields[0], _s(username)),
        (T.ha1_fields[1], _s(realm)),
        (T.ha1_fields[2], k)]).to_bytes()).digest()


def _ha2(method, digest_uri, qop, body):
    """HA2 = SHA-256(Transcript(..., method, digest-uri, qop, body-hash)).

    body is the exact transmitted entity-body octets; for qop=auth it is
    ignored (zero-length body-hash per draft 5)."""
    if not isinstance(body, (bytes, bytearray)):
        raise X25519Error('body must be the exact entity-body octets')
    body_hash = (hashlib.sha256(bytes(body)).digest()
                 if qop == 'auth-int' else b'')
    return hashlib.sha256(Transcript(T.ha2_label, [
        (T.ha2_fields[0], _s(method)),
        (T.ha2_fields[1], _s(digest_uri)),
        (T.ha2_fields[2], _s(qop)),
        (T.ha2_fields[3], body_hash)]).to_bytes()).digest()


def compute_response(z, algorithm, username, realm, method, digest_uri, qop,
                     nonce, nc, cnonce, server_pubkey, client_pubkey, body):
    """response = SHA-256(Transcript(...)) -> 64-char lowercase hex
    (draft 7.4, section 6)."""
    if qop not in ('auth', 'auth-int'):
        raise X25519Error('unsupported qop %r' % (qop,))
    if (not isinstance(nc, str) or len(nc) != 8
            or any(c not in '0123456789abcdefABCDEF' for c in nc)):
        raise X25519Error('nc must be exactly 8 hex digits')
    ha1 = _ha1(z, algorithm, username, realm, nonce, cnonce,
               server_pubkey, client_pubkey)
    ha2 = _ha2(method, digest_uri, qop, body)
    digest = hashlib.sha256(Transcript(T.resp_label, [
        (T.resp_fields[0], ha1),
        (T.resp_fields[1], _s(nonce)),
        (T.resp_fields[2], _s(nc)),
        (T.resp_fields[3], _s(cnonce)),
        (T.resp_fields[4], _s(qop)),
        (T.resp_fields[5], ha2)]).to_bytes()).digest()
    return digest.hex()


def verify_response(computed, received):
    """Constant-time response comparison (draft 16 MUST)."""
    if not isinstance(computed, str) or not isinstance(received, str):
        return False
    return hmac.compare_digest(computed.encode('ascii'),
                               received.lower().encode('ascii', 'replace'))


class X25519HkdfSha256Strategy(AuthStrategy):
    """Implemented strategy for X25519-HKDF-SHA256 (draft section 7).

    Registry contract: registration does not make the token
    usable; usability requires STATUS_IMPLEMENTED here AND valid key
    material at call time (no placeholder ever claims verification
    capability).
    """

    def __init__(self):
        super(X25519HkdfSha256Strategy, self).__init__(
            ALGORITHM, STATUS_IMPLEMENTED,
            doc='X25519-HKDF-SHA256 per draft section 7 (Q1 provisional: '
                'field names as written in the draft formulas)',
            challenge_fields=('server-pubkey',),
            nonce_version=NONCE_VERSION)

    # -- UAC side ---------------------------------------------------------
    def response_gen(self, challenge, credential, method, uri, qop, body,
                     nc='00000001'):
        """Generate the Authorization response parameters.

        challenge: dict with keys realm (str), nonce (str), algorithm
        (str), server_pubkey (32 B), qops (tuple of str) and optional
        username (str or None).
        credential: the client X25519 private scalar (32 B); the client
        public key is DERIVED from it (single source of truth).
        Returns a dict of Digest parameter values (strings; response is
        64-char lowercase hex).  Raises X25519Error on protocol errors
        (all-zero Z, unsupported qop, ...).
        """
        from sippy.Security.Sip25519.x25519_algs import _client_pubkey
        if qop not in ('auth', 'auth-int'):
            raise X25519Error('unsupported qop %r' % (qop,))
        algorithm = challenge.get('algorithm')
        if algorithm != ALGORITHM:
            raise X25519Error('challenge algorithm %r != %s'
                              % (algorithm, ALGORITHM))
        username = challenge.get('username') or ''
        cnonce = challenge.get('cnonce') or _fresh_cnonce()
        client_pubkey = _client_pubkey(credential)
        z = compute_z(credential, challenge['server_pubkey'])
        response = compute_response(
            z, algorithm, username, challenge['realm'], method, uri, qop,
            challenge['nonce'], nc, cnonce,
            challenge['server_pubkey'], client_pubkey, body)
        return {
            'username': username if username else None,
            'realm': challenge['realm'],
            'algorithm': algorithm,
            'nonce': challenge['nonce'],
            'uri': uri,
            'qop': qop,
            'nc': nc,
            'cnonce': cnonce,
            'client_pubkey': client_pubkey,
            'response': response,
        }

    # -- UAS side ---------------------------------------------------------
    def verify(self, authorization, trust_result, nonce_state):
        """Recompute and compare the response (shape preserved).

        authorization: dict with realm, username (str or ''), nonce, nc,
        cnonce, qop, response (str), client_pubkey (32 B).  This
        strategy additionally requires three entries carried in the same
        dict:
          authorization['request_facts']: dict with method (str),
              digest_uri (str), body_octets (bytes, the exact
              transmitted octets);
          authorization['server_secret']: the server X25519 private
              scalar (32 B);
          authorization['server_pubkey']: the server X25519 public key
              (32 B).
        trust_result / nonce_state: nonce validation is the caller's
        responsibility; this method only verifies the cryptographic response.
        Returns (True, None) or (False, reason).  The response comparison
        is constant-time (draft 16).
        """
        auth = authorization
        request_facts = auth.get('request_facts')
        server_secret = auth.get('server_secret')
        server_pubkey = auth.get('server_pubkey')
        # defensive exact-algorithm check.  The
        # caller names the algorithm the authorization is claimed under;
        # a mismatch means the token is being verified under the wrong
        # formula and MUST fail closed (token substitution cannot use a
        # different algorithm's computation).
        claimed_algo = auth.get('algorithm')
        if claimed_algo is not None and claimed_algo != ALGORITHM:
            return (False, 'algorithm-mismatch')
        if not isinstance(request_facts, dict) \
                or not isinstance(server_secret, (bytes, bytearray)) \
                or not isinstance(server_pubkey, (bytes, bytearray)):
            return (False, 'authorization missing request_facts / '
                    'server_secret / server_pubkey')
        try:
            z = compute_z(server_secret, auth['client_pubkey'])
        except X25519Error as e:
            return (False, str(e))
        computed = compute_response(
            z, ALGORITHM, auth.get('username') or '', auth['realm'],
            request_facts['method'], request_facts['digest_uri'],
            auth['qop'], auth['nonce'], auth['nc'], auth['cnonce'],
            server_pubkey, auth['client_pubkey'],
            request_facts['body_octets'])
        if not verify_response(computed, auth['response']):
            return (False, 'response mismatch')
        return (True, None)


def _fresh_cnonce():
    import secrets
    return secrets.token_hex(8)


def _client_pubkey(private_key):
    """Derive the X25519 public key from the private scalar."""
    from eddsa import x25519_base
    pk = _pubkey(private_key, 'private_key')
    return x25519_base(pk)


def derive_public_key(private_key):
    """Public name for the X25519 public-key derivation (used by the UAS
    to publish/bind its server public key)."""
    return _client_pubkey(private_key)


def strategy():
    """A fresh implemented strategy instance."""
    return X25519HkdfSha256Strategy()


def make_registry(registry=None):
    """Return a registry containing the implemented X25519-HKDF-SHA256
    strategy, frozen.

    The process-wide default registry and its snapshots are FROZEN
    (contract) and are never mutated here: callers pass their own
    registry (fresh or an existing extensible one).  A fresh registry is
    created when none is given.  Registering a token never makes it
    usable without valid credentials (contract preserved).
    """
    if registry is None:
        registry = AuthStrategyRegistry()
    if not registry.frozen and not registry.is_known(ALGORITHM):
        registry.register(strategy())
        registry.freeze()
    elif not registry.is_known(ALGORITHM):
        # frozen foreign registry without the token: give a fresh one
        registry = AuthStrategyRegistry()
        registry.register(strategy())
        registry.freeze()
    return registry


def get_strategy(registry):
    """The strategy object for X25519-HKDF-SHA256 from a registry, or
    None when not registered."""
    if registry is None or not registry.is_known(ALGORITHM):
        return None
    return registry.get(ALGORITHM)
