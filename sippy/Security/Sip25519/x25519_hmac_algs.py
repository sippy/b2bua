#
# X25519-HMAC-SHA256 protocol core (draft section 8), SIP-message-
# independent. Registries are supplied explicitly by callers; importing
# this core does not enable algorithms on SIP routes.
#
# Computations (draft 8.3/8.4, byte-exact):
#   Z        = X25519(local private scalar, remote public key)
#   [MUST]   reject the exchange when Z is the all-zero value (draft 8.3)
#   K        = SHA-256(Transcript("SIP-Digest-X25519-HMAC-SHA256-key-v1",
#                        Z, algorithm, username, realm, nonce, cnonce,
#                        server-pubkey, client-pubkey))
#   body-hash= ""                     (qop=auth)
#              SHA-256(entity-body)   (qop=auth-int)
#   response = HMAC-SHA256(K, Transcript(
#                        "SIP-Digest-X25519-HMAC-SHA256-response-v1",
#                        username, realm, nonce, nc, cnonce, qop,
#                        method, digest-uri, body-hash,
#                        server-pubkey, client-pubkey))
#              -> 64-char lowercase hex (draft 8.4, section 6)
#
# Reuses (accepted, unchanged): the X25519 primitive + all-zero check
# (compute_z), the transcript framing (Transcript/
# encode_string_field), the constant-time response comparison
# (verify_response), and the registry interface.  No HKDF is
# involved in this algorithm (K is a direct SHA-256, draft 8.3).
#
# Provisional transcript field names use the identifiers in the draft
# formulas. Labels and field names are isolated in HMAC_PROTOCOL_TEXTS
# so any interoperability adjustment is a single-table change.
#
# username absent == zero-length string (draft section 6).
#
# No SIP message classes are imported here; inputs are plain bytes /
# strings / dicts.

import hashlib
import hmac

from sippy.Security.Sip25519.transcript import Transcript, encode_string_field
from sippy.Security.Sip25519.registry import (
    AuthStrategy, AuthStrategyRegistry, STATUS_IMPLEMENTED)
from sippy.Security.Sip25519.x25519_algs import (
    X25519Error, NONCE_VERSION, compute_z, verify_response,
    _client_pubkey, _fresh_cnonce, _pubkey)

# ---------------------------------------------------------------------------
# Provisional section-8 labels and transcript field names are centralized here.
# ---------------------------------------------------------------------------
ALGORITHM = 'X25519-HMAC-SHA256'

HMAC_PROTOCOL_TEXTS = {
    'key_label':    'SIP-Digest-X25519-HMAC-SHA256-key-v1',
    'resp_label':   'SIP-Digest-X25519-HMAC-SHA256-response-v1',
    'key_fields':   ('Z', 'algorithm', 'username', 'realm', 'nonce',
                     'cnonce', 'server-pubkey', 'client-pubkey'),
    'resp_fields':  ('username', 'realm', 'nonce', 'nc', 'cnonce', 'qop',
                     'method', 'digest-uri', 'body-hash', 'server-pubkey',
                     'client-pubkey'),
}


class _S(object):
    """Frozen namespace over HMAC_PROTOCOL_TEXTS (read-only)."""
    def __init__(self):
        for k, v in HMAC_PROTOCOL_TEXTS.items():
            object.__setattr__(self, k, v)
    def __setattr__(self, k, v):
        raise AttributeError('HMAC_PROTOCOL_TEXTS namespace is read-only')
    def __delattr__(self, k):
        raise AttributeError('HMAC_PROTOCOL_TEXTS namespace is read-only')


T = _S()


def _s(value):
    """String Digest field -> transcript bytes (draft 6: quoted-string
    unescaped value; absent username == zero-length)."""
    if value is None:
        return b''
    return encode_string_field(value)


def compute_key(z, algorithm, username, realm, nonce, cnonce,
                server_pubkey, client_pubkey):
    """K = SHA-256(Transcript(key-v1, Z, algorithm, username, realm,
    nonce, cnonce, server-pubkey, client-pubkey)) (draft 8.3).

    All-zero Z is rejected upstream by compute_z (draft 8.3 MUST); this
    function only computes K for a valid 32-octet Z.
    """
    z = _pubkey(z, 'z')
    server_pubkey = _pubkey(server_pubkey, 'server_pubkey')
    client_pubkey = _pubkey(client_pubkey, 'client_pubkey')
    return hashlib.sha256(Transcript(T.key_label, [
        (T.key_fields[0], z),
        (T.key_fields[1], _s(algorithm)),
        (T.key_fields[2], _s(username)),
        (T.key_fields[3], _s(realm)),
        (T.key_fields[4], _s(nonce)),
        (T.key_fields[5], _s(cnonce)),
        (T.key_fields[6], server_pubkey),
        (T.key_fields[7], client_pubkey)]).to_bytes()).digest()


def _body_hash(qop, body):
    """body-hash transcript field (draft 5/8.4): zero-length for
    qop=auth; the raw 32-octet SHA-256 of the exact transmitted entity
    body for qop=auth-int."""
    if not isinstance(body, (bytes, bytearray)):
        raise X25519Error('body must be the exact entity-body octets')
    if qop == 'auth-int':
        return hashlib.sha256(bytes(body)).digest()
    return b''


def compute_response(z, algorithm, username, realm, method, digest_uri, qop,
                     nonce, nc, cnonce, server_pubkey, client_pubkey, body):
    """response = HMAC-SHA256(K, Transcript(response-v1, ...)) ->
    64-char lowercase hex (draft 8.4, section 6)."""
    if qop not in ('auth', 'auth-int'):
        raise X25519Error('unsupported qop %r' % (qop,))
    if (not isinstance(nc, str) or len(nc) != 8
            or any(c not in '0123456789abcdefABCDEF' for c in nc)):
        raise X25519Error('nc must be exactly 8 hex digits')
    server_pubkey = _pubkey(server_pubkey, 'server_pubkey')
    client_pubkey = _pubkey(client_pubkey, 'client_pubkey')
    k = compute_key(z, algorithm, username, realm, nonce, cnonce,
                    server_pubkey, client_pubkey)
    digest = hmac.new(k, Transcript(T.resp_label, [
        (T.resp_fields[0], _s(username)),
        (T.resp_fields[1], _s(realm)),
        (T.resp_fields[2], _s(nonce)),
        (T.resp_fields[3], _s(nc)),
        (T.resp_fields[4], _s(cnonce)),
        (T.resp_fields[5], _s(qop)),
        (T.resp_fields[6], _s(method)),
        (T.resp_fields[7], _s(digest_uri)),
        (T.resp_fields[8], _body_hash(qop, body)),
        (T.resp_fields[9], server_pubkey),
        (T.resp_fields[10], client_pubkey)]).to_bytes(),
        hashlib.sha256).digest()
    return digest.hex()


class X25519HmacSha256Strategy(AuthStrategy):
    """Implemented strategy for X25519-HMAC-SHA256 (draft section 8).

    Registry contract: registration does not make the token
    usable; usability requires STATUS_IMPLEMENTED here AND valid key
    material at call time.  This strategy is only usable through a
    registry that explicitly registers it (see make_hmac_registry); the
    process-wide default registry and the accepted HKDF default
    registry are untouched; callers select this strategy explicitly.
    """

    def __init__(self):
        super(X25519HmacSha256Strategy, self).__init__(
            ALGORITHM, STATUS_IMPLEMENTED,
            doc='X25519-HMAC-SHA256 per draft section 8 (Q1 provisional: '
                'field names as written in the draft formulas)',
            challenge_fields=('server-pubkey',),
            nonce_version=NONCE_VERSION)

    # -- UAC side ---------------------------------------------------------
    def response_gen(self, challenge, credential, method, uri, qop, body,
                     nc='00000001'):
        """Generate the Authorization response parameters (same shape as
        the HKDF strategy).  challenge: dict with realm (str), nonce
        (str), algorithm (str), server_pubkey (32 B), qops (tuple),
        optional username (str or None).  credential: client X25519
        private scalar (32 B); the client public key is derived from it.
        Returns a dict of Digest parameter values (strings; response is
        64-char lowercase hex).  Raises X25519Error on protocol errors
        (all-zero Z, unsupported qop, wrong algorithm, ...).
        """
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
        """Recompute and compare the response (same shape as the
        HKDF strategy).  authorization: dict with realm, username (str
        or ''), nonce, nc, cnonce, qop, response (str), client_pubkey
        (32 B), plus request_facts (dict: method, digest_uri,
        body_octets), server_secret (32 B), server_pubkey (32 B).
        Returns (True, None) or (False, reason); comparison is
        constant-time (draft 16).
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


def strategy():
    """A fresh implemented strategy instance."""
    return X25519HmacSha256Strategy()


def make_hmac_registry(registry=None):
    """Return a FROZEN registry containing the implemented
    X25519-HMAC-SHA256 strategy.

    The process-wide default registry (registry.default_registry())
    and the accepted HKDF default registry (x25519_algs.make_registry)
    are FROZEN contracts and are never mutated here: callers pass their
    own registry (fresh or an existing extensible one) and explicit
    callers use it explicitly.  Behavior:
      - registry is None: a fresh registry with the HMAC strategy,
        frozen.
      - extensible (unfrozen) registry: the HMAC strategy is registered
        when absent (preserving all existing entries) and the registry
        is frozen, so the returned frozen guarantee is always true.
      - registry already containing the token (frozen or not): returned
        frozen as-is (existing entries preserved; no duplicate
        registration).
      - FROZEN registry without the token: it cannot be extended, so a
        fresh frozen registry with the HMAC strategy is returned (no
        foreign entries carried over).
    """
    if registry is None:
        registry = AuthStrategyRegistry()
    if not registry.is_known(ALGORITHM):
        if registry.frozen:
            registry = AuthStrategyRegistry()
        registry.register(strategy())
    if not registry.frozen:
        registry.freeze()
    return registry


def get_strategy(registry):
    """The strategy object for X25519-HMAC-SHA256 from a registry, or
    None when not registered."""
    if registry is None or not registry.is_known(ALGORITHM):
        return None
    return registry.get(ALGORITHM)
