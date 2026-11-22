#
# R25519-SCHNORR-SHA256 protocol core (draft section 9), SIP-message-
# independent. Registries are supplied explicitly by callers; importing
# this core does not enable algorithms on SIP routes.
#
# Computations (draft 9.3/9.4, byte-exact):
#
#   Server challenge proof (the UAS proves possession of x_s for
#   A_s = x_s*G = server-pubkey; qop-list is the raw challenge
#   qop list string; the UAS MUST NOT echo client-challenge):
#     T_srv_chal = Transcript(
#         "SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-v1",
#         algorithm, method, digest-uri, realm, nonce, qop-list,
#         server-pubkey, client-challenge)
#     R_s = r_s * G
#     c_s = SHA-256(Transcript(
#               "SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-c-v1",
#               T_srv_chal, R_s)) mod L        (32-byte hash read
#                                               little-endian, mod L)
#     s_s = r_s + c_s * x_s mod L
#     server-response = base64url(R_s || s_s)  (exactly 64 octets)
#     UAC verify: recompute T and c_s; check s_s*G == R_s + c_s*A_s.
#
#   UAC authorization proof (proves knowledge of x_c for
#   A_c = x_c*G = client-pubkey; username absent == zero-length):
#     body-hash = ""                 (qop=auth)
#                 SHA-256(entity-body) (qop=auth-int, exact octets)
#     T_uac = Transcript(
#         "SIP-Digest-R25519-SCHNORR-SHA256-UAC-v1",
#         algorithm, username, realm, nonce, nc, cnonce, qop,
#         method, digest-uri, body-hash, server-pubkey, client-pubkey)
#     R_c = r_c * G
#     c_c = SHA-256(Transcript(
#               "SIP-Digest-R25519-SCHNORR-SHA256-UAC-c-v1",
#               T_uac, R_c)) mod L
#     s_c = r_c + c_c * x_c mod L
#     response = base64url(R_c || s_c)  (exactly 64 octets, NOT hex)
#     UAS verify: decode A_c from client-pubkey, rebuild T_uac,
#     check s_c*G == R_c + c_c*A_c.
#
# py-eddsa owns nonce generation, challenge reduction, and proof math.
# This module owns SIP transcript framing and the Digest wire encoding.
#
# Provisional interoperability conventions:
#   transcript field names are the identifiers exactly as written
#       in the draft formulas (default (a)), isolated in the single
#       constant table R25519_PROTOCOL_TEXTS.
#   SHA-256 challenge output interpreted as a 32-byte
#       little-endian integer before mod L (eddsa scalar_reduce_hash).
#   qop-list in T_srv_chal is the raw qop list string as advertised
#       in the challenge (e.g. "auth,auth-int").
#   the core accepts an explicitly remembered client-challenge and
#       an explicit require_server_proof policy input at the adapter
#       boundary; the SIP adapter owns transaction state.
#
# A provided server proof is verified before any client secret operation.
# Without the locally remembered client-challenge, verification fails closed.
#
# No SIP message classes are imported here; inputs are plain bytes /
# strings / dicts.

import base64
import hashlib
import re
from functools import partial

from eddsa import (
    schnorr_public_key,
    schnorr_prove,
    schnorr_verify,
    schnorr_validate_public_key,
    schnorr_validate_secret,
)

from sippy.Security.Sip25519.digest_ext import DigestExtError, b64url_decode_canonical
from sippy.Security.Sip25519.transcript import (
    Transcript, TranscriptError, encode_string_field)
from sippy.Security.Sip25519.registry import (
    AuthStrategy, AuthStrategyRegistry, STATUS_IMPLEMENTED)
from sippy.Security.Sip25519.x25519_algs import NONCE_VERSION, _fresh_cnonce

# ---------------------------------------------------------------------------
# Provisional section-9 labels and transcript field names are centralized here.
# ---------------------------------------------------------------------------
ALGORITHM = 'R25519-SCHNORR-SHA256'

R25519_PROTOCOL_TEXTS = {
    'srv_label':   'SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-v1',
    'srv_c_label': 'SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-c-v1',
    'uac_label':   'SIP-Digest-R25519-SCHNORR-SHA256-UAC-v1',
    'uac_c_label': 'SIP-Digest-R25519-SCHNORR-SHA256-UAC-c-v1',
    'srv_fields':  ('algorithm', 'method', 'digest-uri', 'realm', 'nonce',
                    'qop-list', 'server-pubkey', 'client-challenge'),
    'uac_fields':  ('algorithm', 'username', 'realm', 'nonce', 'nc', 'cnonce',
                    'qop', 'method', 'digest-uri', 'body-hash',
                    'server-pubkey', 'client-pubkey'),
}


class _S(object):
    """Frozen namespace over R25519_PROTOCOL_TEXTS (read-only)."""
    def __init__(self):
        for k, v in R25519_PROTOCOL_TEXTS.items():
            object.__setattr__(self, k, v)
    def __setattr__(self, k, v):
        raise AttributeError('R25519_PROTOCOL_TEXTS namespace is read-only')
    def __delattr__(self, k):
        raise AttributeError('R25519_PROTOCOL_TEXTS namespace is read-only')


T = _S()


class R25519Error(Exception):
    """Protocol error in the R25519-SCHNORR-SHA256 core (fail closed)."""


# ---------------------------------------------------------------------------
# Strict wire validation helpers
# ---------------------------------------------------------------------------

_NC_RE = re.compile(r'^[0-9a-fA-F]{8}$')
_QOP_LIST_RE = re.compile(r'^(auth|auth-int)(,(auth|auth-int))*$')


def encode_b64url(raw):
    """Unpadded base64url of raw octets (draft section 6 b64q value)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise R25519Error('b64url encode input must be bytes')
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b'=').decode('ascii')


def decode_b64url(value, expected_len, name):
    """Decode canonical unpadded base64url and require the given length."""
    try:
        raw = b64url_decode_canonical(value)
    except DigestExtError as e:
        raise R25519Error('%s: %s' % (name, e)) from e
    if len(raw) != expected_len:
        raise R25519Error('%s decodes to %d octets, expected %d'
                          % (name, len(raw), expected_len))
    return raw


def _s(value):
    """String Digest field -> transcript bytes (draft 6: quoted-string
    unescaped value; absent username == zero-length).
    A mistyped (non-str/bytes) field is a protocol error at this
    boundary: mapped to R25519Error so the verifiers' never-raise
    contract (all malformed input -> (False, reason)) holds for every
    transcript string field."""
    if value is None:
        return b''
    try:
        return encode_string_field(value)
    except TranscriptError as e:
        raise R25519Error(str(e))


def _key_bytes(raw, name, validate):
    if not isinstance(raw, (bytes, bytearray)):
        raise R25519Error(f'{name} must be exactly 32 octets')
    raw = bytes(raw)
    try:
        return validate(raw)
    except ValueError as e:
        raise R25519Error(f'{name} {e}') from e


def _validate_point(raw, name):
    _key_bytes(raw, name, schnorr_validate_public_key)
    return bytes(raw)


def validate_secret(secret):
    _key_bytes(secret, 'secret', schnorr_validate_secret)


def derive_public_key(secret):
    return _key_bytes(secret, 'secret', schnorr_public_key)


def _validate_qop(qop):
    if qop not in ('auth', 'auth-int'):
        raise R25519Error('unsupported qop %r' % (qop,))


def _validate_nc(nc):
    if not isinstance(nc, str) or not _NC_RE.match(nc):
        raise R25519Error('nc must be exactly 8 hex digits')


def _validate_qop_list(qop_list):
    """the raw qop list string as advertised in the challenge.
    Validated as a comma-separated list of the two supported qop values,
    without duplicates (fail closed on anything else)."""
    if (not isinstance(qop_list, str) or not _QOP_LIST_RE.match(qop_list)):
        raise R25519Error(
            'qop-list must be a comma-separated list of auth/auth-int')
    if len(set(qop_list.split(','))) != len(qop_list.split(',')):
        raise R25519Error('qop-list contains duplicate qop values')


def _validate_client_challenge(raw):
    """Client challenge: 128..512 bits (REC: 16..64 octets)."""
    if not isinstance(raw, (bytes, bytearray)) or not (16 <= len(raw) <= 64):
        raise R25519Error('client-challenge must be 16..64 octets')
    return bytes(raw)


# ---------------------------------------------------------------------------
# Transcripts (draft 9.3/9.4; provisional field names; raw
# qop-list; hash-reduction byte order via the C layer)
# ---------------------------------------------------------------------------

def _transcript_server_challenge(algorithm, method, digest_uri, realm,
                                 nonce, qop_list, server_pubkey,
                                 client_challenge):
    """T_srv_chal (draft 9.3)."""
    _validate_qop_list(qop_list)
    server_pubkey = _validate_point(server_pubkey, 'server-pubkey')
    client_challenge = _validate_client_challenge(client_challenge)
    return Transcript(T.srv_label, [
        (T.srv_fields[0], _s(algorithm)),
        (T.srv_fields[1], _s(method)),
        (T.srv_fields[2], _s(digest_uri)),
        (T.srv_fields[3], _s(realm)),
        (T.srv_fields[4], _s(nonce)),
        (T.srv_fields[5], _s(qop_list)),
        (T.srv_fields[6], server_pubkey),
        (T.srv_fields[7], client_challenge)]).to_bytes()


def _transcript_uac(algorithm, username, realm, nonce, nc, cnonce, qop,
                    method, digest_uri, body, server_pubkey, client_pubkey):
    """T_uac (draft 9.4); body-hash per qop over the exact octets."""
    _validate_qop(qop)
    _validate_nc(nc)
    if not isinstance(body, (bytes, bytearray)):
        raise R25519Error('body must be the exact entity-body octets')
    server_pubkey = _validate_point(server_pubkey, 'server-pubkey')
    client_pubkey = _validate_point(client_pubkey, 'client-pubkey')
    if qop == 'auth-int':
        body_hash = hashlib.sha256(bytes(body)).digest()
    else:
        body_hash = b''
    return Transcript(T.uac_label, [
        (T.uac_fields[0], _s(algorithm)),
        (T.uac_fields[1], _s(username)),
        (T.uac_fields[2], _s(realm)),
        (T.uac_fields[3], _s(nonce)),
        (T.uac_fields[4], _s(nc)),
        (T.uac_fields[5], _s(cnonce)),
        (T.uac_fields[6], _s(qop)),
        (T.uac_fields[7], _s(method)),
        (T.uac_fields[8], _s(digest_uri)),
        (T.uac_fields[9], body_hash),
        (T.uac_fields[10], server_pubkey),
        (T.uac_fields[11], client_pubkey)]).to_bytes()


def _encode_challenge(t_bytes, c_label, t_field_name, r_field_name, commitment):
    return Transcript(c_label, [
        (t_field_name, t_bytes),
        (r_field_name, commitment)]).to_bytes()


def _prove(secret, encode_challenge):
    try:
        return encode_b64url(schnorr_prove(bytes(secret), encode_challenge))
    except OSError as e:
        raise R25519Error(str(e)) from e


# ---------------------------------------------------------------------------
# Server challenge proof (draft 9.3)
# ---------------------------------------------------------------------------

def make_server_proof(server_secret, algorithm, method, digest_uri, realm,
                      nonce, qop_list, server_pubkey, client_challenge):
    """Generate the server challenge proof.

    Returns the wire form: unpadded base64url of R_s || s_s (exactly 64
    octets decoded).  server_pubkey MUST equal derive_public_key(
    server_secret) (provisioning consistency; fail closed otherwise).
    """
    if algorithm != ALGORITHM:
        raise R25519Error('algorithm %r != %s' % (algorithm, ALGORITHM))
    derived = _key_bytes(server_secret, 'server_secret', schnorr_public_key)
    if derived != _validate_point(server_pubkey, 'server-pubkey'):
        raise R25519Error('server_pubkey does not match server_secret')
    t = _transcript_server_challenge(
        algorithm, method, digest_uri, realm, nonce, qop_list,
        server_pubkey, client_challenge)
    return _prove(server_secret, partial(
        _encode_challenge, t, T.srv_c_label, 'T_srv_chal', 'R_s'))


def verify_server_proof(server_response, algorithm, method, digest_uri,
                        realm, nonce, qop_list, server_pubkey,
                        client_challenge):
    """Verify a server challenge proof (UAC side).

    server_response: the wire value (unpadded base64url string).
    Returns (True, None) or (False, reason); all malformed input is a
    (False, reason) reject, never an exception at this boundary.
    """
    try:
        if algorithm != ALGORITHM:
            return (False, 'algorithm-mismatch')
        raw = decode_b64url(server_response, 64, 'server-response')
        server_pubkey = _validate_point(server_pubkey, 'server-pubkey')
        t = _transcript_server_challenge(
            algorithm, method, digest_uri, realm, nonce, qop_list,
            server_pubkey, client_challenge)
        if not schnorr_verify(server_pubkey, raw, partial(
                _encode_challenge, t, T.srv_c_label, 'T_srv_chal', 'R_s')):
            return (False, 'server proof verification failed')
    except R25519Error as e:
        return (False, str(e))
    return (True, None)


# ---------------------------------------------------------------------------
# UAC authorization proof (draft 9.4)
# ---------------------------------------------------------------------------

def make_uac_proof(client_secret, algorithm, username, realm, nonce, nc,
                   cnonce, qop, method, digest_uri, body, server_pubkey):
    """Generate the authorization response.

    Returns the wire form: unpadded base64url of R_c || s_c (exactly 64
    octets decoded).
    """
    if algorithm != ALGORITHM:
        raise R25519Error('algorithm %r != %s' % (algorithm, ALGORITHM))
    client_pubkey = _key_bytes(client_secret, 'client_secret', schnorr_public_key)
    t = _transcript_uac(algorithm, username or '', realm, nonce, nc, cnonce,
                        qop, method, digest_uri, body, server_pubkey,
                        client_pubkey)
    return _prove(client_secret, partial(
        _encode_challenge, t, T.uac_c_label, 'T_uac', 'R_c'))


def verify_uac_proof(response, client_pubkey, algorithm, username, realm,
                     nonce, nc, cnonce, qop, method, digest_uri, body,
                     server_pubkey):
    """Verify an authorization response (UAS side).

    response: the wire value (unpadded base64url string).  client_pubkey:
    the 32-octet ristretto255 public key the UAC claims (A_c).
    Returns (True, None) or (False, reason); all malformed input is a
    (False, reason) reject, never an exception at this boundary.
    """
    try:
        if algorithm != ALGORITHM:
            return (False, 'algorithm-mismatch')
        raw = decode_b64url(response, 64, 'response')
        client_pubkey = _validate_point(client_pubkey, 'client-pubkey')
        t = _transcript_uac(algorithm, username or '', realm, nonce, nc,
                            cnonce, qop, method, digest_uri, body,
                            server_pubkey, client_pubkey)
        if not schnorr_verify(client_pubkey, raw, partial(
                _encode_challenge, t, T.uac_c_label, 'T_uac', 'R_c')):
            return (False, 'proof verification failed')
    except R25519Error as e:
        return (False, str(e))
    return (True, None)


# ---------------------------------------------------------------------------
# strategy contract
# ---------------------------------------------------------------------------

class R25519SchnorrSha256Strategy(AuthStrategy):
    """Implemented strategy for R25519-SCHNORR-SHA256 (draft section 9).

    Registry contract: registration does not make the token
    usable; usability requires STATUS_IMPLEMENTED here AND valid key
    material at call time.  This strategy is only usable through a
    registry that explicitly registers it (see make_r25519_registry);
    the process-wide default registry and the HKDF/HMAC registries
    are untouched. SIP adapters own configuration and transaction state.
    """

    def __init__(self):
        super(R25519SchnorrSha256Strategy, self).__init__(
            ALGORITHM, STATUS_IMPLEMENTED,
            doc='R25519-SCHNORR-SHA256 per draft section 9 (Q1/Q2/Q3 '
                'provisional; identity keys rejected; server proof '
                'verified before client secret operations)',
            challenge_fields=('server-pubkey', 'server-response'),
            nonce_version=NONCE_VERSION)

    # -- UAC side ---------------------------------------------------------
    def response_gen(self, challenge, credential, method, uri, qop, body,
                     nc='00000001'):
        """Generate the Authorization response parameters.

        challenge: dict with keys realm (str), nonce (str), algorithm
        (str), server_pubkey (32 B), and optional username (str or
        None). Server-proof inputs: optional 'server_response' (the wire value from the
        challenge; if present it is ALWAYS verified before any client
        secret operation) and 'client_challenge' (the LOCALLY REMEMBERED
        bytes the UAC generated and sent; never a reflected value) and
        'qop_list' (the raw challenge qop list string) and
        'require_server_proof' (bool, local policy).
        credential: the client private scalar (32 B canonical nonzero);
        the client public key is derived from it.
        Returns a dict of Digest parameter values (strings; response is
        unpadded base64url of 64 octets).  Raises R25519Error on
        protocol errors.
        """
        _validate_qop(qop)
        algorithm = challenge.get('algorithm')
        if algorithm != ALGORITHM:
            raise R25519Error('challenge algorithm %r != %s'
                              % (algorithm, ALGORITHM))
        username = challenge.get('username') or ''
        cnonce = challenge.get('cnonce') or _fresh_cnonce()

        # Draft 9.3: verify the provided server proof BEFORE any
        # client secret operation.  The remembered client-challenge is
        # the ONLY binding input (the UAS MUST NOT echo it; a reflected
        # value is never accepted).  NO client-secret validation or
        # operation (derive_public_key / any C secret-scalar or group
        # primitive) may run before this gate; only public-input
        # verification (point decode + C verify) occurs here.
        if 'server_response' in challenge:
            remembered = challenge.get('client_challenge')
            if not isinstance(remembered, (bytes, bytearray)):
                raise R25519Error(
                    'server-response provided but no locally remembered '
                    'client_challenge: cannot verify, failing closed')
            ok, reason = verify_server_proof(
                challenge['server_response'], algorithm, method, uri,
                challenge['realm'], challenge['nonce'],
                challenge.get('qop_list') or self._qops_of(challenge),
                challenge['server_pubkey'], remembered)
            if not ok:
                raise R25519Error(
                    'server challenge proof rejected: %s' % reason)
        elif challenge.get('require_server_proof'):
            raise R25519Error(
                'local policy requires a server challenge proof, but the '
                'challenge carries no server-response')

        # Gate passed: client-secret operations (key derivation, fresh
        # nonce scalar, proof construction) run only from here on.
        client_pubkey = derive_public_key(credential)
        response = make_uac_proof(
            credential, algorithm, username, challenge['realm'],
            challenge['nonce'], nc, cnonce, qop, method, uri, body,
            challenge['server_pubkey'])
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

    @staticmethod
    def _qops_of(challenge):
        qops = challenge.get('qops')
        if qops:
            return ','.join(qops)
        raise R25519Error('server proof present: challenge qop list missing')

    # -- UAS side ---------------------------------------------------------
    def verify(self, authorization, trust_result, nonce_state):
        """Recompute and check the authorization proof (same shape as
        the HKDF/HMAC strategies).  authorization: dict with realm,
        username (str or ''), nonce, nc, cnonce, qop, response (the
        base64url wire value), client_pubkey (32 B), server_pubkey
        (32 B) and request_facts (dict: method, digest_uri,
        body_octets).  Returns (True, None) or (False, reason); missing
        required fields (including request_facts sub-fields) are clean
        (False, reason) rejects, never a KeyError/exception.
        """
        auth = authorization
        if not isinstance(auth, dict):
            return (False, 'authorization must be a dict')
        for key in ('response', 'client_pubkey', 'realm', 'nonce',
                    'nc', 'cnonce', 'qop'):
            if key not in auth:
                return (False, 'authorization missing %s' % key)
        request_facts = auth.get('request_facts')
        server_pubkey = auth.get('server_pubkey')
        claimed_algo = auth.get('algorithm')
        if claimed_algo is not None and claimed_algo != ALGORITHM:
            return (False, 'algorithm-mismatch')
        if not isinstance(request_facts, dict) \
                or not isinstance(server_pubkey, (bytes, bytearray)):
            return (False, 'authorization missing request_facts / '
                    'server_pubkey')
        for key in ('method', 'digest_uri', 'body_octets'):
            if key not in request_facts:
                return (False, 'request_facts missing %s' % key)
        return verify_uac_proof(
            auth['response'], auth['client_pubkey'], ALGORITHM,
            auth.get('username') or '', auth['realm'], auth['nonce'],
            auth['nc'], auth['cnonce'], auth['qop'],
            request_facts['method'], request_facts['digest_uri'],
            request_facts['body_octets'], server_pubkey)


def strategy():
    """A fresh implemented strategy instance."""
    return R25519SchnorrSha256Strategy()


def make_r25519_registry(registry=None):
    """Return a FROZEN registry containing the implemented
    R25519-SCHNORR-SHA256 strategy.

    Same contract as make_hmac_registry: the process-wide default
    registry and the accepted HKDF/HMAC registries are frozen contracts
    and are never mutated here.
      - registry is None: a fresh registry with the R25519 strategy,
        frozen.
      - extensible (unfrozen) registry: the R25519 strategy is
        registered when absent (preserving all existing entries) and
        the registry is frozen.
      - registry already containing the token: returned frozen as-is.
      - FROZEN registry without the token: a fresh frozen registry with
        the R25519 strategy is returned (no foreign entries).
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
    """The strategy object for R25519-SCHNORR-SHA256 from a registry,
    or None when not registered."""
    if registry is None or not registry.is_known(ALGORITHM):
        return None
    return registry.get(ALGORITHM)
