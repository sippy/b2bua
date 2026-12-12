#
# Sip25519 authentication flow: replay state, UAS verification, challenge
# construction and UAC response generation. Callers supply parsed headers,
# request facts and exact wire-body octets.
#
# Order of operations (draft 4.1/4.2/6 MUST):
#   structural validation -> TRUST CHECK (before any crypto) ->
#   realm/algorithm/key/qop/uri binding -> authenticated nonce ->
#   preliminary replay/nc check -> crypto verify (constant-time) ->
#   ATOMIC commit of replay high-water + transaction result.
# Failed proofs never advance nc and never reserve legitimate state.
#
# Replay policy: the 5-tuple key
#   (nonce_id, client_public_key, realm, algorithm, server_key)
# carries a high-water nc.  'monotonic' (default) accepts strictly
# increasing nc until nonce expiry; 'single-use' accepts each nc exactly
# once.  Both reject tuple replays; state lives until nonce expiry and
# is purged together with the nonce (eviction cannot reopen a replay
# window because the evicted nonce is then unknown and rejected first).
#
# Threading / ownership: all auth state here is owned by the single SIP
# event loop.  verify() and the UAC response builder run synchronously
# and non-reentrantly: one auth operation completes before the next
# starts, so the check -> verify -> commit sequence is atomic by event-
# loop ordering alone.  There are no locks anywhere in this module;
# running these objects from more than one thread is a caller contract
# violation, not a supported mode.
#

import hashlib
import hmac
import secrets
import time

from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519.digest_ext import (
    DigestExtError, b64url_encode_canonical,
    validate_challenge_ext, validate_response_format)
from sippy.Security.Sip25519.nonce_ext import NonceError
from sippy.Security.Sip25519.registry import STATUS_IMPLEMENTED


class AuthFlowError(Exception):
    """Base class for sip25519 flow errors (secret-safe messages)."""


class DowngradeAbortError(AuthFlowError):
    """UAC: the challenge's server key is not trusted for this peer.  Per
    server-key pinning policy, the UAC MUST abort without Digest fallback."""


# ---------------------------------------------------------------------------
# Replay state
# ---------------------------------------------------------------------------
class ReplayEntry(object):
    __slots__ = ('highest_nc', 'used_nccounts', 'accepted')

    def __init__(self):
        self.highest_nc = 0          # nc values are >= 1; strictly greater wins
        self.used_nccounts = set()   # single-use policy: committed nc values
        self.accepted = set()        # accepted transaction fingerprints


class ReplayState(object):
    """High-water nc replay state keyed by nonce, keys, realm and algorithm."""

    POLICY_MONOTONIC = 'monotonic'
    POLICY_SINGLE_USE = 'single-use'

    def __init__(self, policy = POLICY_MONOTONIC, max_per_nonce = 64):
        if policy not in (self.POLICY_MONOTONIC, self.POLICY_SINGLE_USE):
            raise AuthFlowError('unknown replay policy %r' % (policy,))
        self.policy = policy
        self._max_per_nonce = max_per_nonce
        self._by_nonce = {}          # nonce_id -> {five_tuple: ReplayEntry}

    def _key(self, nonce_id, client_pubkey, realm, algorithm, server_key):
        return (bytes(nonce_id), bytes(client_pubkey), realm, algorithm,
                bytes(server_key))

    def entry(self, nonce_id, client_pubkey, realm, algorithm, server_key):
        """Get (or create) the ReplayEntry for the 5-tuple.  Raises
        AuthFlowError when the per-nonce state capacity is exhausted."""
        key5 = self._key(nonce_id, client_pubkey, realm, algorithm,
                         server_key)
        per_nonce = self._by_nonce.get(nonce_id)
        if per_nonce is None:
            per_nonce = self._by_nonce[nonce_id] = {}
        rentry = per_nonce.get(key5)
        if rentry is None:
            if len(per_nonce) >= self._max_per_nonce:
                raise AuthFlowError('nonce exhausted its per-nonce '
                                    'replay-state capacity')
            rentry = per_nonce[key5] = ReplayEntry()
        return rentry

    def _check_entry(self, entry, nc_int):
        """Preliminary replay check (single event loop, no locking)."""
        if self.policy == self.POLICY_SINGLE_USE:
            if nc_int in entry.used_nccounts:
                return (False, 'nc-replay')
            return (True, None)
        if nc_int <= entry.highest_nc:
            return (False, 'nc-not-increasing')
        return (True, None)

    def _commit_entry(self, entry, nc_int):
        """Post-proof commit (single event loop, no locking)."""
        if self.policy == self.POLICY_SINGLE_USE:
            if nc_int in entry.used_nccounts:
                return False
            entry.used_nccounts.add(nc_int)
            if nc_int > entry.highest_nc:
                entry.highest_nc = nc_int
            entry.accepted.add(nc_int)
            return True
        if nc_int <= entry.highest_nc:
            return False
        entry.highest_nc = nc_int
        entry.accepted.add(nc_int)
        return True

    def check(self, nonce_id, client_pubkey, realm, algorithm, server_key,
              nc_int):
        """Convenience wrapper (resolves the entry, then _check_entry)."""
        try:
            entry = self.entry(nonce_id, client_pubkey, realm, algorithm,
                               server_key)
        except AuthFlowError:
            return (False, 'nonce-state-exhausted')
        return self._check_entry(entry, nc_int)

    def commit(self, nonce_id, client_pubkey, realm, algorithm, server_key,
               nc_int):
        """Convenience wrapper (resolves the entry, then _commit_entry)."""
        try:
            entry = self.entry(nonce_id, client_pubkey, realm, algorithm,
                               server_key)
        except AuthFlowError:
            return False
        return self._commit_entry(entry, nc_int)

    def purge(self, nonce_id):
        """Drop all replay state for a nonce (called on nonce expiry or
        eviction).  State lives until nonce expiry."""
        return self._by_nonce.pop(nonce_id, None) is not None

    def __len__(self):
        return sum(len(v) for v in self._by_nonce.values())


class TransactionResultCache(object):
    """Serves the cached transaction result for identical retransmissions
    (same SIP transaction identity + complete request bytes + exact
    Authorization fingerprint: client-pubkey, response, nonce, nc)
    without re-running authentication or application side effects
    The fingerprint prevents cache hits for different Authorization values
    under a reused transaction id or reused request bytes."""

    def __init__(self, max_entries = 1024, ttl = 32, clock = None):
        self._max = max_entries
        self._ttl = ttl
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._entries = {}  # cache-key digest -> (now, result)

    def _key(self, transaction_id, request_bytes, auth_fingerprint):
        if not isinstance(request_bytes, (bytes, bytearray)):
            raise AuthFlowError('request bytes must be octets')
        if not isinstance(auth_fingerprint, (bytes, bytearray)) \
                or len(auth_fingerprint) != 32:
            raise AuthFlowError('auth fingerprint must be 32 octets')
        # Length-prefix the transaction ID to separate it from the request.
        # The trailing Authorization fingerprint is always 32 bytes.
        h = hashlib.sha256(len(transaction_id).to_bytes(8, 'big'))
        h.update(transaction_id)
        h.update(request_bytes)
        h.update(auth_fingerprint)
        return h.digest()

    def get(self, transaction_id, request_bytes, auth_fingerprint):
        key = self._key(transaction_id, request_bytes, auth_fingerprint)
        item = self._entries.get(key)
        if item is None:
            return None
        stored_at, result = item
        if (self._clock() - stored_at) > self._ttl:
            self._entries.pop(key, None)
            return None
        return result

    def put(self, transaction_id, request_bytes, auth_fingerprint, result):
        key = self._key(transaction_id, request_bytes, auth_fingerprint)
        while len(self._entries) >= self._max:
            oldest = min(self._entries, key=lambda k: self._entries[k][0])
            self._entries.pop(oldest, None)
        self._entries[key] = (self._clock(), result)

    def pop(self, transaction_id, request_bytes, auth_fingerprint):
        """Drop a cached result so trust revocation cannot reuse an ACCEPT."""
        self._entries.pop(self._key(transaction_id, request_bytes,
                                    auth_fingerprint), None)

    def __len__(self):
        return len(self._entries)


def auth_fingerprint(client_pubkey, response, nonce, nc):
    """32-octet binding of the cache key to the exact Authorization:
    client-pubkey, response, nonce, nc."""
    return hashlib.sha256(
        bytes(client_pubkey) + b'\x00'
        + response.encode('ascii') + b'\x00'
        + nonce.encode('ascii') + b'\x00'
        + nc.encode('ascii')).digest()


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------
class AuthResult(object):
    ACCEPT = 'accept'
    CHALLENGE = 'challenge'
    REJECT = 'reject'

    def __init__(self, kind, reason = None, identity = None,
                 challenge_header = None):
        self.kind = kind
        self.reason = reason
        self.identity = identity
        self.challenge_header = challenge_header

    def __repr__(self):
        return 'AuthResult(%r, reason=%r, identity=%r)' % (
            self.kind, self.reason, self.identity)


# ---------------------------------------------------------------------------
# UAS verification entry
# ---------------------------------------------------------------------------
class Sip25519Authenticator(object):
    """UAS (B2BUA-as-authenticator) local-mode verification for one
    realm/algorithm/server-key.

    trust: PublicTrustStore (realm-scoped public-key trust).
    nonce_table / replay / result_cache: state objects (see above).
    codec: NonceCodec (MAC key is the startup secret).
    """

    def __init__(self, realm, server_secret, registry, trust, codec,
                 nonce_table, replay, result_cache = None,
                 algorithm = x25519_algs.ALGORITHM,
                 qop_list = ('auth', 'auth-int'),
                 max_attempts = 3, clock = None):
        """Max_attempts: per-NONCE failure cap  -- when a nonce
        accumulates this many failed verifications it is invalidated
        (replay state purged) and the client must use the fresh
        challenge; failures are never attributed to the (public) client
        key, so unauthenticated traffic cannot lock out a trusted key.
        There is no global counter and no global reset."""
        if not isinstance(realm, str) or not realm:
            raise AuthFlowError('realm must be a non-empty string')
        if not isinstance(server_secret, (bytes, bytearray))                 or len(server_secret) != 32:
            raise AuthFlowError('server_secret must be 32 octets')
        self.realm = realm
        self.server_secret = bytes(server_secret)
        self.algorithm = algorithm
        # Algorithm-aware server public-key derivation.
        #   X25519-*: clamped X25519 base multiplication (default,
        #               unchanged behavior).
        #   R25519-*: the secret MUST be a canonical nonzero scalar;
        #               the public key is scalar * G in ristretto255
        #               (accepted primitives only; no Python secret
        #               math).  An invalid scalar is a startup
        #               configuration error (secret-safe message).
        if algorithm.startswith('R25519-'):
            # Import the Ristretto core only for R25519 realms.
            # Other algorithms do not require the Schnorr API.
            try:
                from sippy.Security.Sip25519 import ristretto_schnorr
            except ImportError:
                raise AuthFlowError(
                    'R25519 requires eddsa with Ristretto255 Schnorr support')
            try:
                self.server_pubkey = ristretto_schnorr.derive_public_key(
                    self.server_secret)
            except ristretto_schnorr.R25519Error:
                raise AuthFlowError(
                    'server_secret is not a valid R25519 canonical '
                    'nonzero scalar')
        else:
            # The challenge publishes the server PUBLIC key; the nonce
            # binds to it, the replay 5-tuple uses it, and only
            # compute_z uses the secret.
            self.server_pubkey = x25519_algs.derive_public_key(
                self.server_secret)
        self.registry = registry
        self.trust = trust
        self.codec = codec
        self.nonce_table = nonce_table
        self.replay = replay
        self.result_cache = result_cache if result_cache is not None \
            else TransactionResultCache()
        self.qop_list = tuple(qop_list)
        # Per-NONCE failure cap: failures are attributed to the nonce
        # they used, never to the (public) client key, so unauthenticated
        # traffic cannot lock out a trusted key; there is no global
        # counter and no global reset -- overflow purges individual
        # (oldest) nonces one at a time.
        self.max_attempts = max_attempts
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._nonce_failures = {}   # nonce_id -> failed count
        # Wire nonce expiry to replay-state purge: evicting or
        # expiring a nonce also drops its replay state.
        if nonce_table._on_evict is None:
            nonce_table._on_evict = self.replay.purge

    # -- challenge builder (header object) --------------------------------
    def build_challenge(self, method = None, request_uri = None,
                        client_challenge = None):
        """Mint a nonce and return (SipWWWAuthenticate header, nonce_token).

        The header is the class with additive extension parameters
        (server-pubkey).

        (E4, draft 9.1, R25519 only): when ``client_challenge``
        (the pre-auth client-challenge octets, 16..64 B, validated by
        the caller) is given together with the ACTUAL request-line
        ``method`` and ``request_uri``, the challenge additionally
        carries ``server-response`` = the draft 9.3 server proof bound
        to (method, request_uri, realm, fresh nonce, raw qop-list,
        server-pubkey, client-challenge).  The client-challenge is
        NEVER echoed on the wire (draft 9.1 MUST), and no invented
        wire proof-required parameter is added.  A plain call (all
        three None) is unchanged: an ordinary unsigned challenge.
        """
        from sippy.SipWWWAuthenticate import SipWWWAuthenticate
        token, record = self.codec.issue(self.algorithm, self.realm,
                                         self.server_pubkey)
        self.nonce_table.add(record)
        header = SipWWWAuthenticate(realm=self.realm, nonce=token,
                                    algorithm=self.algorithm)
        header.qop = list(self.qop_list)
        header.otherparams.append(('server-pubkey',
                                   b64url_encode_canonical(self.server_pubkey)))
        if client_challenge is not None:
            if not self.algorithm.startswith('R25519-'):
                raise AuthFlowError(
                    'E4 client-challenge is R25519-only (got %s)'
                    % self.algorithm)
            if not isinstance(method, str) or not method \
                    or not isinstance(request_uri, str) or not request_uri:
                raise AuthFlowError(
                    'E4 server-response requires the actual method and '
                    'request_uri')
            from sippy.Security.Sip25519 import ristretto_schnorr
            proof = ristretto_schnorr.make_server_proof(
                self.server_secret, self.algorithm, method, request_uri,
                self.realm, token, ','.join(self.qop_list),
                self.server_pubkey, bytes(client_challenge))
            header.otherparams.append(('server-response', proof))
        return header, token

    # -- per-nonce attempt accounting (bounded, no global reset) --------
    _NONCE_FAILS_MAX = 8192

    def _record_failure(self, nonce_id):
        """Count a failure against its nonce.  When the per-nonce cap is
        reached, the nonce is invalidated (replay state purged via the
        eviction hook) and a fresh challenge is forced.  Overflow purges
        individual oldest nonces -- never a global clear."""
        if nonce_id is None:
            return
        n = self._nonce_failures.get(nonce_id, 0) + 1
        self._nonce_failures[nonce_id] = n
        if n >= self.max_attempts:
            self._nonce_failures.pop(nonce_id, None)
            self.nonce_table.purge(nonce_id)
        while len(self._nonce_failures) > self._NONCE_FAILS_MAX:
            old = next(iter(self._nonce_failures))
            self._nonce_failures.pop(old, None)
            self.nonce_table.purge(old)

    def _clear_failure_count(self, nonce_id):
        if nonce_id is None:
            return
        self._nonce_failures.pop(nonce_id, None)

    # -- main entry -----------------------------------------------------------
    def verify(self, req):
        """sip25519_auth over a parsed request.

        req: dict with keys
          authorization  -- parsed SipAuthorization (or equivalent)
          method         -- str, from the request line
          request_uri    -- str, the actual request-URI
          body_octets    -- bytes, the exact transmitted entity body
          request_bytes  -- bytes, the complete received request (for
                            retransmission identity)
          transaction_id -- str/bytes, the SIP transaction identity
        Returns AuthResult(kind in accept|challenge|reject).

        Synchronous and non-reentrant (single SIP event loop; see the
        module header).
        """
        authz = req.get('authorization')
        method = req.get('method')
        request_uri = req.get('request_uri')
        if authz is None or not isinstance(method, str) or not method \
                or not isinstance(request_uri, str) or not request_uri:
            return AuthResult(AuthResult.REJECT, 'malformed-request')
        # 0. MANDATORY transaction identity:
        #    both the SIP transaction identity and the complete request
        #    octets are required; there are no defaults.  Without them a
        #    result-cache entry could not be bound to a specific request,
        #    so the request is rejected rather than verified against a
        #    shared key.
        transaction_id = req.get('transaction_id')
        request_bytes = req.get('request_bytes')
        if not isinstance(transaction_id, (str, bytes, bytearray)) \
                or not transaction_id \
                or not isinstance(request_bytes, (bytes, bytearray)) \
                or not request_bytes:
            return AuthResult(AuthResult.REJECT,
                              'missing-transaction-identity')
        transaction_id = transaction_id.encode('utf-8') \
            if isinstance(transaction_id, str) else bytes(transaction_id)
        request_bytes = bytes(request_bytes)
        body_octets = req.get('body_octets', b'')

        # 1. Structural validation (no crypto).  An algorithm that is not
        #    the one this authenticator is configured for is a reject
        #    (403 for a sip25519-mode realm) -- checked BEFORE
        #    the header is structurally validated, so an unknown token is
        #    reported as unknown, not malformed.
        if authz.algorithm != self.algorithm:
            return AuthResult(AuthResult.REJECT, 'unknown-algorithm')
        try:
            decoded = validate_response_format(authz, self.registry)
        except DigestExtError:
            return self._fail(authz, 'malformed-authorization')
        strategy = self.registry.get(self.algorithm)
        if strategy is None or strategy.status != STATUS_IMPLEMENTED:
            return AuthResult(AuthResult.REJECT, 'algorithm-not-implemented')
        client_pubkey = decoded['client-pubkey']
        # the strategies and the fingerprint operate on the WIRE
        # response string (X25519-*: lowercase hex; R25519-*: canonical
        # base64url) -- never on the decoded octets (the R25519 decoded
        # proof is a random 64-octet binary, not a string).  For X the
        # wire string IS the validated decoded value above, so this is
        # byte-identical; authz.response is the raw Digest parameter
        # string that validate_response_format above guaranteed to be a
        # str.
        response = authz.response

        # nc structural parse (exactly eight hex digits).
        nc_raw = authz.nc
        if not isinstance(nc_raw, str) or len(nc_raw) != 8 \
                or not all(c in '0123456789abcdefABCDEF' for c in nc_raw):
            return self._fail(authz, 'malformed-nc')
        try:
            nc_int = int(nc_raw, 16)
        except ValueError:
            return self._fail(authz, 'malformed-nc')

        # 1b. Required-parameter presence: missing nonce/realm/uri
        #     are clean rejections, never unhandled errors -- validated
        #     BEFORE the fingerprint/cache step, which reads these fields.
        if not isinstance(authz.nonce, str) or not authz.nonce:
            return self._fail(authz, 'malformed-authorization')
        realm = authz.realm
        if not isinstance(realm, str) or not realm:
            return AuthResult(AuthResult.REJECT, 'malformed-authorization')
        if not isinstance(authz.uri, str) or not authz.uri:
            return AuthResult(AuthResult.REJECT, 'malformed-authorization')

        # 1d. US-ASCII parameter check: the fingerprint
        #     (and the digest computation) ASCII-encode nonce/response/
        #     nc; non-ASCII values are a clean challenge, never an
        #     unhandled UnicodeEncodeError that would drop the request.
        #     the check covers the WIRE strings (the digest and
        #     the fingerprint encode them), which are always str here.
        if not authz.nonce.isascii() or not response.isascii() \
                or not nc_raw.isascii():
            return self._fail(authz, 'non-ascii-parameter')

        username = authz.username
        username = username if (isinstance(username, str) and username) else ''
        nonce_id = None   # set once the nonce is authenticated (step 4)

        # Retransmission fast path, now bound to the EXACT
        # Authorization: a cache hit requires the same transaction
        # identity AND the same complete request octets AND the same
        # client-pubkey + response + nonce + nc.  A hit is therefore only
        # possible for a byte-for-byte retransmission of an accepted
        # request; a different Authorization under a reused tx id or
        # reused bytes always falls through to full verification.
        # A cached ACCEPT must not survive trust
        # revocation -- re-check trust on every cache hit and drop the
        # entry when trust no longer holds (the request then falls
        # through to full verification, which fails cleanly).
        fp = auth_fingerprint(client_pubkey, response, authz.nonce, nc_raw)
        cached = self.result_cache.get(transaction_id, request_bytes, fp)
        if cached is not None:
            if self.trust.verify(realm, username, client_pubkey):
                return cached
            self.result_cache.pop(transaction_id, request_bytes, fp)

        # 2. TRUST BEFORE CRYPTO (draft 4.1/4.2/6 MUST).  Username present
        #    -> exact (realm, username, key) match; absent -> key known in
        #    the realm (identity from local policy).
        if not self.trust.verify(realm, username, client_pubkey):
            return self._fail(authz, 'untrusted-key', client_pubkey,
                              nonce_id)

        # 3. Binding checks (still pre-crypto).
        if realm != self.realm:
            return self._fail(authz, 'realm-mismatch', client_pubkey,
                              nonce_id)
        if authz.uri != request_uri:
            return self._fail(authz, 'uri-mismatch', client_pubkey,
                              nonce_id)
        qop = authz.qop
        if isinstance(qop, (list, tuple)):
            qop = qop[0] if qop else None
        if qop not in self.qop_list:
            return self._fail(authz, 'qop-not-offered', client_pubkey,
                              nonce_id)
        # (draft 10 MUST / RFC 3261 4.2.2): when qop is present,
        # cnonce MUST be present too; a missing/empty cnonce is rejected
        # before any crypto.
        if qop is not None:
            cnonce = authz.cnonce
            if not isinstance(cnonce, str) or not cnonce:
                return AuthResult(AuthResult.REJECT, 'missing-cnonce')

        # 4. Authenticated nonce: MAC (constant-time) + live table +
        #    expiry + (realm, server-key) binding.
        try:
            record = self.codec.parse(authz.nonce)
        except NonceError:
            return self._fail(authz, 'invalid-nonce', client_pubkey)
        live = self.nonce_table.lookup(record.nonce_id)
        if live is None or live.nonce_id != record.nonce_id:
            # Unknown or evicted ID: rejected even with a valid MAC.
            return self._fail(authz, 'unknown-nonce', client_pubkey)
        nonce_id = record.nonce_id
        if self.codec.is_expired(live, self._clock()):
            return self._fail(authz, 'expired-nonce', client_pubkey,
                              nonce_id)
        if live.algorithm != self.algorithm:
            return self._fail(authz, 'nonce-algorithm-mismatch',
                              client_pubkey, nonce_id)
        if not self.codec.verify_binding(live, self.realm,
                                         self.server_pubkey):
            return self._fail(authz, 'nonce-binding-mismatch',
                              client_pubkey, nonce_id)

        # 5+6+7. Replay check, crypto verify and commit: atomic by
        # single-event-loop ordering (non-reentrant, no locking); the
        # result cache is not re-checked here (a byte-exact
        # retransmission already hit the fast path above).
        try:
            entry = self.replay.entry(record.nonce_id, client_pubkey,
                                      self.realm, self.algorithm,
                                      self.server_pubkey)
        except AuthFlowError:
            return self._fail(authz, 'nonce-state-exhausted', client_pubkey,
                              nonce_id)
        ok, reason = self.replay._check_entry(entry, nc_int)
        if not ok:
            return self._fail(authz, reason, client_pubkey, nonce_id)
        # Crypto verify via the VALIDATED, algorithm-selected
        # strategy: the strategy recomputes the response
        # with ITS OWN formula (HKDF: section 7; HMAC: section 8)
        # and compares constant-time.  The authorization dict
        # carries the algorithm this authenticator is configured
        # for; both strategies defensively reject a claimed
        # algorithm mismatch (token substitution cannot use a
        # different formula).  Failure reasons are secret-free
        # protocol strings (no traceback, no secret in the message).
        try:
            ok, reason = strategy.verify({
                'algorithm': self.algorithm,
                'realm': self.realm,
                'username': username,
                'nonce': authz.nonce,
                'nc': nc_raw,
                'cnonce': authz.cnonce or '',
                'qop': qop,
                'response': response,
                'client_pubkey': client_pubkey,
                'request_facts': {
                    'method': method,
                    'digest_uri': request_uri,
                    'body_octets': body_octets,
                },
                'server_secret': self.server_secret,
                'server_pubkey': self.server_pubkey,
            }, None, None)
        except x25519_algs.X25519Error as e:
            return self._fail(authz, 'x25519-error: %s' % e,
                              client_pubkey, nonce_id)
        if not ok:
            # Preserve the accepted failure-reason contract: the
            # strategies report 'response mismatch'; the flow
            # surfaces it as the legacy 'response-mismatch' token.
            # X25519 primitive failures keep the legacy
            # 'x25519-error:' prefix; other protocol reasons are
            # secret-free as-is.
            if reason == 'response mismatch':
                reason = 'response-mismatch'
            elif isinstance(reason, str) and reason.startswith('X25519'):
                reason = 'x25519-error: %s' % reason
            return self._fail(authz, reason, client_pubkey, nonce_id)
        committed = self.replay._commit_entry(entry, nc_int)
        # Unreachable on the single event loop; defensive fail-closed.
        if not committed:
            return AuthResult(AuthResult.REJECT, 'concurrent-replay-race')
        if username:
            identity = username
        else:
            identity = self.trust.lookup_identity(self.realm,
                                                  client_pubkey)
        result = AuthResult(AuthResult.ACCEPT, None, identity)
        self._clear_failure_count(nonce_id)
        self.result_cache.put(transaction_id, request_bytes, fp, result)
        return result

    # -- failure helper --------------------------------------------------------
    def _fail(self, authz, reason, client_pubkey = None, nonce_id = None):
        """Verification failure -> 401 with a FRESH challenge (new nonce)
        every time.  Failures are counted per NONCE: when a
        nonce reaches max_attempts failures it is invalidated (replay
        state purged via the eviction hook) and the next request must use
        the fresh challenge.  Unauthenticated traffic can neither lock
        out a trusted key (the public key is not a counter key) nor reset
        other state (no global counter, no global clear).  Failed proofs
        never advance nc (no commit)."""
        self._record_failure(nonce_id)
        header, _token = self.build_challenge()
        return AuthResult(AuthResult.CHALLENGE, reason, None, header)


def sip25519_auth(req, authenticator):
    """Plan-9 UAS entry: sip25519_auth(req, ...) -> accept|challenge|
    reject.  `authenticator` is a Sip25519Authenticator (carries trust,
    nonce state and the realm/server key)."""
    return authenticator.verify(req)


# ---------------------------------------------------------------------------
# UAC builder
# ---------------------------------------------------------------------------
class Sip25519UAC(object):
    """UAC response builder: selects qop, checks the server-pubkey trust
    BEFORE any secret operation (draft 4.1 MUST), then delegates to the
    registry strategy's response_gen.

    Downgrade policy: an untrusted challenge server key ABORTS
    (DowngradeAbortError) -- the UAC never falls back to classic Digest.
    """

    def __init__(self, registry, pins, client_secret, username = None,
                 qop_policy = None, require_server_proof = False):
        if not isinstance(client_secret, (bytes, bytearray)) \
                or len(client_secret) != 32:
            raise AuthFlowError('client_secret must be 32 octets')
        self.registry = registry
        self.pins = pins
        self.client_secret = bytes(client_secret)
        self.username = username if (isinstance(username, str) and username) \
            else None
        self.qop_policy = tuple(qop_policy) if qop_policy else \
            ('auth', 'auth-int')
        # Local-only policy for the R25519 server challenge
        # proof (draft 9.3); no wire signaling.  Ignored by the X25519
        # strategies (they never receive a server-response).
        self.require_server_proof = bool(require_server_proof)
        self._nc_state = {}   # (peer, nonce) -> next nc (starts at 1)

    def select_qop(self, challenge_qops, has_body):
        """qop = intersection(challenge qop list, {auth, auth-int}, local
        policy); default preference: auth-int when a body is present,
        else auth."""
        offered = set()
        if isinstance(challenge_qops, (list, tuple)):
            offered = set(challenge_qops)
        elif isinstance(challenge_qops, str):
            offered = set(x.strip() for x in challenge_qops.split(','))
        allowed = set(self.qop_policy) & {'auth', 'auth-int'}
        common = offered & allowed
        if not common:
            raise AuthFlowError('challenge offers no permitted qop')
        if 'auth-int' in common and has_body:
            return 'auth-int'
        if 'auth' in common:
            return 'auth'
        return sorted(common)[0]

    def handle_challenge(self, challenge, peer, realm, method,
                          request_uri, body_octets = b'', nc = None,
                          client_challenge = None, server_response = None,
                          qop_list = None, qop_override = None):
        """Build the Authorization parameter dict for a received
        sip25519 challenge (SipWWWAuthenticate, parsed).

        nc: the nc value to use; None -> the UAC's per-(peer, nonce)
        counter (first response nc=1, each retry increments it).  The
        response is recomputed for every nc (the nc binds into the
        transcript).

        (E4, draft 9.1/9.3, R25519 only): optional inputs --
        ``client_challenge``: the LOCALLY REMEMBERED prechallenge bytes
        the UAC generated and sent (NEVER a value read from the wire);
        ``server_response``: the wire (unpadded b64url) server proof
        from the challenge, if present; ``qop_list``: the raw challenge
        qop list string.  These are forwarded to the strategy's
        response_gen, which verifies the server proof BEFORE any client
        secret operation and enforces the local require_server_proof
        policy.  The X25519 strategies ignore these inputs.

        Order: structural validation -> server-key TRUST CHECK (before
        any secret operation) -> realm binding -> qop selection ->
        strategy response_gen (first secret operation: X25519 Z).
        """
        if not isinstance(peer, str) or not peer:
            raise AuthFlowError('peer must be a non-empty string')
        strategy_algo = challenge.algorithm
        # 1. Structural (no secret material used).
        server_pubkey = validate_challenge_ext(challenge, self.registry)
        strategy = self.registry.get(strategy_algo)
        if strategy is None or strategy.status != STATUS_IMPLEMENTED:
            raise AuthFlowError('challenge algorithm not implemented '
                                'locally')
        # 2. Trust BEFORE any secret operation (draft 4.1 MUST).
        if not self.pins.verify(peer, server_pubkey):
            raise DowngradeAbortError(
                'challenge server-pubkey is not pinned for peer %r' % (peer,))
        # 3. Realm binding.
        if challenge.realm != realm:
            raise AuthFlowError('challenge realm does not match expected '
                                'realm')
        # 4. qop selection.  qop_override (the late-offer extension,
        # draft section 13): the caller forces qop=auth-int so the
        # EXACTLY-EMPTY INVITE body is integrity-bound (eligibility).
        # The forced qop must be one the challenge offers; otherwise
        # fail closed (no silent downgrade to a non-eligible qop).
        if qop_override is not None:
            if qop_override != 'auth-int':
                raise AuthFlowError('qop_override must be auth-int')
            offered = set()
            cq = challenge.qop
            if isinstance(cq, (list, tuple)):
                offered = set(cq)
            elif isinstance(cq, str):
                offered = set(x.strip() for x in cq.split(','))
            if qop_override not in offered:
                raise AuthFlowError(
                    'challenge does not offer the required qop=%s'
                    % qop_override)
            qop = qop_override
        else:
            qop = self.select_qop(challenge.qop, bool(body_octets))
        # 5. nc: explicit or from the per-nonce counter.
        nonce = challenge.nonce
        if not isinstance(nonce, str) or not nonce:
            raise AuthFlowError('challenge has no nonce')
        if nc is None:
            nc_int = self._nc_state.get((peer, nonce), 1)
            self._nc_state[(peer, nonce)] = nc_int + 1
            if len(self._nc_state) > 4096:
                self._nc_state.clear()
                self._nc_state[(peer, nonce)] = nc_int + 1
            nc = '%08x' % nc_int
        elif not isinstance(nc, str) or len(nc) != 8 \
                or not all(c in '0123456789abcdef' for c in nc):
            raise AuthFlowError('nc must be eight lowercase hex digits')
        # 6. Crypto via the strategy (first secret operation is inside
        #    response_gen: compute_z with the pinned server key).
        challenge_dict = {
            'realm': realm,
            'nonce': nonce,
            'algorithm': strategy_algo,
            'server_pubkey': server_pubkey,
            'username': self.username,
            'cnonce': None,   # fresh cnonce per response (strategy)
        }
        # (E4): forward the server-proof inputs to the strategy.
        # The server-response is verified (when present) BEFORE any
        # client secret operation inside response_gen; the remembered
        # client-challenge is the ONLY binding input (an echoed value is
        # never used).  require_server_proof is local policy.
        if server_response is not None:
            challenge_dict['server_response'] = server_response
        if client_challenge is not None:
            challenge_dict['client_challenge'] = bytes(client_challenge)
        if qop_list is not None:
            challenge_dict['qop_list'] = qop_list
        challenge_dict['require_server_proof'] = self.require_server_proof
        params = strategy.response_gen(challenge_dict, self.client_secret,
                                       method, request_uri, qop,
                                       bytes(body_octets), nc=nc)
        params['peer'] = peer
        return params

    def build_authorization_header(self, challenge, peer, realm, method,
                                    request_uri, body_octets = b'', nc = None,
                                    client_challenge = None,
                                    server_response = None,
                                    qop_list = None, qop_override = None):
        """As above, returning an SipAuthorization header object
        (additive client-pubkey extension parameter included).  When the
        UAC has no username, the username parameter is omitted entirely
        (draft 6: absent username == zero-length; the wire form must not
        carry a spurious token)."""
        from sippy.SipAuthorization import SipAuthorization
        params = self.handle_challenge(challenge, peer, realm, method,
                                        request_uri, body_octets, nc=nc,
                                        client_challenge = client_challenge,
                                        server_response = server_response,
                                        qop_list = qop_list,
                                        qop_override = qop_override)
        if params.get('username'):
            header = SipAuthorization(
                username=params['username'], uri=request_uri,
                realm=realm, nonce=params['nonce'],
                response=params['response'])
            # The constructor does not carry qop/nc/cnonce/algorithm;
            # set them explicitly so __str__ emits the full parameter set.
            header.algorithm = params['algorithm']
            header.qop = params['qop']
            header.nc = params['nc']
            header.cnonce = params['cnonce']
            header.otherparams.append(('client-pubkey',
                                       b64url_encode_canonical(
                                           params['client_pubkey'])))
            return header
        # Absent username: the __str__ unconditionally interpolates
        # username="%s" (emitting username="None"), so build the wire
        # string explicitly WITHOUT the username parameter and return the
        # header in its (parsed=False, body=wire) form.
        wire = ('Digest realm="%s",nonce="%s",uri="%s",response="%s",'
                'algorithm=%s,qop=%s,nc=%s,cnonce="%s",client-pubkey=%s') % (
                    realm, params['nonce'], request_uri, params['response'],
                    params['algorithm'], params['qop'], params['nc'],
                    params['cnonce'],
                    b64url_encode_canonical(params['client_pubkey']))
        return SipAuthorization(wire)


# ---------------------------------------------------------------------------
# UAC adapter: the narrow credential + peer-pin wrapper used by
# UA.py / SipRegistrationAgent
# ---------------------------------------------------------------------------
class Sip25519UACAdapter(object):
    """UAC-side credential wrapper.

    Wraps a :class:`Sip25519UAC` with a fixed ``peer`` (the identity used
    for the peer-pin lookup) and exposes a narrow ``build()`` entry point
    for UA.py / SipRegistrationAgent.  The server-pubkey TRUST CHECK runs
    inside ``Sip25519UAC.handle_challenge`` BEFORE any secret operation
    (draft 4.1 MUST); an untrusted challenge key raises
    :class:`DowngradeAbortError` and the caller must ABORT (no classic
    Digest fallback when the route requires sip25519).

    ``client_secret`` is the long-term client private key (32 octets;
    X25519 for the X25519 strategies, canonical nonzero Ristretto scalar
    for R25519); it is held only in this object and never logged.

    (E4, draft 9.1): for R25519 the adapter also generates and
    REMEMBERS the prechallenge client-challenge bytes, bound to a
    transaction key supplied by the caller (UA call leg / registration
    attempt).  The bytes are never read back from the wire; a challenge
    that carries client-challenge (an echo) is ignored -- verification
    always uses the locally remembered value.
    """

    # The R25519 token (plain string: no eddsa import at module load).
    ALGO_R25519 = 'R25519-SCHNORR-SHA256'
    ALGO_HKDF = 'X25519-HKDF-SHA256'
    ALGO_HMAC = 'X25519-HMAC-SHA256'
    # The two X25519 schemes (late-offer key material derives from the
    # INVITE shared secret Z; R25519 signs with the client scalar).
    _X25519_ALGOS = (ALGO_HKDF, ALGO_HMAC)
    # Draft 4.3: >= 128 bits of client randomness; local bound <= 64 B.
    CC_LEN = 32

    def __init__(self, registry, pins, client_secret, peer, username = None,
                 qop_policy = None, require_server_proof = False):
        if not isinstance(peer, str) or not peer:
            raise AuthFlowError('peer must be a non-empty string')
        self.registry = registry
        self.pins = pins
        self.peer = peer
        self.username = username if (isinstance(username, str) and username) \
            else None
        self.qop_policy = qop_policy
        self.require_server_proof = bool(require_server_proof)
        # Held only here (and in the wrapped uac); never logged.  Used
        # by the late-offer key-material helpers below.
        self.client_secret = bytes(client_secret)
        self.uac = Sip25519UAC(registry, pins, client_secret,
                               username = username, qop_policy = qop_policy,
                               require_server_proof = require_server_proof)
        # (E4): transaction key -> remembered client-challenge
        # bytes.  Per adapter instance (one per call leg / registration
        # agent): no cross-leg/peer sharing, no stale values (cleared on
        # terminal / CANCEL / disconnect).
        self._remembered_cc = {}

    def is_r25519(self):
        """True when this adapter answers R25519-SCHNORR-SHA256 (the E4
        prechallenge flow applies; the config rejects R+X combinations,
        so the registry is single-form)."""
        strat = self.registry.get(self.ALGO_R25519)
        return strat is not None and \
            strat.status == STATUS_IMPLEMENTED

    def prechallenge_header(self, method, request_uri):
        """(E4, draft 9.1): build the initial prechallenge
        Authorization carrying ONLY ``algorithm`` + ``client-challenge``
        (no realm/uri/username/nonce/response/qop).  The fresh client-
        challenge is 32 random bytes (>= 128 bits, <= 64 B) unpadded
        base64url.  Returns (SipAuthorization wire header, challenge
        bytes); the bytes are the LOCALLY REMEMBERED value the server
        proof will later be verified against.  The caller must
        remember_challenge() them under the transaction key of the
        request that carries this header.

        Raises AuthFlowError when this adapter is not R25519 (callers
        must not attach a prechallenge to an X25519 route).
        """
        if not self.is_r25519():
            raise AuthFlowError(
                'prechallenge is only defined for %s' % self.ALGO_R25519)
        from sippy.SipAuthorization import SipAuthorization
        cc = secrets.token_bytes(self.CC_LEN)
        wire = ('Digest algorithm=%s,client-challenge="%s"') % (
            self.ALGO_R25519, b64url_encode_canonical(cc))
        return SipAuthorization(wire), cc

    def remember_challenge(self, key, client_challenge):
        """Bind the remembered client-challenge bytes to a transaction
        key (call-leg cseq / registration attempt cseq).  Retransmissions
        reuse the same key: no random regeneration."""
        if key is None or key == '':
            raise AuthFlowError('remember_challenge: key required')
        if not isinstance(client_challenge, (bytes, bytearray)):
            raise AuthFlowError('remember_challenge: bytes required')
        self._remembered_cc[key] = bytes(client_challenge)

    def get_challenge(self, key):
        """The remembered client-challenge bytes for a transaction key,
        or None (the caller must NOT fall back to a wire-echoed value)."""
        return self._remembered_cc.get(key)

    def clear_challenge(self, key):
        self._remembered_cc.pop(key, None)

    def clear_challenges(self):
        """Terminal / CANCEL / disconnect cleanup: drop all remembered
        challenges (no stale cross-leg/peer state)."""
        self._remembered_cc.clear()

    def is_sip25519(self, challenge):
        """True when the challenge advertises a sip25519 algorithm this
        adapter can answer (present in the local registry and
        implemented)."""
        algo = challenge.algorithm
        if algo is None:
            return False
        strategy = self.registry.get(algo)
        return strategy is not None and \
            strategy.status == STATUS_IMPLEMENTED

    def build(self, challenge, method, request_uri, body_octets = b'',
              nc = None, client_challenge = None, server_response = None,
              qop_list = None, qop_override = None):
        """Build the Authorization header for a received challenge.

        ``body_octets`` MUST be the exact encoded body bytes that will be
        transmitted (finalized once, byte-count Content-Length).  Raises
        :class:`DowngradeAbortError` on an untrusted server key (no secret
        operation performed) or :class:`AuthFlowError` on any other
        structural problem.

        (E4): ``client_challenge`` (the LOCALLY REMEMBERED
        prechallenge bytes for the request that was challenged),
        ``server_response`` (the wire proof from this challenge, if
        present) and ``qop_list`` (the raw challenge qop list string)
        feed the strategy's server-proof verification, which runs BEFORE
        any client secret operation; the local require_server_proof
        policy is enforced by the UAC.
        """
        realm = challenge.realm
        return self.uac.build_authorization_header(
            challenge, self.peer, realm, method, request_uri, body_octets,
            nc = nc, client_challenge = client_challenge,
            server_response = server_response, qop_list = qop_list,
            qop_override = qop_override)

    # ------------------------------------------------------------------
    # Late-offer (draft section 13) client-side key material.  The
    # shared proof core (sip25519_km.late_offer) takes explicit key
    # material; these methods derive it from the client secret WITHOUT
    # exposing the secret.  X25519 schemes anchor on the INVITE shared
    # secret Z (recomputed from the PINNED server public key); R25519
    # signs with the client scalar and verifies against the pinned
    # server public key carried in the context.
    # ------------------------------------------------------------------

    def late_offer_verify_offer(self, ctx, offer_octets, proof_wire):
        """Verify a 2xx offer-proof for the given late-offer context
        (sip25519_km.late_offer.InviteContext).  Returns
        (VALID|MISSING|INVALID, reason)."""
        from sip25519_km import late_offer as _km
        from sip25519_km import x25519_algs as _x
        if ctx.algorithm in self._X25519_ALGOS:
            z = _x.compute_z(self.client_secret, ctx.server_pubkey)
            return _km.verify_offer_proof_x25519(
                ctx.algorithm, ctx, offer_octets, proof_wire, z)
        return _km.verify_offer_proof_r25519(ctx, offer_octets, proof_wire)

    def late_offer_answer_proof(self, ctx, offer_octets, offer_proof_wire,
                                answer_octets):
        """Compute the dialog-ACK answer-proof (unpadded base64url)."""
        from sip25519_km import late_offer as _km
        from sip25519_km import x25519_algs as _x
        if ctx.algorithm in self._X25519_ALGOS:
            z = _x.compute_z(self.client_secret, ctx.server_pubkey)
            return _km.compute_answer_proof_x25519(
                ctx.algorithm, ctx, offer_octets, offer_proof_wire,
                answer_octets, z)
        return _km.compute_answer_proof_r25519(
            ctx, offer_octets, offer_proof_wire, answer_octets,
            self.client_secret)


# ---------------------------------------------------------------------------
# Per-leg/cycle R25519 E4 state machine (draft 9.1/9.3).
#
# The remembered client-challenge is keyed per LEG (shared by the initial
# prechallenge across auth scopes) and is regenerated per scope ONLY on a
# bounded fresh-E4 recovery round-trip.  A challenge to a request that
# carried a full R auth for a scope is a RECHALLENGE -- never misclassified
# as a "bare request" discovery fallback.  When a request must satisfy both
# the proxy and the server, BOTH credentials are carried and the surviving
# (already-authenticated) credential is REGENERATED with an incremented nc
# (the accepted UAS replay key excludes cnonce and uses a monotonic
# high-water nc, so verbatim reuse is rejected).
# ---------------------------------------------------------------------------

# Finite bound for a full E4 leg: 1 initial prechallenge + proxy full-auth
# + server challenge + server full-auth (+1 bounded fresh-E4 recovery).
# Deliberately larger than the old 3 (which could not complete a proxy+
# server flow); the proof gate is NOT relaxed and the bound is explicit.
R25519_MAX_TX = 6


def _r25519_nc_hex(n):
    return '%08x' % n


def r25519_e4_new_state():
    """A fresh per-leg/cycle E4 state dict (see the module docstring above
    for the shape)."""
    return {
        'tx': 0,
        'prech_sent': False,
        'leg_cc': None,
        'scopes': {'proxy': None, 'server': None},
    }


def r25519_prechallenge_header(client_challenge, hname='authorization'):
    """Build an R25519 prechallenge auth header carrying ONLY
    ``algorithm`` + ``client-challenge`` from a REMEMBERED client-challenge
    (no fresh randomness; no client-secret operation).

    ``hname`` selects the header type: 'authorization' -> SipAuthorization,
    'proxy-authorization' -> SipProxyAuthorization.  The header is built
    DIRECTLY from the clean wire (parsed=False, body=wire) so it serializes
    exactly as the prechallenge.  Callers must NOT cself-wrap it (a
    ``SipProxyAuthorization(cself=hdr)`` would set parsed=True and emit
    ``nonce="None",response="None"`` garbage for a prechallenge).

    Used to RE-ATTACH the leg's client-challenge on a request so that a
    downstream challenger (e.g. the server after the proxy 407) can bind
    its proof to the same client-challenge.  Stateless-server compatible:
    the challenger reads the client-challenge from the request itself.
    """
    if not isinstance(client_challenge, (bytes, bytearray)) \
            or not client_challenge:
        raise AuthFlowError(
            'prechallenge re-attach requires a remembered client-challenge')
    cc = bytes(client_challenge)
    algo = 'R25519-SCHNORR-SHA256'
    cc_wire = b64url_encode_canonical(cc)
    wire = ('Digest algorithm=%s,client-challenge="%s"') % (algo, cc_wire)
    if hname == 'proxy-authorization':
        from sippy.SipProxyAuthorization import SipProxyAuthorization
        return SipProxyAuthorization(wire)
    from sippy.SipAuthorization import SipAuthorization
    return SipAuthorization(wire)


def r25519_e4_challenge_action(state, adapter, challenge, hname,
                                method, request_uri, body_octets,
                                qop_override = None):
    """Decide the UAC action for an R25519 401/407 challenge
    on an E4 leg and compute the auth headers to attach to the next
    request.

    ``state`` (mutated) is the per-leg/cycle state dict.  Returns one of:
      ('send', [(hname, auth), ...])   -- attach these auth headers and
          send the request.
      ('prechallenge', hname)          -- send a bounded fresh-E4
          prechallenge round-trip for hname (no client secret ops until a
          fresh bound proof is verified).
      ('abort', reason)                -- abort (no client secret ops, no
          classic fallback, no further retry).

    ``qop_override`` (late offer, draft section 13): when set ('auth-int'),
    the RE-CHALLENGED scope's credential forces qop=auth-int so the
    exactly-empty INVITE body is integrity-bound (eligibility); the forced
    qop must be offered by the challenge or the action aborts (no silent
    downgrade).  Surviving scopes keep their original qop.
    """
    from sippy.Security.Sip25519.digest_ext import get_ext_params
    key = 'proxy' if hname == 'proxy-authorization' else 'server'
    if state['tx'] >= R25519_MAX_TX:
        return ('abort', 'r25519 transaction bound exhausted')
    try:
        op = get_ext_params(challenge)
    except Exception:
        return ('abort', 'malformed r25519 challenge extensions')
    server_response = op.get('server-response')
    qop_list = ','.join(challenge.qop) \
        if challenge.qop else None

    scope = state['scopes'].get(key)
    if scope is None:
        scope = {'cc': state['leg_cc'], 'challenge': challenge,
                 'server_response': server_response, 'qop_list': qop_list,
                 'last_nc': 0, 'auth_sent': False, 'recovery': False}
        state['scopes'][key] = scope
    was_auth_sent = scope['auth_sent']
    # A rechallenge re-using the SAME nonce must carry a strictly
    # increasing nc; a fresh nonce resets nc to 1.
    same_nonce = (was_auth_sent and challenge.nonce is not None
                  and scope['challenge'] is not None
                  and challenge.nonce == scope['challenge'].nonce)
    nc = scope['last_nc'] + 1 if (was_auth_sent and same_nonce) else 1

    if server_response is not None:
        # A proof is present: ALWAYS verify it against the scope's
        # remembered client-challenge BEFORE any client secret operation.
        try:
            auth = adapter.build(
                challenge, method, request_uri, body_octets,
                nc=_r25519_nc_hex(nc),
                client_challenge=scope['cc'],
                server_response=server_response, qop_list=qop_list,
                qop_override=qop_override)
        except Exception:
            return ('abort', 'r25519 proof rejected / untrusted pin')
        scope.update(challenge=challenge, server_response=server_response,
                     qop_list=qop_list, last_nc=nc, auth_sent=True)
    else:
        # No proof on the challenge.
        if adapter.require_server_proof:
            if was_auth_sent and not scope['recovery']:
                # Bounded fresh-E4 recovery: one extra prechallenge
                # round-trip for this scope (no client secret ops until a
                # fresh bound proof is verified); at most one per scope.
                scope['recovery'] = True
                return ('prechallenge', hname)
            return ('abort', 'r25519 challenge missing required proof')
        # require_server_proof False: the proof is optional; build the
        # fresh credential for the (new) nonce without a proof.
        try:
            auth = adapter.build(
                challenge, method, request_uri, body_octets,
                nc=_r25519_nc_hex(nc),
                client_challenge=scope['cc'],
                server_response=None, qop_list=qop_list,
                qop_override=qop_override)
        except Exception:
            return ('abort', 'r25519 credential build failed')
        scope.update(challenge=challenge, server_response=None,
                     qop_list=qop_list, last_nc=nc, auth_sent=True)

    # Re-present every OTHER already-authenticated scope with an
    # incremented nc (the accepted UAS replay key excludes cnonce, so the
    # same nonce must carry a strictly increasing nc; the re-challenged
    # scope above is already fresh).
    headers = [(hname, auth)]
    for okey in ('proxy', 'server'):
        if okey == key:
            continue
        oname = ('proxy-authorization' if okey == 'proxy'
                 else 'authorization')
        oscope = state['scopes'].get(okey)
        if oscope is None or not oscope['auth_sent']:
            # Pending scope (not yet challenged / not yet authenticated).
            # Re-attach the remembered prechallenge (client-challenge) so
            # that challenger can bind its proof to the same
            # client-challenge (stateless-server compatible; no client
            # secret operation) -- but ONLY when the challenged scope is
            # the proxy, i.e. the request is being forwarded to a
            # downstream server.  When the challenged scope is the server
            # (the final authenticator), there is no downstream
            # challenger, so a stray prechallenge for the never-challenged
            # proxy scope is NOT attached (a strict server may reject an
            # unexpected Proxy-Authorization).  No remembered
            # client-challenge means we cannot bind a proof: fail closed
            # (no secret operation).
            if key != 'proxy':
                continue
            if state['leg_cc'] is None:
                return ('abort',
                        'r25519 pending scope but no remembered '
                        'client-challenge')
            headers.append((oname,
                            r25519_prechallenge_header(
                                state['leg_cc'], oname)))
            continue
        # Surviving already-authenticated scope: rebuild with nc++.
        try:
            oauth = adapter.build(
                oscope['challenge'], method, request_uri, body_octets,
                nc=_r25519_nc_hex(oscope['last_nc'] + 1),
                client_challenge=oscope['cc'],
                server_response=oscope['server_response'],
                qop_list=oscope['qop_list'])
        except Exception:
            return ('abort', 'r25519 surviving credential rebuild failed')
        oscope['last_nc'] += 1
        headers.append((oname, oauth))
    return ('send', headers)
