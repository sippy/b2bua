#
# Authenticated HMAC-SHA256 sip25519 nonce codec and bounded live-nonce
# table.
#
# Nonce lifecycle and binding:
#   - Dedicated stdlib HMAC-SHA256 codec, NO encryption: an authenticated
#     canonical payload carrying version, issued-time, a random 128-bit
#     nonce ID, the algorithm token, the full realm hash and the full
#     server-key hash.  The domain string and the version byte are part
#     of the MAC input (domain separation from classic nonces).
#   - Unauthenticated bindings are rejected before use; MAC comparison is
#     constant-time (hmac.compare_digest); parsing is bounded.
#   - The MAC key is generated at startup (or injected for tests); a
#     process restart therefore invalidates all outstanding nonces.
#   - Issued nonces are tracked in a bounded live-nonce table.  An
#     unknown or expired nonce ID is rejected even when its MAC is valid.
#   - Capacity pressure expires a whole nonce together with its peer
#     (replay) state via an eviction hook; deleting state can never make
#     a used nonce fresh again, because the evicted nonce is unknown and
#     therefore rejected before replay state is consulted.
#
# The classic SipNonce/AESCipher/HashOracle construction is NOT touched:
# this is an additive, explicitly versioned namespace (E11).
#
# Secret safety (draft 15): error messages and reprs never contain the
# MAC key, payload bytes or key material -- only structural reasons.
#

import hashlib
import hmac
import secrets
import time

from sippy.Security.Sip25519.digest_ext import (
    b64url_decode_canonical, b64url_encode_canonical, DigestExtError)


class NonceError(Exception):
    """Structural or authentication failure of a sip25519 nonce token.

    Messages are secret-safe (draft 15): reasons only, no payload bytes.
    """

# ---------------------------------------------------------------------------
# Canonical payload format (all integers big-endian):
#   version          1 octet   (== VERSION)
#   issued_at        8 octets  unix seconds
#   nonce_id        16 octets  random 128-bit nonce identifier
#   algo_len         1 octet   length of the algorithm token
#   algorithm        N octets  US-ASCII token (e.g. X25519-HKDF-SHA256)
#   realm_hash      32 octets  SHA-256 of the full realm string (UTF-8)
#   server_key_hash 32 octets  SHA-256 of the full server key bytes
# MAC = HMAC-SHA256(mac_key, DOMAIN || 0x00 || version || payload_rest...)
#       i.e. the MAC input is DOMAIN, 0x00 and the WHOLE payload
#       (version included).  Token = base64url(payload || MAC).
# ---------------------------------------------------------------------------
DOMAIN = b'sip25519-digest-nonce-v1'
VERSION = 1
NONCE_ID_LEN = 16
MAC_LEN = 32
HEADER_LEN = 1 + 8 + 16 + 1 + 32 + 32   # version+issued+id+algolen+hashes
MAX_TOKEN_LEN = 1024                     # bounded parsing
DEFAULT_TTL = 32                         # seconds


class NonceRecord(object):
    """Parsed, authenticated sip25519 nonce (MAC already verified)."""

    __slots__ = ('version', 'issued_at', 'nonce_id', 'algorithm',
                 'realm_hash', 'server_key_hash')

    def __init__(self, version, issued_at, nonce_id, algorithm,
                 realm_hash, server_key_hash):
        self.version = version
        self.issued_at = issued_at
        self.nonce_id = nonce_id
        self.algorithm = algorithm
        self.realm_hash = realm_hash
        self.server_key_hash = server_key_hash

    def __repr__(self):
        # Secret-safe: ids/hashes only (hashes of public values).
        return ('NonceRecord(version=%d, issued_at=%d, nonce_id=%s, '
                'algorithm=%r, realm_hash=%s, server_key_hash=%s)' % (
                    self.version, self.issued_at,
                    self.nonce_id.hex()[:8], self.algorithm,
                    self.realm_hash.hex()[:16],
                    self.server_key_hash.hex()[:16]))


class NonceCodec(object):
    """Authenticated HMAC-SHA256 nonce codec (no encryption).

    clock: callable returning current unix time in seconds (injectable for
    tests).  ttl: lifetime of an issued nonce in seconds.
    """

    def __init__(self, mac_key = None, clock = None, ttl = DEFAULT_TTL):
        if mac_key is None:
            mac_key = secrets.token_bytes(32)
        if not isinstance(mac_key, (bytes, bytearray)) or len(mac_key) < 16:
            raise NonceError('MAC key must be at least 16 octets')
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
            raise NonceError('ttl must be a positive integer number of seconds')
        self._mac_key = bytes(mac_key)
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self.ttl = ttl

    # -- issuance -----------------------------------------------------------
    def issue(self, algorithm, realm, server_key, nonce_id = None):
        """Mint a new authenticated nonce token for (algorithm, realm,
        server_key).  Returns (token_str, NonceRecord)."""
        if not isinstance(algorithm, str) or not algorithm or not algorithm.isascii():
            raise NonceError('algorithm must be a non-empty US-ASCII token')
        if len(algorithm) > 255:
            raise NonceError('algorithm token too long')
        if not isinstance(realm, str) or not realm:
            raise NonceError('realm must be a non-empty string')
        if not isinstance(server_key, (bytes, bytearray)) or len(server_key) == 0:
            raise NonceError('server key must be non-empty bytes')
        if nonce_id is None:
            nonce_id = secrets.token_bytes(NONCE_ID_LEN)
        if not isinstance(nonce_id, (bytes, bytearray)) or len(nonce_id) != NONCE_ID_LEN:
            raise NonceError('nonce_id must be exactly 16 octets')
        issued_at = self._clock()
        payload = bytes([VERSION]) \
            + issued_at.to_bytes(8, 'big') \
            + bytes(nonce_id) \
            + bytes([len(algorithm)]) \
            + algorithm.encode('ascii') \
            + hashlib.sha256(realm.encode('utf-8')).digest() \
            + hashlib.sha256(bytes(server_key)).digest()
        token = b64url_encode_canonical(
            payload + self._mac(payload))
        return (token, NonceRecord(VERSION, issued_at, bytes(nonce_id),
                                   algorithm,
                                   hashlib.sha256(realm.encode('utf-8')).digest(),
                                   hashlib.sha256(bytes(server_key)).digest()))

    # -- authentication / parsing -------------------------------------------
    def _mac(self, payload):
        return hmac.new(self._mac_key, DOMAIN + b'\x00' + payload,
                        hashlib.sha256).digest()

    def parse(self, token):
        """Authenticate and parse a nonce token.  Raises NonceError on any
        structural or MAC failure (secret-safe messages).  The MAC check is
        constant-time; a token with a valid MAC but unknown ID is still
        rejected later by the live table (unknown/expired)."""
        if not isinstance(token, str):
            raise NonceError('nonce token must be str')
        if len(token) == 0 or len(token) > MAX_TOKEN_LEN:
            raise NonceError('nonce token length out of bounds')
        try:
            raw = b64url_decode_canonical(token)
        except DigestExtError:
            raise NonceError('nonce token has invalid base64url encoding')
        if len(raw) < HEADER_LEN + MAC_LEN:
            raise NonceError('nonce payload too short')
        payload, mac = raw[:-MAC_LEN], raw[-MAC_LEN:]
        expected = self._mac(payload)
        if not hmac.compare_digest(expected, mac):
            raise NonceError('nonce MAC verification failed')
        version = payload[0]
        if version != VERSION:
            raise NonceError('unsupported nonce version')
        issued_at = int.from_bytes(payload[1:9], 'big')
        nonce_id = payload[9:9 + NONCE_ID_LEN]
        algo_len = payload[9 + NONCE_ID_LEN]
        off = 9 + NONCE_ID_LEN + 1
        if off + algo_len + 64 > len(payload):
            raise NonceError('nonce payload truncated')
        try:
            algorithm = payload[off:off + algo_len].decode('ascii')
        except UnicodeDecodeError:
            raise NonceError('nonce algorithm not US-ASCII')
        off += algo_len
        realm_hash = payload[off:off + 32]
        server_key_hash = payload[off + 32:off + 64]
        if off + 64 != len(payload):
            raise NonceError('nonce payload has trailing garbage')
        if not algorithm:
            raise NonceError('empty algorithm in nonce')
        return NonceRecord(version, issued_at, nonce_id, algorithm,
                           realm_hash, server_key_hash)

    def verify_binding(self, record, realm, server_key):
        """Constant-time check that the authenticated (realm, server-key)
        binding of an authenticated record matches the authenticator's
        current (realm, server_key)."""
        if not isinstance(record, NonceRecord):
            raise NonceError('verify_binding takes an authenticated record')
        expected_realm = hashlib.sha256(realm.encode('utf-8')).digest()
        expected_key = hashlib.sha256(bytes(server_key)).digest()
        ok_realm = hmac.compare_digest(record.realm_hash, expected_realm)
        ok_key = hmac.compare_digest(record.server_key_hash, expected_key)
        return bool(ok_realm and ok_key)

    def is_expired(self, record, now = None):
        if now is None:
            now = self._clock()
        return (now - record.issued_at) > self.ttl


class LiveNonceTable(object):
    """Bounded table of issued, still-live sip25519 nonces.

    Unknown or expired nonce IDs are rejected (lookup returns None).  On
    capacity pressure the oldest entry is evicted whole; the on_evict
    hook (typically replay-state purge) runs for every evicted nonce so
    that deleting state can never make a used nonce fresh again -- the
    evicted nonce is simply unknown and rejected at lookup.
    """

    def __init__(self, max_entries = 1024, clock = None, on_evict = None):
        if not isinstance(max_entries, int) or max_entries <= 0:
            raise NonceError('max_entries must be a positive integer')
        self._max = max_entries
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._on_evict = on_evict
        self._entries = {}   # nonce_id -> NonceRecord (insertion-ordered)

    def add(self, record):
        """Register an issued nonce.  Returns True when it was stored.
        On capacity pressure the oldest entries are evicted (with hook)
        until it fits; add therefore always succeeds unless the table
        is misused (duplicate id -> False)."""
        if not isinstance(record, NonceRecord):
            raise NonceError('add() takes a NonceRecord')
        if record.nonce_id in self._entries:
            return False
        while len(self._entries) >= self._max:
            self._evict_oldest()
        self._entries[record.nonce_id] = record
        return True

    def lookup(self, nonce_id):
        """The live record for nonce_id, or None (unknown OR evicted)."""
        return self._entries.get(nonce_id)

    def purge(self, nonce_id):
        """Remove a nonce (and trigger the eviction hook)."""
        rec = self._entries.pop(nonce_id, None)
        if rec is not None and self._on_evict is not None:
            self._on_evict(nonce_id)
        return rec is not None

    def purge_expired(self, codec):
        """Drop all expired nonces; returns count purged."""
        now = self._clock()
        dead = [nid for nid, rec in self._entries.items()
                if codec.is_expired(rec, now)]
        for nid in dead:
            self.purge(nid)
        return len(dead)

    def _evict_oldest(self):
        nid = next(iter(self._entries))
        self.purge(nid)

    def __len__(self):
        return len(self._entries)

    def __repr__(self):
        return 'LiveNonceTable(size=%d, max=%d)' % (len(self._entries),
                                                     self._max)
