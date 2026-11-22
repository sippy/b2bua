#
# Scoped public-key trust and credential plumbing (draft sections 4.1,
# 4.2, 6, 15).
#
# Public trust (UAS side): per realm, a set of trusted (identity, pubkey)
# entries.  Lookup semantics (draft 4.2/6 MUSTs):
#   - username PRESENT  -> the presented client-pubkey must be exactly
#     trusted for (realm, username); the username is only a hint, the key
#     check is authoritative.
#   - username ABSENT   -> the peer is identified by (realm, client-pubkey);
#     the identity comes from local policy (the trust entry).
# Trust is realm-scoped: a key trusted in realm A is never valid in realm B.
#
# Server peer pins (UAC side): per realm/peer (route or outbound proxy),
# the pinned server public key(s); a challenge's server-pubkey must match a
# pin for the challenged realm/peer (draft 4.1 MUST).
#
# Keyfile format (public trust file, one entry per line; leading '#' and
# blank lines ignored):
#   keyid=<64 hex> algo=<token> pubkey=<b64url 32 octets> identity=<token>
# keyid MUST equal SHA-256(pubkey bytes) in lowercase hex; algo MUST be a
# registered sip25519 token; duplicates within a file are rejected.
#
# PrivateCredential stores references only, not key material. Its activate()
# method deliberately fails; runtime credentials use the protocol adapters.
#
# Secret safety (draft 15): no key material appears in repr/str of any
# object here, and TrustError messages contain only realm/identity/reason,
# never key bytes or values.
#

import hashlib
import re

from sippy.Security.Sip25519.digest_ext import (
    DigestExtError, b64url_decode_canonical, b64url_encode_canonical, PUBKEY_LEN)
from sippy.Security.Sip25519.registry import is_registered

class TrustError(Exception):
    pass

_KEYID_RE = re.compile(r'^[0-9a-f]{64}$')
_IDENTITY_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._@:-]*$')

def keyid_of(pubkey):
    """keyid = SHA-256(pubkey bytes), lowercase hex."""
    if not isinstance(pubkey, (bytes, bytearray)) or len(pubkey) != PUBKEY_LEN:
        raise TrustError('public key must be exactly 32 octets')
    return hashlib.sha256(bytes(pubkey)).hexdigest()

class TrustEntry(object):
    """One trusted (identity, pubkey) binding for a realm.

    identity is None when the entry represents an identity-less (username
    absent) account bound to the key alone.
    """

    def __init__(self, realm, identity, pubkey, algo = None):
        if not isinstance(realm, str) or len(realm) == 0:
            raise TrustError('realm must be a non-empty string')
        if identity is not None and not _IDENTITY_RE.match(identity):
            raise TrustError('invalid identity token')
        if not isinstance(pubkey, (bytes, bytearray)) or len(pubkey) != PUBKEY_LEN:
            raise TrustError('public key must be exactly 32 octets')
        if algo is not None and not is_registered(algo):
            raise TrustError('unregistered algorithm token in trust entry')
        self.realm = realm
        self.identity = identity
        self.pubkey = bytes(pubkey)
        self.keyid = keyid_of(self.pubkey)
        self.algo = algo

    def __repr__(self):
        # Secret-safe: keyid only, never the key bytes.
        return 'TrustEntry(realm=%r, identity=%r, keyid=%s)' % (
            self.realm, self.identity, self.keyid)

class PublicTrustStore(object):
    """UAS-side scoped trust.  All operations are realm-scoped."""

    def __init__(self):
        self._by_identity = {}   # (realm, identity) -> [TrustEntry]
        self._by_key = {}        # (realm, keyid)   -> [TrustEntry]

    def __len__(self):
        """Total number of trust entries (config hardening: an
        empty trust store in local mode is rejected on load)."""
        return sum(len(v) for v in self._by_key.values())

    def add(self, entry):
        if not isinstance(entry, TrustEntry):
            raise TrustError('add() takes a TrustEntry')
        self._by_identity.setdefault((entry.realm, entry.identity), []).append(entry)
        self._by_key.setdefault((entry.realm, entry.keyid), []).append(entry)
        return entry

    def verify_username(self, realm, username, pubkey):
        """username present: presented key must be trusted for exactly
        (realm, username).  Returns True/False (no exception on mismatch)."""
        if not isinstance(username, str) or len(username) == 0:
            return False
        if not isinstance(pubkey, (bytes, bytearray)):
            return False
        kid = keyid_of(pubkey)
        for e in self._by_identity.get((realm, username), ()):
            if e.keyid == kid:
                return True
        return False

    def lookup_identity(self, realm, pubkey):
        """username absent: identify the peer by (realm, client-pubkey).
        Returns the identity string, or None when the key is unknown in the
        realm OR is known but bound to an identity-less account.  Raises
        TrustError if the key maps to multiple identities (ambiguous local
        policy)."""
        if not isinstance(pubkey, (bytes, bytearray)):
            return None
        kid = keyid_of(pubkey)
        entries = self._by_key.get((realm, kid), ())
        if len(entries) == 0:
            return None
        identities = sorted(set(e.identity for e in entries if e.identity is not None))
        if len(identities) > 1:
            raise TrustError('public key is ambiguous in realm %r' % realm)
        return identities[0] if identities else None

    def is_known_key(self, realm, pubkey):
        """True iff the key is trusted in this realm, whether or not it is
        bound to a named identity (draft 6: username absent -> peer
        identified by client-pubkey and realm)."""
        if not isinstance(pubkey, (bytes, bytearray)):
            return False
        return len(self._by_key.get((realm, keyid_of(pubkey)), ())) > 0

    def remove_key(self, realm, pubkey):
        """Revoke a client key in a realm; cached ACCEPTs must be rechecked.
        Returns True when an
        entry was removed."""
        if not isinstance(pubkey, (bytes, bytearray)):
            return False
        kid = keyid_of(pubkey)
        removed = False
        entries = self._by_key.get((realm, kid))
        if entries:
            for e in list(entries):
                entries.remove(e)
                removed = True
            if len(entries) == 0:
                del self._by_key[(realm, kid)]
        for ident, lst in list(self._by_identity.items()):
            if ident[0] != realm:
                continue
            for e in list(lst):
                if e.keyid == kid:
                    lst.remove(e)
                    removed = True
            if len(lst) == 0:
                del self._by_identity[ident]
        return removed

    def verify(self, realm, username, pubkey):
        """Unified trust check (draft 4.2/6): username present -> exact
        (realm, username) key match; username absent -> the key is known in
        the realm (named identity or identity-less account).  Returns
        True/False."""
        if not isinstance(pubkey, (bytes, bytearray)):
            return False
        if username is not None and len(username) > 0:
            return self.verify_username(realm, username, pubkey)
        return self.is_known_key(realm, pubkey)

    def identities_for(self, realm, username):
        """All identity bindings for (realm, username) (rotation windows may
        hold several keys).  Returns list of keyid strings."""
        return sorted(e.keyid for e in self._by_identity.get((realm, username), ()))

class PeerPins(object):
    """UAC-side server peer pins: which server-pubkey values are trusted for
    a challenged realm / peer / route / outbound proxy (draft 4.1 MUST)."""

    def __init__(self):
        self._pins = {}   # peer name -> [pubkey bytes]

    def add_pin(self, peer, pubkey):
        if not isinstance(peer, str) or len(peer) == 0:
            raise TrustError('peer must be a non-empty string')
        if not isinstance(pubkey, (bytes, bytearray)) or len(pubkey) != PUBKEY_LEN:
            raise TrustError('public key must be exactly 32 octets')
        self._pins.setdefault(peer, [])
        if bytes(pubkey) not in self._pins[peer]:
            self._pins[peer].append(bytes(pubkey))
        return pubkey

    def verify(self, peer, pubkey):
        """True iff pubkey is pinned for exactly this peer (no cross-peer
        fallback)."""
        if not isinstance(pubkey, (bytes, bytearray)):
            return False
        return bytes(pubkey) in self._pins.get(peer, ())

    def peers(self):
        return tuple(self._pins.keys())

    def __repr__(self):
        # Secret-safe: peer names + keyids only.
        return 'PeerPins(%r)' % dict(
            (p, [keyid_of(k) for k in ks]) for p, ks in sorted(self._pins.items()))

class CredentialActivationError(Exception):
    """PrivateCredentialRef does not support activation."""

class PrivateCredentialRef(object):
    """Reference to a private credential (file path or provider name).

    Holds references only, never key material. activate() deliberately fails;
    runtime credentials are loaded and validated by protocol adapters.
    """

    def __init__(self, ref, realm = None, algo = None):
        if not isinstance(ref, str) or len(ref) == 0:
            raise TrustError('credential reference must be a non-empty string')
        self.ref = ref
        self.realm = realm
        self.algo = algo
        self.active = False

    def activate(self):
        raise CredentialActivationError(
            'private credential activation requires eddsa/Ristretto crypto; '
            'deferred to a later milestone (step 1 is foundations only)')

    def __repr__(self):
        # The reference is a configuration identifier, not secret material.
        return 'PrivateCredentialRef(%r, realm=%r, algo=%r, active=%r)' % (
            self.ref, self.realm, self.algo, self.active)

def parse_keyfile(text, realm, require_identity = True):
    """Parse the public trust keyfile format for one realm.

    Returns a PublicTrustStore containing the realm's entries.  Raises
    TrustError on malformed lines, keyid/pubkey mismatch, unregistered algo,
    or duplicates.  Error messages are secret-safe (line numbers + reasons).
    """
    store = PublicTrustStore()
    seen = set()
    keyid_identity = {}   # Keyid -> first named identity (a key
                          # bound to two DIFFERENT identities in one file
                          # is a conflicting duplicate -- reject on load)
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if len(line) == 0 or line.startswith('#'):
            continue
        entry = {}
        for part in line.split():
            if '=' not in part:
                raise TrustError('keyfile line %d: malformed entry (no "=")' % lineno)
            k, v = part.split('=', 1)
            if k in entry:
                raise TrustError('keyfile line %d: duplicate field %s' % (lineno, k))
            entry[k] = v
        required = ('keyid', 'algo', 'pubkey')
        for r in required:
            if r not in entry:
                raise TrustError('keyfile line %d: missing field %s' % (lineno, r))
        if 'identity' not in entry:
            if require_identity:
                raise TrustError('keyfile line %d: missing field identity' % lineno)
            entry['identity'] = None
        if set(entry.keys()) - set(required) - {'identity'}:
            raise TrustError('keyfile line %d: unknown field' % lineno)
        keyid = entry['keyid']
        if not _KEYID_RE.match(keyid):
            raise TrustError('keyfile line %d: bad keyid format' % lineno)
        if not is_registered(entry['algo']):
            raise TrustError('keyfile line %d: unregistered algorithm %r' % (
                lineno, entry['algo']))
        try:
            pubkey = b64url_decode_canonical(entry['pubkey'])
        except DigestExtError:
            raise TrustError('keyfile line %d: bad pubkey encoding' % lineno)
        if len(pubkey) != PUBKEY_LEN:
            raise TrustError('keyfile line %d: pubkey must be 32 octets' % lineno)
        if keyid_of(pubkey) != keyid:
            raise TrustError('keyfile line %d: keyid does not match pubkey' % lineno)
        identity = entry['identity']
        if identity is not None and not _IDENTITY_RE.match(identity):
            raise TrustError('keyfile line %d: bad identity token' % lineno)
        # a keyid with conflicting named
        # identities is a duplicate keyid -- reject (error is
        # secret-free: line + reason only, never the key bytes).
        if identity is not None:
            prev = keyid_identity.get(keyid)
            if prev is not None and prev != identity:
                raise TrustError('keyfile line %d: keyid is bound to '
                                 'conflicting identities' % lineno)
            keyid_identity[keyid] = identity
        marker = (identity, keyid)
        if marker in seen:
            raise TrustError('keyfile line %d: duplicate entry' % lineno)
        seen.add(marker)
        store.add(TrustEntry(realm, identity, pubkey, entry['algo']))
    return store
