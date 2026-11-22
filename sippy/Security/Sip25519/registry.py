#
# Independent auth-strategy registry for the sip25519 public-key Digest
# algorithms.
#
# Deliberately SEPARATE from the classic Digest hash registry
# (sippy.SipAuthorization._HASH_FUNC / IsDigestAlgSupported): classic
# algorithms keep their existing code path untouched.  Registering a token
# here does NOT make it usable: a strategy is usable only when its status is
# 'implemented'. The default registry contains unimplemented placeholders;
# protocol modules build explicit registries with executable strategies.
# Placeholder generation or verification raises StrategyNotImplemented.
#
# Strategy object shape:
#   {challenge_fields, response_gen, verify, nonce_version}
#   - challenge_fields: tuple of extension parameter names (US-ASCII) the
#     strategy advertises in its challenge (draft section 6 parameters).
#   - response_gen(...): UAC side; generate the Authorization response.
#   - verify(...): UAS side; verify an Authorization.
#   - nonce_version: integer nonce-format version for this scheme, or None
#     when the strategy does not define a nonce convention. None is
#     fail-closed: callers must not fabricate a nonce convention.
#
# Shared-registry mutation contract (precise, safe by construction):
#   - The process-wide default registry (the master) is FROZEN at the
#     structural level: register() on it raises, and no public API removes
#     entries.  Nothing makes attribute-level mutation impossible in Python
#     (private attrs exist); the contract is about the public interface.
#   - strategy_registry() returns an independent frozen SNAPSHOT: a new
#     registry instance holding its own copy of each default strategy
#     object (same class; subclass strategies are preserved, not flattened;
#     independent attribute namespace).  register() on a snapshot raises.
#     Snapshots are disjoint from the master and from each other: no
#     structural or attribute-level change made through one snapshot's
#     returned strategy objects is visible in the master, in other
#     snapshots, or in fresh strategy_registry() calls.  Strategy attributes
#     are to be treated as read-only; status is the authoritative usability
#     flag.
#   - Fresh AuthStrategyRegistry() instances are intentionally EXTENSIBLE:
#     callers register their own strategies there and
#     pass the registry explicitly.  They can be frozen with .freeze().
#     .copy() on a fresh registry yields the same per-entry-copy semantics.
#
# Algorithm tokens are exact (no aliases, draft section 15 SHOULD, treated
# as MUST here).  Matching is case-sensitive.
#

import copy as _copy

class StrategyNotImplemented(Exception):
    """The algorithm is registered but its protocol execution is not
    implemented by the strategy."""

class RegistryError(Exception):
    pass

# Draft section 15 tokens (exact, no aliases).
X25519_HKDF_SHA256 = 'X25519-HKDF-SHA256'
X25519_HMAC_SHA256 = 'X25519-HMAC-SHA256'
R25519_SCHNORR_SHA256 = 'R25519-SCHNORR-SHA256'

STATUS_UNIMPLEMENTED = 'unimplemented'
STATUS_IMPLEMENTED = 'implemented'

# RFC 3261 section 25.1 (Basic Rules), primary text (rfc-editor.org
# rfc3261.txt, fetched 2026-11-15):
#   token = 1*(alphanum / "-" / "." / "!" / "%" / "*" / "_" / "+" / "`"
#             / "'" / "~" )
# i.e. alphanum plus: - . ! % * _ + ` ' ~   (NOTE: unlike HTTP tchar, the
# SIP token excludes "#", "$", "&", "^", "|", DQUOTE, parentheses, comma).
# Strategy names are algorithm tokens (draft section 15): exact, no aliases.
_TOKEN_CHARS = frozenset(
    "-.!%*_+`'~"
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    'abcdefghijklmnopqrstuvwxyz'
    '0123456789')

def _is_token(name):
    """True iff name is a non-empty strict RFC 3261 token."""
    if not isinstance(name, str) or not name:
        return False
    return all(c in _TOKEN_CHARS for c in name)

class AuthStrategy(object):
    """Interface for a sip25519 Digest auth strategy.

    Strategies expose challenge_fields, response_gen, verify and
    nonce_version. The base class is an unimplemented placeholder;
    executable strategies override response_gen (UAC) and verify (UAS).
    """

    def __init__(self, name, status, doc = '', challenge_fields = (),
                 nonce_version = None):
        if status not in (STATUS_UNIMPLEMENTED, STATUS_IMPLEMENTED):
            raise RegistryError('bad strategy status: %r' % (status,))
        if not _is_token(name):
            raise RegistryError('strategy name must be a strict US-ASCII token')
        if challenge_fields is None:
            challenge_fields = ()
        if not isinstance(challenge_fields, (tuple, list)):
            raise RegistryError('challenge_fields must be a tuple/list of str')
        seen = set()
        for f in challenge_fields:
            if not isinstance(f, str) or not f.isascii() or not f or f in seen:
                raise RegistryError('challenge_fields entries must be unique '
                                    'non-empty US-ASCII str')
            seen.add(f)
        if nonce_version is not None and (not isinstance(nonce_version, int)
                or isinstance(nonce_version, bool) or nonce_version < 0):
            raise RegistryError('nonce_version must be None or a non-negative int')
        self.name = name
        self.status = status
        self.doc = doc
        self.challenge_fields = tuple(challenge_fields)
        self.nonce_version = nonce_version

    @property
    def implemented(self):
        return self.status == STATUS_IMPLEMENTED

    def response_gen(self, challenge, credential, method, uri, qop, body):
        raise StrategyNotImplemented(
            'strategy %s is registered but not implemented in this step' % self.name)

    def verify(self, authorization, trust_result, nonce_state):
        raise StrategyNotImplemented(
            'strategy %s is registered but not implemented in this step' % self.name)

    def __repr__(self):
        return 'AuthStrategy(%r, status=%r, challenge_fields=%r, nonce_version=%r)' % (
            self.name, self.status, self.challenge_fields, self.nonce_version)

class AuthStrategyRegistry(object):
    """Token -> AuthStrategy.  Exact-match, case-sensitive, no aliases.

    Mutation contract: a fresh registry is extensible until .freeze() is
    called (or it is constructed frozen); once frozen, register() raises
    RegistryError.  The process-wide default (strategy_registry() snapshots)
    is frozen; see module docstring.
    """

    def __init__(self, frozen = False):
        self._strategies = {}
        self._frozen = frozen

    @property
    def frozen(self):
        return self._frozen

    def freeze(self):
        """Make this registry immutable; later register() raises."""
        self._frozen = True
        return self

    def copy(self):
        """Return an independent snapshot (same frozen state).

        The snapshot is a new registry holding its OWN instance of each
        registered strategy: _copy.copy(strategy) creates a new instance of
        the SAME class (subclass types are preserved, not flattened) with
        an independent attribute namespace.  Structural mutation is
        impossible in any case (register() on a frozen registry raises);
        attribute-level mutation of a strategy object (e.g. setting .status)
        affects only that snapshot's copy.  Mutating strategy attributes is
        not part of the guaranteed interface: strategies are to be treated
        as read-only, and status is the authoritative usability flag.
        """
        reg = AuthStrategyRegistry(frozen=self._frozen)
        for name, strategy in self._strategies.items():
            reg._strategies[name] = _copy.copy(strategy)
        return reg

    def register(self, strategy):
        if self._frozen:
            raise RegistryError(
                'registry is frozen: create a fresh AuthStrategyRegistry() '
                'to register additional strategies')
        if strategy.name in self._strategies:
            raise RegistryError('duplicate strategy registration: %s' % strategy.name)
        self._strategies[strategy.name] = strategy
        return strategy

    def get(self, token):
        """Exact-match lookup; returns the strategy or None."""
        return self._strategies.get(token)

    def is_known(self, token):
        """Token is registered (regardless of status)."""
        return token in self._strategies

    is_supported_or_known = is_known

    def is_supported(self, token):
        """Token is registered AND implemented (usable)."""
        s = self._strategies.get(token)
        return s is not None and s.implemented

    def tokens(self):
        return tuple(self._strategies.keys())

def default_registry():
    """Frozen registry pre-loaded with the three draft tokens as
    unimplemented.

    None is usable (is_supported() is False for all); protocol modules
    supply executable strategies in separate registries. challenge_fields
    lists the draft section 6 extension parameters each scheme's challenge
    carries (X25519-*/HMAC: server-pubkey; R25519: server-pubkey and the
    pre-challenge server-response per draft section 9).  nonce_version is
    None for all: placeholders do not define a nonce convention.
    """
    reg = AuthStrategyRegistry()
    reg.register(AuthStrategy(X25519_HKDF_SHA256, STATUS_UNIMPLEMENTED,
        'X25519-HKDF-SHA256, draft section 7 (execution: milestone M2)',
        challenge_fields=('server-pubkey',)))
    reg.register(AuthStrategy(X25519_HMAC_SHA256, STATUS_UNIMPLEMENTED,
        'X25519-HMAC-SHA256, draft section 8 (execution: milestone M3)',
        challenge_fields=('server-pubkey',)))
    reg.register(AuthStrategy(R25519_SCHNORR_SHA256, STATUS_UNIMPLEMENTED,
        'R25519-SCHNORR-SHA256, draft section 9 (execution: milestone M4)',
        challenge_fields=('server-pubkey', 'server-response')))
    return reg.freeze()

_DEFAULT_REGISTRY = default_registry()

def is_registered(token):
    return _DEFAULT_REGISTRY.is_known(token)

def strategy_registry():
    """Return an independent frozen snapshot of the default registry.

    The snapshot is read-only (register() raises) and disjoint from the
    master and from other snapshots: mutating one is impossible, and none
    affects the others.  To extend the strategy set, create a fresh
    AuthStrategyRegistry() and register your strategies there.
    """
    return _DEFAULT_REGISTRY.copy()
