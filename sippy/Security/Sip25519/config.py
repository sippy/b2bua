#
# Opt-in SIP25519 configuration plumbing.
#
# Default behavior is unchanged: unless the [sip25519] section is configured
# with mode != radius, sip25519_config() returns mode 'radius' and no stores,
# and nothing in the classic Digest/RADIUS path changes.
#
# b2bua.conf section:
#   [sip25519]
#   mode = radius | local | mixed     (default: radius)
#   realm = <SIP realm>
#   keyfile = <path to public trust keyfile>
#   peerkeyfile = <path to server peer-pin keyfile, UAC side>
#
from sippy.Security.Sip25519 import trust as _trust
from sippy.Security.Sip25519 import keyfile as _keyfile
from sippy.Security.Sip25519.digest_ext import (
    b64url_decode_canonical, DigestExtError, PUBKEY_LEN)
import os
import stat

MODE_RADIUS = 'radius'
MODE_LOCAL = 'local'
MODE_MIXED = 'mixed'
VALID_MODES = (MODE_RADIUS, MODE_LOCAL, MODE_MIXED)
# Keep algorithm tokens as strings so configuration imports do not load
# the eddsa-dependent protocol modules.
DEFAULT_ALGO = 'X25519-HKDF-SHA256'
# Ristretto Schnorr token (kept as a plain string constant so
# this module does not pull in the eddsa-dependent protocol module at
# import time; validation imports it lazily).
R25519_ALGO = 'R25519-SCHNORR-SHA256'
# X25519-family tokens (single shared X25519 server key form).
X25519_ALGOS = ('X25519-HKDF-SHA256', 'X25519-HMAC-SHA256')
# Private-key length lives in sippy.Security.Sip25519.keyfile.SECRET_LEN
# (single source of truth for the shared codec).

class Sip25519ConfigError(Exception):
    pass

def _section_value(global_config, section, key, default = ''):
    """Read an option from a non-default config section if present.  The
    b2bua config object (MyConfigParser) exposes RawConfigParser.get for
    section-qualified keys."""
    try:
        if global_config.has_section(section) and \
          global_config.has_option(section, key):
            return global_config.get(section, key).strip()
    except Exception:
        raise Sip25519ConfigError('malformed [sip25519] option: %s' % key)
    return default

def sip25519_config(global_config):
    """Build the sip25519 configuration from the b2bua global config.

    Returns a dict:
      {'mode': str, 'realm': str|None, 'store': PublicTrustStore|None,
       'peers': PeerPins|None, 'active': bool}

    'active' is True only when mode is local or mixed AND realm and keyfile
    are configured and the keyfile parses.  With mode=radius (the default)
    active is False and no stores are built — classic behavior is preserved.
    """
    mode = _section_value(global_config, 'sip25519', 'mode', MODE_RADIUS)
    if mode not in VALID_MODES:
        raise Sip25519ConfigError(
            'sip25519 mode must be one of: %s (got %r)' % ('/'.join(VALID_MODES), mode))
    realm = _section_value(global_config, 'sip25519', 'realm')
    keyfile = _section_value(global_config, 'sip25519', 'keyfile')
    peerkeyfile = _section_value(global_config, 'sip25519', 'peerkeyfile')

    cfg = {'mode': mode, 'realm': realm or None,
           'store': None, 'peers': None, 'active': False}
    if mode == MODE_RADIUS:
        return cfg
    if not realm:
        raise Sip25519ConfigError('sip25519 mode %r requires realm' % mode)
    if not keyfile:
        raise Sip25519ConfigError('sip25519 mode %r requires keyfile' % mode)
    try:
        with open(keyfile, 'rb') as f:
            data = f.read()
    except OSError as e:
        raise Sip25519ConfigError('cannot read sip25519 keyfile: %s' % e.strerror)
    try:
        cfg['store'] = _trust.parse_keyfile(data.decode('utf-8'), realm)
    except _trust.TrustError as e:
        raise Sip25519ConfigError('sip25519 keyfile: %s' % e)

    if peerkeyfile:
        try:
            with open(peerkeyfile, 'rb') as f:
                pdata = f.read()
        except OSError as e:
            raise Sip25519ConfigError('cannot read sip25519 peerkeyfile: %s' % e.strerror)
        pins = _trust.PeerPins()
        # Peer-pin keyfile lines: peer=<realm-or-host> keyid=... algo=... pubkey=...
        # (identity-less; one pin per line)
        seen = set()
        for lineno, line in enumerate(pdata.decode('utf-8').splitlines(), 1):
            line = line.strip()
            if len(line) == 0 or line.startswith('#'):
                continue
            entry = {}
            for part in line.split():
                if '=' not in part:
                    raise Sip25519ConfigError(
                        'peerkeyfile line %d: malformed entry' % lineno)
                k, v = part.split('=', 1)
                if k in entry:
                    raise Sip25519ConfigError(
                        'peerkeyfile line %d: duplicate field %s' % (lineno, k))
                entry[k] = v
            for r in ('peer', 'keyid', 'pubkey'):
                if r not in entry:
                    raise Sip25519ConfigError(
                        'peerkeyfile line %d: missing field %s' % (lineno, r))
            try:
                pubkey = b64url_decode_canonical(entry['pubkey'])
            except DigestExtError:
                raise Sip25519ConfigError('peerkeyfile line %d: bad pubkey' % lineno)
            if len(pubkey) != PUBKEY_LEN:
                raise Sip25519ConfigError('peerkeyfile line %d: bad pubkey length' % lineno)
            if _trust.keyid_of(pubkey) != entry['keyid']:
                raise Sip25519ConfigError('peerkeyfile line %d: keyid mismatch' % lineno)
            marker = (entry['peer'], _trust.keyid_of(pubkey))
            if marker in seen:
                raise Sip25519ConfigError('peerkeyfile line %d: duplicate pin' % lineno)
            seen.add(marker)
            pins.add_pin(entry['peer'], pubkey)
        cfg['peers'] = pins

    cfg['active'] = True
    return cfg


# ---------------------------------------------------------------------------
# UAS-side per-realm configuration.
# ---------------------------------------------------------------------------
def load_server_secret(path, expected_type = None):
    """Load a realm's server private key (32 octets) via the shared
    private-file loader (sippy.Security.Sip25519.keyfile).

    Accepts the legacy 32-raw-octet form and the typed v1 Sippy
    envelope.  expected_type (from the configured algorithms) is
    enforced for armored files: a typed file of the wrong type is
    rejected; a legacy raw file carries no type and takes the
    caller's expected type.  The opened file must be a regular file
    with permissions 0600 or stricter.  Error messages never include
    the key contents -- only the path and the failure reason."""
    try:
        secret, _key_type = _keyfile.load_private_file(
            path, expected_type, role='sip25519 serverkey')
    except _keyfile.SecretFileError as e:
        raise Sip25519ConfigError(str(e))
    return secret


def _validate_r_serverkey(realm, secret):
    """The R25519 server scalar must be a canonical (value < L)
    nonzero 32-octet little-endian scalar (validated with the accepted
    primitives, exactly as the core does at provisioning).  An X25519
    secret is NOT silently reinterpreted as an R scalar.  Error messages
    are secret-free (path/realm + reason only)."""
    # Other algorithms do not require the Schnorr API.
    try:
        from sippy.Security.Sip25519 import ristretto_schnorr
    except ImportError:
        raise Sip25519ConfigError(
            'sip25519 realm %s: %s requires eddsa with Ristretto255 Schnorr '
            'support' % (realm, R25519_ALGO))
    try:
        ristretto_schnorr.validate_secret(secret)
    except ristretto_schnorr.R25519Error:
        raise Sip25519ConfigError(
            'sip25519 realm %s: serverkey is not a valid R25519 canonical '
            'nonzero scalar' % realm)


def _parse_algos(value):
    """algos option -> tuple of algorithm tokens (order preserved, no
    duplicates)."""
    algos = []
    for part in value.replace(',', ' ').split():
        if part not in algos:
            algos.append(part)
    return tuple(algos)


def sip25519_uas_realms(global_config):
    """Build the UAS-side per-realm configuration.

    Sources (both optional; a realm with no entry is 'radius' mode --
    classic behavior):
      [sip25519]            shared options: realm=<r1>[,<r2>,...] with shared
                            mode / algos / keyfile / serverkey options
                            (peerkeyfile is UAC-side, ignored here).
      [sip25519.<realm>]    per-realm override: mode / algos / keyfile /
                            serverkey.

    Returns {realm: {'mode', 'algos', 'trust', 'server_secret'}} for every
    realm whose resolved mode is local or mixed.  mode defaults to radius,
    so merely having the section never changes classic behavior.  All
    configuration errors raise Sip25519ConfigError (startup failure).
    """
    entries = {}   # realm -> {'mode','algos','keyfile','serverkey'}

    def put(realm, **opts):
        # Realm policy is case-insensitive (RFC 3261 / SIP
        # hostnames); fold the config keys at load time so both lookups
        # (challenge + verify) compare against one canonical form.
        realm = realm.lower()
        entry = entries.setdefault(realm, {})
        for k, v in opts.items():
            if v is not None:
                entry[k] = v

    try:
        has_master = global_config.has_section('sip25519')
    except Exception:
        has_master = False
    if has_master:
        try:
            realm_list = _section_value(global_config, 'sip25519', 'realm')
            shared = {
                'mode': _section_value(global_config, 'sip25519', 'mode',
                                       MODE_RADIUS) or None,
                'algos': _section_value(global_config, 'sip25519', 'algos')
                          or None,
                'keyfile': _section_value(global_config, 'sip25519',
                                          'keyfile') or None,
                'serverkey': _section_value(global_config, 'sip25519',
                                            'serverkey') or None,
            }
            for realm in realm_list.replace(',', ' ').split():
                if realm:
                    put(realm, **shared)
        except Sip25519ConfigError:
            raise
        except Exception:
            raise Sip25519ConfigError('malformed [sip25519] section')

    try:
        sections = global_config.sections()
    except Exception:
        sections = []
    for section in sections:
        if not section.startswith('sip25519.'):
            continue
        realm = section[len('sip25519.'):] \
            if section != 'sip25519.' else ''
        if not realm:
            continue
        try:
            put(realm,
                mode=_section_value(global_config, section, 'mode',
                                    MODE_RADIUS) or None,
                algos=_section_value(global_config, section, 'algos') or None,
                keyfile=_section_value(global_config, section, 'keyfile')
                        or None,
                serverkey=_section_value(global_config, section,
                                         'serverkey') or None)
        except Sip25519ConfigError:
            raise
        except Exception:
            raise Sip25519ConfigError('malformed [%s] section' % section)

    realms = {}
    for realm, entry in entries.items():
        mode = entry.get('mode') or MODE_RADIUS
        if mode not in VALID_MODES:
            raise Sip25519ConfigError(
                'sip25519 mode for realm %s must be one of: %s (got %r)'
                % (realm, '/'.join(VALID_MODES), mode))
        if mode == MODE_RADIUS:
            continue   # classic behavior; not a sip25519 realm
        algos = _parse_algos(entry['algos']) if entry.get('algos') \
            else (DEFAULT_ALGO,)
        keyfile = entry.get('keyfile')
        serverkey = entry.get('serverkey')
        if not keyfile:
            raise Sip25519ConfigError(
                'sip25519 realm %s (mode %s) requires keyfile' % (realm, mode))
        if not serverkey:
            raise Sip25519ConfigError(
                'sip25519 realm %s (mode %s) requires serverkey' % (realm, mode))
        try:
            with open(keyfile, 'rb') as f:
                data = f.read()
        except OSError as e:
            raise Sip25519ConfigError(
                'cannot read sip25519 keyfile %s: %s' % (keyfile, e.strerror))
        try:
            store = _trust.parse_keyfile(data.decode('utf-8'), realm)
        except _trust.TrustError as e:
            raise Sip25519ConfigError('sip25519 keyfile: %s' % e)
        # local mode has no classic/RADIUS
        # fallback, so a realm with an EMPTY trust store could never
        # authenticate anyone -- reject on load (secret-free error).
        # Mixed mode keeps the classic fallback, so empty trust is
        # allowed there.
        if mode == MODE_LOCAL and len(store) == 0:
            raise Sip25519ConfigError(
                'sip25519 realm %s (mode local): trust store is empty '
                '(no trusted keys)' % realm)
        # Expected key FORM comes from the configured algorithms: an
        # armored (typed) keyfile of the wrong type is rejected for
        # both clientkey and serverkey (raw legacy files cannot carry
        # a type and are taken as the configured form).
        expected_type = (_keyfile.KEY_TYPE_RISTRETTO255
                         if R25519_ALGO in algos else _keyfile.KEY_TYPE_X25519)
        server_secret = load_server_secret(serverkey, expected_type)
        # R25519 key form.  A single serverkey cannot safely
        # represent both the X25519 secret and the R25519 canonical
        # scalar at once (an X secret is not a valid R scalar and an R
        # scalar must never be silently re-derived through the X25519
        # clamp), so an R + X combination in one realm is an explicit
        # config error.  The both-X combination (HKDF + HMAC sharing
        # one X secret) is preserved unchanged.
        if R25519_ALGO in algos:
            if any(a in X25519_ALGOS for a in algos):
                raise Sip25519ConfigError(
                    'sip25519 realm %s: %s cannot be combined with '
                    'X25519 algorithms in one realm (a single serverkey '
                    'cannot safely represent both key forms); configure '
                    'separate realms' % (realm, R25519_ALGO))
            _validate_r_serverkey(realm, server_secret)
        realms[realm] = {'mode': mode, 'algos': algos, 'trust': store,
                         'server_secret': server_secret}
    return realms


# ---------------------------------------------------------------------------
# UAC-side client credential + peer-pin configuration.
# ---------------------------------------------------------------------------

def load_client_secret(path, expected_type = None):
    """Load the long-term client private key (32 octets) via the shared
    private-file loader (sippy.Security.Sip25519.keyfile).

    Accepts the legacy 32-raw-octet form and the typed v1 Sippy
    envelope.  expected_type (from the configured algorithms) is
    enforced for armored files: a typed file of the wrong type is
    rejected; a legacy raw file carries no type and takes the
    caller's expected type.  The opened file must be a regular file
    with permissions 0600 or stricter.  Error messages never include
    the key contents -- only the path and the failure reason."""
    try:
        secret, _key_type = _keyfile.load_private_file(
            path, expected_type, role='sip25519 clientkey')
    except _keyfile.SecretFileError as e:
        raise Sip25519ConfigError(str(e))
    return secret


def _uac_registry(algos):
    """Build the UAC strategy registry for the configured algorithms.

    Absent/empty `algos` (the default) returns exactly the
    accepted HKDF default registry -- behavior unchanged.  'X25519-HMAC-
    SHA256' alone -> a fresh frozen registry with only the HMAC
    strategy.  Both tokens -> a fresh frozen registry with both
    strategies.  Any other token fails closed (Sip25519ConfigError).  No
    global registry is mutated; HMAC is never enabled by import alone.
    """
    from sippy.Security.Sip25519 import x25519_algs, x25519_hmac_algs
    if not algos:
        return x25519_algs.make_registry()
    wanted = []
    for a in algos:
        if a == x25519_algs.ALGORITHM:
            wanted.append('hkdf')
        elif a == x25519_hmac_algs.ALGORITHM:
            wanted.append('hmac')
        elif a == R25519_ALGO:
            wanted.append('r25519')
        else:
            raise Sip25519ConfigError(
                'sip25519 uac: algorithm %r is not implemented' % a)
    if 'r25519' in wanted and len(wanted) > 1:
        # One long-term client key cannot represent both the Ristretto
        # scalar form and the X25519 key form: reject the R+X client
        # combination explicitly (the server side enforces the same
        # single-key-form rule per realm).
        raise Sip25519ConfigError(
            'sip25519 uac: %s cannot be combined with other algorithms: '
            'one client key cannot serve both the Ristretto scalar and '
            'X25519 key forms' % R25519_ALGO)
    if wanted == ['r25519']:
        # Lazy R import only when selected -- the classic/X UAC
        # path must keep working with the released 0.9 wheel (no R
        # APIs).  No global registry is mutated: make_r25519_registry
        # returns a fresh frozen registry.
        try:
            from sippy.Security.Sip25519 import ristretto_schnorr
        except ImportError:
            raise Sip25519ConfigError(
                'sip25519 uac: %s requires eddsa with Ristretto255 Schnorr '
                'support' % R25519_ALGO)
        return ristretto_schnorr.make_r25519_registry()
    if wanted == ['hkdf']:
        return x25519_algs.make_registry()
    from sippy.Security.Sip25519.registry import AuthStrategyRegistry
    registry = AuthStrategyRegistry()
    if 'hkdf' in wanted:
        registry.register(x25519_algs.strategy())
    if 'hmac' in wanted:
        registry.register(x25519_hmac_algs.strategy())
    registry.freeze()
    return registry


def sip25519_uac_config(global_config):
    """Build the UAC-side sip25519 configuration.

    Sources (all optional; with no ``clientkey`` the UAC is inactive and
    classic behavior is preserved):
      [sip25519]  clientkey=<path>    long-term client private key
                                       (0600, 32 octets; never logged;
                                       X25519 for the X25519 strategies,
                                       canonical nonzero little-endian
                                       Ristretto scalar for R25519)
                    peerkeyfile=<path> peer pins (peer=<realm-or-host>
                                       keyid=<sha256 hex> pubkey=<b64url>),
                                       one pin per line
                    username=<user>    optional username to sign with
                    algos=<list>       optional algorithm list;
                                       absent -> the accepted HKDF default
                                       registry (behavior unchanged).
                                       ``R25519-SCHNORR-SHA256`` is
                                       accepted (R-only; an R+X combination
                                       is rejected because one client key
                                       cannot serve both key forms).
                    require_server_proof=<bool>  local-only
                                       policy for the R25519 server
                                       challenge proof (draft 9.3).  No wire
                                       signaling; ignored by the X25519
                                       strategies.  When the peer R is
                                       configured and this is true, the
                                       UAC sends the initial prechallenge
                                       and aborts any R challenge that
                                       carries no server-response.

    Returns None when no clientkey is configured (inactive); otherwise
    {'client_secret': bytes, 'pins': PeerPins, 'registry': registry,
     'username': str|None, 'algos': tuple,
     'require_server_proof': bool}.  All configuration errors raise
    Sip25519ConfigError (startup failure).  The client key and pins are
    loaded into memory only; they are never written to any log."""
    from sippy.Security.Sip25519 import x25519_algs
    clientkey = _section_value(global_config, 'sip25519', 'clientkey')
    if not clientkey:
        return None
    peerkeyfile = _section_value(global_config, 'sip25519', 'peerkeyfile')
    username = _section_value(global_config, 'sip25519', 'username') or None
    algos_raw = _section_value(global_config, 'sip25519', 'algos')
    algos = tuple(a for a in algos_raw.replace(',', ' ').split() if a) \
        if algos_raw else ()
    # local-only policy, no wire signaling.  The shared
    # MyConfigParser option validation already rejects non-boolean
    # values on file-based loads; the direct-config path below is the
    # same boolean set (fail-closed).
    rsp_raw = _section_value(global_config, 'sip25519', 'require_server_proof')
    if rsp_raw == '':
        require_server_proof = False
    elif rsp_raw.lower() in ('1', 'yes', 'true', 'on'):
        require_server_proof = True
    elif rsp_raw.lower() in ('0', 'no', 'false', 'off'):
        require_server_proof = False
    else:
        raise Sip25519ConfigError(
            'sip25519 require_server_proof: not a boolean: %r'
            % rsp_raw)
    # Expected key FORM from the configured algorithms (absent algos ->
    # the X25519 HKDF default).  An armored clientkey of the wrong type
    # is rejected here, before any secret is used.
    expected_type = (_keyfile.KEY_TYPE_RISTRETTO255
                     if R25519_ALGO in algos else _keyfile.KEY_TYPE_X25519)
    client_secret = load_client_secret(clientkey, expected_type)
    if R25519_ALGO in algos:
        # Validate the provisioned scalar without deriving its public key.
        try:
            from sippy.Security.Sip25519 import ristretto_schnorr
        except ImportError:
            raise Sip25519ConfigError(
                'sip25519 uac: %s requires eddsa with Ristretto255 Schnorr '
                'support' % R25519_ALGO)
        try:
            ristretto_schnorr.validate_secret(client_secret)
        except ristretto_schnorr.R25519Error:
            raise Sip25519ConfigError(
                'sip25519 uac: clientkey is not a valid R25519 canonical '
                'nonzero scalar')

    pins = _trust.PeerPins()
    if peerkeyfile:
        try:
            with open(peerkeyfile, 'rb') as f:
                pdata = f.read()
        except OSError as e:
            raise Sip25519ConfigError(
                'cannot read sip25519 peerkeyfile: %s' % e.strerror)
        try:
            pst = os.stat(peerkeyfile)
        except OSError as e:
            raise Sip25519ConfigError(
                'cannot stat sip25519 peerkeyfile: %s' % e.strerror)
        if not stat.S_ISREG(pst.st_mode) or (pst.st_mode & 0o077):
            raise Sip25519ConfigError(
                'sip25519 peerkeyfile: must be a regular file with '
                'permissions 0600 or stricter')
        seen = set()
        for lineno, line in enumerate(pdata.decode('utf-8').splitlines(), 1):
            line = line.strip()
            if len(line) == 0 or line.startswith('#'):
                continue
            entry = {}
            for part in line.split():
                if '=' not in part:
                    raise Sip25519ConfigError(
                        'peerkeyfile line %d: malformed entry' % lineno)
                k, v = part.split('=', 1)
                if k in entry:
                    raise Sip25519ConfigError(
                        'peerkeyfile line %d: duplicate field %s'
                        % (lineno, k))
                entry[k] = v
            for r in ('peer', 'keyid', 'pubkey'):
                if r not in entry:
                    raise Sip25519ConfigError(
                        'peerkeyfile line %d: missing field %s'
                        % (lineno, r))
            try:
                pubkey = b64url_decode_canonical(entry['pubkey'])
            except DigestExtError:
                raise Sip25519ConfigError(
                    'peerkeyfile line %d: bad pubkey' % lineno)
            if len(pubkey) != PUBKEY_LEN:
                raise Sip25519ConfigError(
                    'peerkeyfile line %d: bad pubkey length' % lineno)
            if _trust.keyid_of(pubkey) != entry['keyid']:
                raise Sip25519ConfigError(
                    'peerkeyfile line %d: keyid mismatch' % lineno)
            marker = (entry['peer'], _trust.keyid_of(pubkey))
            if marker in seen:
                raise Sip25519ConfigError(
                    'peerkeyfile line %d: duplicate pin' % lineno)
            seen.add(marker)
            pins.add_pin(entry['peer'], pubkey)

    registry = _uac_registry(algos)
    return {
        'client_secret': client_secret,
        'pins': pins,
        'registry': registry,
        'username': username,
        'algos': algos,
        # UAC local policy for the R25519 server challenge
        # proof (ignored by the X25519 strategies).
        'require_server_proof': require_server_proof,
    }
