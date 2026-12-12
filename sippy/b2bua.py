#!/usr/bin/env python
#
# Copyright (c) 2003-2005 Maxim Sobolev. All rights reserved.
# Copyright (c) 2006-2025 Sippy Software, Inc. All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
# list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
# this list of conditions and the following disclaimer in the documentation and/or
# other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
# ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
# (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
# ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
# SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

import sys
from functools import partial
from os.path import dirname, join as p_join
from weakref import WeakMethod
sys.path.append(p_join(dirname(sys.argv[0]), '..'))

from sippy.Core.EventDispatcher import ED2
from sippy.Core.Exceptions import dump_exception
from sippy.Time.MonoTime import MonoTime
from sippy.Time.Timeout import Timeout
from sippy.Signal import Signal
from sippy.UA import UA
from sippy.SdpBody import SdpBody
from sippy.CCEvents import CCEventDisconnect, CCEventTry,CCEventFail
from sippy.SipConf import SipConf
from sippy.SipHeader import SipHeader
from sippy.RadiusAuthorisation import RadiusAuthorisation
from sippy.RadiusAccounting import RadiusAccounting
from sippy.FakeAccounting import FakeAccounting
from sippy.SipLogger import SipLogger
from sippy.Rtp_proxy.session import Rtp_proxy_session
from sippy.Rtp_proxy.Session.webrtc import Rtp_proxy_session_webrtc2sip, \
 Rtp_proxy_session_sip2webrtc
from sippy.Rtp_proxy.client import Rtp_proxy_client
from signal import SIGHUP, SIGPROF, SIGUSR1, SIGUSR2, SIGTERM
from sippy.SipTransactionManager import SipTransactionManager
from sippy.SipCallId import SipCallId
from sippy.StatefulProxy import StatefulProxy
from sippy.misc import daemonize
from sippy.B2B.Route import B2BRoute, SRC_PROXY, SRC_WSS, DST_SIP_UA, DST_WSS_UA
from sippy.Wss_server import Wss_server, Wss_server_opts
from sippy.SipURL import SipURL
from sippy.Exceptions.SdpParseError import SdpParseError

from sippy.B2B.States import CCStateIdle, CCStateWaitRoute, CCStateARComplete, \
  CCStateConnected, CCStateDead, CCStateDisconnecting
from sippy.B2B.SimpleAPI import B2BSimpleAPI

import gc, getopt, os
from re import sub
try:
    from urllib import quote
except ImportError:
    from urllib.parse import quote
from hashlib import md5
from sippy.MyConfigParser import MyConfigParser

def re_replace(ptrn, s):
    s = s.split('#', 1)[0]
    ptrn = ptrn.split('/')
    while len(ptrn) > 0:
        op, p, r, mod = ptrn[:4]
        mod = mod.strip()
        if len(mod) > 0 and mod[0] != ';':
            ptrn[3] = mod[1:]
            mod = mod[0].lower()
        else:
            ptrn[3] = mod
        if 'g' in mod:
            s = sub(p, r, s)
        else:
            s = sub(p, r, s, 1)
        if len(ptrn) == 4 and ptrn[3] == '':
            break
        ptrn = ptrn[3:]
    return s

class Rtp_proxy_session_default(Rtp_proxy_session): insert_nortpp = True

class CallController(object):
    id = 1
    uaA = None
    uaO = None
    state = None
    cId = None
    cld = None
    eTry = None
    routes = None
    remote_ip = None
    source = None
    acctA = None
    acctO = None
    global_config = None
    rtpps_cls = Rtp_proxy_session_default
    rtp_proxy_session = None
    huntstop_scodes = None
    pass_headers = None
    auth_proc = None
    proxied = False
    challenge = None
    req_source: str
    req_target: SipURL
    extra_attributes = None

    def __init__(self, remote_ip, source, req_source, req_target, global_config, pass_headers):
        self.id = CallController.id
        CallController.id += 1
        if req_source == SRC_WSS: self.rtpps_cls = Rtp_proxy_session_webrtc2sip
        elif req_source == SRC_PROXY: self.rtpps_cls = Rtp_proxy_session_sip2webrtc
        self.global_config = global_config
        self.uaA = UA(self.global_config, event_cb = self.recvEvent, conn_cbs = (self.aConn,), disc_cbs = (self.aDisc,), \
          fail_cbs = (self.aDisc,), dead_cbs = (self.aDead,))
        self.uaA.kaInterval = self.global_config['keepalive_ans']
        self.uaA.local_ua = self.global_config['_uaname']
        self.state = CCStateIdle
        self.uaO = None
        self.routes = []
        self.remote_ip = remote_ip
        self.source = source
        self.pass_headers = pass_headers
        self.req_source = req_source
        self.req_target = req_target
        # Sip25519 challenge header(s) to advertise on the later
        # 401 (mixed realms); None for classic calls.
        self.sip25519_challenges = None
        if '_allowed_pts' in self.global_config:
            self.uaA.on_remote_sdp_change = self.filter_SDP

    def filter_SDP(self, body, done_cb, prev_orc = None):
        if prev_orc is not None:
            prev_orc = prev_orc()
        try:
            body.parse()
        except Exception as exception:
            is_spe = isinstance(exception, SdpParseError)
            if not is_spe:
                dump_exception('can\'t parse SDP body', extra = body.content)
            raise SdpParseError(f'{exception}') from exception if not is_spe else exception
        if not isinstance(body.content, SdpBody):
            return body if prev_orc is None else prev_orc(body, done_cb)
        allowed_pts = self.global_config['_allowed_pts']
        for sect in body.content.sections:
            mbody = sect.m_header
            if mbody.transport.lower() not in self.rtpps_cls.AV_TRTYPES:
                continue
            old_len = len(mbody.formats)
            _allowed_pts = [x if isinstance(x, int) else sect.getPTbyName(x) for x in allowed_pts]
            mbody.formats = [x for x in mbody.formats if x in _allowed_pts]
            if len(mbody.formats) == 0:
                raise SdpParseError('offered media prohibited by the policy')
            if old_len > len(mbody.formats):
                sect.optimize_a()
        if prev_orc is not None:
            return prev_orc(body, done_cb)
        return body

    def recvEvent(self, event, ua):
        if ua == self.uaA:
            if self.state == CCStateIdle:
                if not isinstance(event, CCEventTry):
                    # Some weird event received
                    self.uaA.recvEvent(CCEventDisconnect(rtime = event.rtime))
                    return
                self.cId, self.cli, self.cld, body, auth, self.caller_name = event.getData()
                if self.cld == None:
                    self.uaA.recvEvent(CCEventFail((500, 'Internal Server Error (1)'), rtime = event.rtime))
                    self.state = CCStateDead
                    return
                if self.cld.startswith('nat-'):
                    self.cld = self.cld[4:]
                    if body is not None:
                        # The nated edit is a TEXT-SDP edit.  An opaque
                        # (non-UTF-8) body has no SDP text to edit and is
                        # forwarded byte-identical (editing its latin-1
                        # mapping would double-encode on the wire).
                        try:
                            body.parse()
                        except SdpParseError:
                            # A text SDP that does not parse strictly
                            # (e.g. it lacks the mandatory s= line): fall
                            # back to appending the marker to the exact
                            # received octets (old-branch behaviour) so a
                            # strict-parse rejection never drops the call.
                            if isinstance(body.content, bytes):
                                body.content = (body.content +
                                                b'a=nated:yes\r\n')
                        except (UnicodeDecodeError, ValueError):
                            # Opaque (non-UTF-8) body: forward
                            # byte-identical (no nated edit applies).
                            pass
                        if isinstance(body.content, SdpBody):
                            body.content += 'a=nated:yes'
                    event.data = (self.cId, self.cli, self.cld, body, auth, self.caller_name)
                if 'static_tr_in' in self.global_config:
                    self.cld = re_replace(self.global_config['static_tr_in'], self.cld)
                    event.data = (self.cId, self.cli, self.cld, body, auth, self.caller_name)
                if '_rtp_proxy_clients' in self.global_config:
                    self.rtp_proxy_session = self.rtpps_cls(self.global_config, call_id = self.cId, \
                      notify_tag = quote('r %s' % str(self.id)))
                    self.rtp_proxy_session.callee.raddress = (self.remote_ip, 5060)
                self.eTry = event
                self.state = CCStateWaitRoute
                if not self.global_config['auth_enable']:
                    self.username = self.remote_ip
                    self.rDone(((), 0))
                else:
                    # Sip25519 local verification runs
                    # BEFORE the username/RADIUS dispatch (a
                    # username-absent sip25519 request must not be
                    # treated as a classic no-username request).  None
                    # means the classic (RADIUS) path handles the
                    # request as today.
                    if auth is not None and self._sip25519_verify(auth, event) is not None:
                        return
                    if auth == None or auth.username == None or len(auth.username) == 0:
                        self.username = self.remote_ip
                        self.auth_proc = self.global_config['_radius_client'].do_auth(self.remote_ip, self.cli, self.cld, \
                          self.cId, self.remote_ip, self.rDone, extra_attributes=self.extra_attributes)
                    else:
                        self.username = auth.username
                        self.auth_proc = self.global_config['_radius_client'].do_auth(auth.username, self.cli, self.cld, \
                          self.cId, self.remote_ip, self.rDone, auth.realm, auth.nonce, auth.uri, auth.response, \
                          extra_attributes=self.extra_attributes)
                return
            if self.state not in (CCStateARComplete, CCStateConnected, CCStateDisconnecting) or self.uaO == None:
                return
            self.uaO.recvEvent(event)
        else:
            if (isinstance(event, CCEventFail) or isinstance(event, CCEventDisconnect)) and self.state == CCStateARComplete and \
              (isinstance(self.uaA.state, self.uaA.UasStateTrying) or isinstance(self.uaA.state, self.uaA.UasStateRinging)) and len(self.routes) > 0:
                if isinstance(event, CCEventFail):
                    code = event.getData()[0]
                else:
                    code = None
                if code == None or code not in self.huntstop_scodes:
                    self.placeOriginate(self.routes.pop(0))
                    return
            self.uaA.recvEvent(event)

    def _sip25519_verify(self, auth, event):
        """Local sip25519 verification for a request that
        carries an Authorization header.

        Returns None when the classic (RADIUS) path must handle the
        request (no sip25519 realm configured for the REQUEST TARGET, or
        a classic authorization in a mixed realm).  The realm policy is
        bound to the request target (same key as the challenge path),
        never to the attacker-controlled Authorization realm: for a local-realm target, an Authorization whose realm or
        algorithm does not match is challenged/403 and never reaches
        RADIUS.
        """
        realms = self.global_config.getdefault('_sip25519_realms', None)
        if not realms or auth is None:
            return None
        req = getattr(event, 'request', None)
        if req is None:
            return None
        target = req.getRURI()
        target_realm = target.host if target is not None else None
        # Realm policy is case-insensitive (config keys are
        # folded at load time); compare the Authorization realm against
        # the CONFIGURED realm string (what the challenge advertises),
        # not the raw host.
        target_folded = target_realm.lower() \
            if isinstance(target_realm, str) else None
        rcfg = realms.get(target_folded) if target_folded is not None else None
        if rcfg is None:
            return None
        # (E4, draft 9.1): an R25519 prechallenge Authorization
        # (algorithm + client-challenge only; no nonce/response/realm/
        # uri) is a pre-auth solicitation, NOT authentication: no trust
        # check, no RADIUS, no forwarding, no failure-budget charge.
        # It is answered with the target realm's R25519 challenge
        # carrying a server-response bound to the actual request-line
        # method/URI (and the validated client-challenge).
        # string-constant comparison only.  The Ristretto
        # module imports new eddsa C APIs that the released 0.9.0 wheel
        # does not expose, so it must never be imported for a request
        # that does not select R25519 (no-config / X-only deployments).
        from sippy.Security.Sip25519.config import R25519_ALGO
        if auth.algorithm == R25519_ALGO \
                and auth.nonce is None \
                and auth.response is None \
                and any(a.algorithm == R25519_ALGO
                        for a in rcfg['authenticators']):
            return self._sip25519_e4(rcfg, event, auth)
        # A request whose Authorization claims R25519 with no
        # nonce/response for a realm that runs no R25519 falls through
        # to the normal Authorization handling below (a local realm
        # challenges with its own algorithms; a mixed realm goes to
        # RADIUS as for any unrecognized Authorization).
        configured_realm = rcfg['authenticator'].realm
        arealm = auth.realm
        arealm_folded = arealm.lower() if isinstance(arealm, str) else ''
        if arealm_folded != configured_realm:
            # The Authorization is for a different realm than the
            # request target.
            if rcfg['mode'] == 'local':
                # A local realm never contacts RADIUS:
                # challenge with the target realm's challenge(s) so the
                # client re-authenticates correctly.
                return self._sip25519_challenge(rcfg)
            return None   # mixed: classic path handles it
        algorithm = auth.algorithm
        if algorithm not in rcfg['algos']:
            if rcfg['mode'] == 'local':
                # A local realm never contacts RADIUS; an
                # Algorithm it does not run is rejected.
                self.uaA.recvEvent(CCEventFail((403, 'Auth Failed')))
                self.state = CCStateDead
                return 'reject'
            return None   # mixed: classic algorithm -> RADIUS
        # the algorithm was already checked against
        # rcfg['algos']; select the authenticator that runs it (one
        # authenticator per configured algorithm, each with its own
        # registry/nonce/replay state).
        authenticator = None
        for a in rcfg['authenticators']:
            if a.algorithm == algorithm:
                authenticator = a
                break
        if authenticator is None:
            # Unreachable after the algos check; fail closed.
            self.uaA.recvEvent(CCEventFail((403, 'Auth Failed')))
            self.state = CCStateDead
            return 'reject'
        if getattr(req, 'wire_bytes', None) is None:
            # Exact wire octets unavailable (e.g. a non-UDP transport):
            # the request cannot be verified.
            self.uaA.recvEvent(CCEventFail((400, 'Bad Request')))
            self.state = CCStateDead
            return '400'
        if not req.wire_framing_ok or req.wire_trailing != 0:
            # Invalid byte framing on an authenticated request.
            self.uaA.recvEvent(CCEventFail((400, 'Bad Request')))
            self.state = CCStateDead
            return '400'
        # SIP retransmission identity: Via branch + Call-ID + CSeq.
        transaction_id = '%s|%s|%s' % (req.getHFBody('via').getBranch(), \
            str(req.getHFBody('call-id')), req.getHFBody('cseq').getCSeqNum())
        result = authenticator.verify({
            'authorization': auth,
            'method': req.getMethod(),
            'request_uri': str(req.getRURI()),
            'body_octets': req.wire_body_octets,
            'request_bytes': req.wire_bytes,
            'transaction_id': transaction_id,
        })
        if result.kind == 'accept':
            # Continue the call with the trust identity.
            self.username = result.identity if result.identity is not None \
                else self.remote_ip
            self._late_offer_setup(rcfg, req, auth, authenticator)
            self.rDone(((), 0))
            return 'accept'
        if result.kind == 'challenge':
            ev = CCEventFail((401, 'Unauthorized'))
            if result.challenge_header is not None:
                ev.challenges = [SipHeader(body = result.challenge_header)]
            self.uaA.recvEvent(ev)
            self.state = CCStateDead
            return 'challenge'
        self.uaA.recvEvent(CCEventFail((403, 'Auth Failed')))
        self.state = CCStateDead
        return 'reject'

    def _late_offer_setup(self, rcfg, req, auth, authenticator):
        """(Late offer, draft section 13, UAS side): when the accepted
        INVITE is OFFERLESS (exactly-empty body on the wire) and
        authenticated with qop=auth-int under a realm with
        late_offer=yes, create the per-dialog late-offer state on uaA
        (the 2xx that carries the SDP late offer gets an
        Authentication-Info with the accepted INVITE credentials
        unmodified + offer-proof; the dialog ACK is verified:
        credentials byte-identical to the INVITE, exactly one
        answer-proof, no stale/duplicate/foreign proof -- fail closed,
        no silent fallback).  Ineligible INVITEs (pre-offered,
        qop=auth, disabled realm) run as baseline."""
        if not rcfg.get('late_offer'):
            return
        if getattr(req, 'wire_body_octets', b'') != b'':
            return   # a pre-offered INVITE (any body): out of effect
        qop = auth.qop
        if isinstance(qop, (list, tuple)):
            qop = qop[0] if qop else None
        if qop != 'auth-int':
            return   # the exactly-empty body must be integrity-bound
        from sippy.Security.Sip25519.late_offer import LateOfferUAS
        from sip25519_km.late_offer import parse_digest_params, \
            params_to_dict
        from sip25519_km.digest_ext import b64url_decode_canonical
        try:
            wire = auth.body if (auth.parsed == False
                                 and isinstance(auth.body, str)) \
                else str(auth)
            params = params_to_dict(parse_digest_params(wire))
            self.late_offer_sdp = rcfg.get('late_offer_sdp')
            self.uaA.late_offer_uas = LateOfferUAS(
                authenticator, params['algorithm'], wire,
                str(req.getHFBody('call-id')),
                req.getHFBody('from').getTag(),
                req.getHFBody('cseq').getCSeqNum(),
                str(req.getRURI()),
                params['realm'], params['nonce'], params['nc'],
                params['cnonce'], params.get('username') or '',
                params['response'], 'auth-int',
                b64url_decode_canonical(params['client-pubkey']),
                authenticator.server_pubkey)
        except Exception:
            # A context that cannot be built must not break the call:
            # the extension stays out of effect (baseline 2xx).
            self.late_offer_sdp = None

    def _sip25519_e4(self, rcfg, event, auth):
        """Handle an R25519 prechallenge (draft 9.1).

        A solicitation is not authentication: it carries only algorithm and
        one client-challenge (canonical unpadded base64url, 16..64 octets).
        Any standard Digest parameter or other/duplicate extension is 400.
        Require exact wire framing before minting a nonce or server proof;
        missing wire facts, trailing octets and invalid Content-Length fail
        without side effects.

        This endpoint is the UAS, so a valid solicitation receives 401, not
        407. Bind the proof to the actual method/URI, configured realm,
        fresh nonce, raw qop list, server key and client-challenge. Never
        echo client-challenge or invent a proof-required wire parameter.
        No trust check, RADIUS, forwarding or failure-budget charge occurs.
        Without Authorization, the ordinary unsigned challenge remains
        available as permitted by local policy and draft 9.1.
        """
        from sippy.Security.Sip25519.config import R25519_ALGO
        req = event.request
        # Apply the authenticated path's framing gate before nonce/proof
        # side effects. Missing wire facts and ambiguous bodies fail closed
        # without importing Ristretto.
        if getattr(req, 'wire_bytes', None) is None:
            self.uaA.recvEvent(CCEventFail((400, 'Bad Request')))
            self.state = CCStateDead
            return 'e4-400'
        if not req.wire_framing_ok or req.wire_trailing != 0:
            self.uaA.recvEvent(CCEventFail((400, 'Bad Request')))
            self.state = CCStateDead
            return 'e4-400'
        try:
            from sippy.Security.Sip25519.digest_ext import (
                DigestExtError, get_ext_params, decode_client_challenge)
            from sippy.Security.Sip25519 import ristretto_schnorr
        except Exception:
            # Cannot happen for a successfully configured R realm (the
            # config-time import already proved the primitives exist);
            # fail closed without leaking a traceback to the wire.
            self.uaA.recvEvent(CCEventFail((500, 'Internal Server Error')))
            self.state = CCStateDead
            return 'e4-500'
        rauth = None
        for a in rcfg['authenticators']:
            if a.algorithm == R25519_ALGO:
                rauth = a
                break
        # strict allowed-shape validation (400 on any
        # deviation; runs before proof construction).
        if any(value is not None for value in (
                auth.username, auth.uri, auth.realm, auth.nonce, auth.response,
                auth.qop, auth.cnonce, auth.nc)):
            self.uaA.recvEvent(CCEventFail((400, 'Bad Request')))
            self.state = CCStateDead
            return 'e4-400'
        ext_names = [name.lower() for name, _v in (auth.otherparams or [])]
        if ext_names != ['client-challenge']:
            # Exactly one client-challenge and nothing else: covers
            # missing, duplicate, and any foreign extension parameter
            # (server-pubkey / client-pubkey / server-response /
            # unknown).  The SipAuthorization parser collapses duplicate
            # STANDARD parameters (last wins) so those are covered by
            # the field checks above; duplicate extension parameters
            # are exposed here as repeated entries.
            self.uaA.recvEvent(CCEventFail((400, 'Bad Request')))
            self.state = CCStateDead
            return 'e4-400'
        try:
            params = get_ext_params(auth)   # duplicates -> DigestExtError
            cc = decode_client_challenge(params['client-challenge'])
        except DigestExtError:
            self.uaA.recvEvent(CCEventFail((400, 'Bad Request')))
            self.state = CCStateDead
            return 'e4-400'
        try:
            header, _token = rauth.build_challenge(
                method = req.getMethod(), request_uri = str(req.getRURI()),
                client_challenge = cc)
        except Exception:
            # Contract/crypto failure must not leak a traceback to the
            # wire (secret-safe).
            self.uaA.recvEvent(CCEventFail((500, 'Internal Server Error')))
            self.state = CCStateDead
            return 'e4-500'
        ev = CCEventFail((401, 'Unauthorized'))
        ev.challenges = [SipHeader(body = header)]
        self.uaA.recvEvent(ev)
        self.state = CCStateDead
        return 'e4-challenge'

    def _sip25519_challenge(self, rcfg):
        """401 advertising the target realm's
        sip25519 challenge(s).  Used when an Authorization arrives for a
        different realm than the request target on a local realm: the
        call is never handed to RADIUS."""
        ev = CCEventFail((401, 'Unauthorized'))
        ev.challenges = [SipHeader(body = a.build_challenge()[0])
                         for a in rcfg['authenticators']]
        self.uaA.recvEvent(ev)
        self.state = CCStateDead
        return 'challenge'

    def rDone(self, results):
        # Check that we got necessary result from Radius
        if len(results) != 2 or results[1] != 0:
            if isinstance(self.uaA.state, self.uaA.UasStateTrying):
                if self.challenge != None:
                    event = CCEventFail((401, 'Unauthorized'))
                    event.extra_header = self.challenge
                    # (mixed realms): advertise the sip25519
                    # challenge(s) on the same 401 via the live event
                    # mechanism (classic behavior is unchanged -- this
                    # list is only ever set on calls to sip25519 mixed
                    # realms).
                    if self.sip25519_challenges:
                        event.challenges = list(self.sip25519_challenges)
                else:
                    event = CCEventFail((403, 'Auth Failed'))
                self.uaA.recvEvent(event)
                self.state = CCStateDead
            return
        if self.global_config['acct_enable']:
            self.acctA = RadiusAccounting(self.global_config, 'answer', \
              send_start = self.global_config['start_acct_enable'], lperiod = \
              self.global_config.getdefault('alive_acct_int', None))
            self.acctA.ms_precision = self.global_config.getdefault('precise_acct', False)
            self.acctA.setParams(self.username, self.cli, self.cld, self.cId, self.remote_ip)
        else:
            self.acctA = FakeAccounting()
        # Check that uaA is still in a valid state, send acct stop
        if not isinstance(self.uaA.state, self.uaA.UasStateTrying):
            self.acctA.disc(self.uaA, MonoTime(), 'caller')
            return
        cli = [x[1][4:] for x in results[0] if x[0] == 'h323-ivr-in' and x[1].startswith('CLI:')]
        if len(cli) > 0:
            self.cli = cli[0]
            if len(self.cli) == 0:
                self.cli = None
        caller_name = [x[1][5:] for x in results[0] if x[0] == 'h323-ivr-in' and x[1].startswith('CNAM:')]
        if len(caller_name) > 0:
            self.caller_name = caller_name[0]
            if len(self.caller_name) == 0:
                self.caller_name = None
        credit_time = [x for x in results[0] if x[0] == 'h323-credit-time']
        if len(credit_time) > 0:
            credit_time = int(credit_time[0][1])
        else:
            credit_time = None
        if not '_static_routes' in self.global_config:
            routing = [x for x in results[0] if x[0] == 'h323-ivr-in' and x[1].startswith('Routing:')]
            if len(routing) == 0:
                self.uaA.recvEvent(CCEventFail((500, 'Internal Server Error (2)')))
                self.state = CCStateDead
                return
            routing = [B2BRoute(x[1][8:]) for x in routing]
        elif self.req_source == SRC_PROXY and SRC_PROXY in self.global_config['_static_routes']:
            routing = [self.global_config['_static_routes'][SRC_PROXY].getCopy(),]
        else:
            routing = [self.global_config['_static_routes'][''].getCopy(),]
        rnum = 0
        for oroute in routing:
            rnum += 1
            max_credit_time = self.global_config.getdefault('max_credit_time', None)
            oroute.customize(rnum, self.cld, self.cli, credit_time, self.pass_headers, \
              max_credit_time)
            if oroute.credit_time == 0 or oroute.expires == 0:
                continue
            self.routes.append(oroute)
            #print('Got route:', oroute.hostport, oroute.cld)
        if len(self.routes) == 0:
            self.uaA.recvEvent(CCEventFail((500, 'Internal Server Error (3)')))
            self.state = CCStateDead
            return
        self.state = CCStateARComplete
        self.placeOriginate(self.routes.pop(0))

    def placeOriginate(self, oroute):
        cId, cli, cld, body, auth, caller_name = self.eTry.getData()
        # (Late offer, draft 13): when the A-leg INVITE was OFFERLESS
        # (there is no caller media to forward) and the realm provides
        # a default offer, the B-leg originates with that default offer
        # so the remote endpoint answers and the A-leg 2xx can carry
        # the actual SDP late offer (the caller then answers in the
        # dialog ACK).
        if body is None and \
          getattr(self, 'late_offer_sdp', None) is not None:
            from sippy.MsgBody import MsgBody
            body = MsgBody(self.late_offer_sdp, 'application/sdp')
        cld = oroute.cld
        self.huntstop_scodes = oroute.params.get('huntstop_scodes', ())
        if 'static_tr_out' in self.global_config:
            cld = re_replace(self.global_config['static_tr_out'], cld)
        UA_kwa = {}
        if oroute.hostport == DST_SIP_UA:
            host = self.source[0]
            nh_address, same_af = self.source, True
        if oroute.hostport == DST_WSS_UA:
            host = self.req_target.host
            (nh_address, nh_transport), same_af = self.req_target.getTAddr(), True
            UA_kwa['nh_transport'] = nh_transport
        else:
            host = oroute.hostonly
            nh_address, same_af = oroute.getNHAddr(self.source)
        if not oroute.forward_on_fail and self.global_config['acct_enable']:
            self.acctO = RadiusAccounting(self.global_config, 'originate', \
              send_start = self.global_config['start_acct_enable'], lperiod = \
              self.global_config.getdefault('alive_acct_int', None))
            self.acctO.ms_precision = self.global_config.getdefault('precise_acct', False)
            self.acctO.setParams(oroute.params.get('bill-to', self.username), oroute.params.get('bill-cli', oroute.cli), \
              oroute.params.get('bill-cld', cld), self.cId, host)
        else:
            self.acctO = None
        self.acctA.credit_time = oroute.credit_time
        conn_handlers = [self.oConn]
        disc_handlers = []
        if not oroute.forward_on_fail and self.global_config['acct_enable']:
            disc_handlers.append(self.acctO.disc)
        self.uaO = UA(self.global_config, self.recvEvent, oroute.user, oroute.passw, nh_address, oroute.credit_time, tuple(conn_handlers), \
          tuple(disc_handlers), tuple(disc_handlers), dead_cbs = (self.oDead,), expire_time = oroute.expires, \
          no_progress_time = oroute.no_progress_expires, extra_headers = oroute.extra_headers, **UA_kwa)
        self.uaO.pass_auth = oroute.pass_auth
        self.uaO.local_ua = self.global_config['_uaname']
        # Attach the sip25519 UAC credential for this
        # outbound route when configured.  The peer (for the peer-pin
        # trust lookup) is the route destination host.  When absent the
        # UAC is inactive and classic behavior is unchanged.
        sip25519_uac_cfg = self.global_config.getdefault('_sip25519_uac', None)
        # The pin-lookup peer is the NEXT HOP (the entity that issues the
        # challenge): the route destination host, falling back to the
        # UA-level host for local-destination routes.
        sip25519_peer = oroute.hostonly or host
        if sip25519_uac_cfg is not None and sip25519_peer is not None \
          and not oroute.pass_auth:
            from sippy.Security.Sip25519.auth_flow import Sip25519UACAdapter
            try:
                self.uaO.setSip25519(Sip25519UACAdapter(
                    sip25519_uac_cfg['registry'], sip25519_uac_cfg['pins'],
                    sip25519_uac_cfg['client_secret'], str(sip25519_peer),
                    username = sip25519_uac_cfg['username'],
                    # The file-based local proof policy flows
                    # through the INVITE originate path (no wire
                    # signaling); ignored by the X25519 strategies.
                    require_server_proof = sip25519_uac_cfg[
                        'require_server_proof']))
            except Exception:
                # A misconfigured credential must not break classic
                # originate: leave the UAC inactive for this route.
                self.uaO.setSip25519(None)
            # (Late offer, draft 13): the UAC-side opt-in applies to
            # every outbound sip25519 leg of this route (offerless
            # INVITEs use qop=auth-int, the 2xx offer-proof is verified
            # before the SDP, and the dialog ACK carries the answer-
            # proof; fail closed).
            if self.global_config.getdefault(
                  '_sip25519_uac_late_offer', False):
                self.uaO.setLateOffer(True)
        self.uaO.no_reply_time = oroute.no_reply_expires
        if self.source != oroute.params.get('outbound_proxy', None):
            self.uaO.outbound_proxy = oroute.params.get('outbound_proxy', None)
        if self.rtp_proxy_session != None and oroute.params.get('rtpp', True):
            self.uaO.on_local_sdp_change = self.rtp_proxy_session.on_caller_sdp_change
            self.uaO.on_remote_sdp_change = self.rtp_proxy_session.on_callee_sdp_change
            if not nh_address[0].endswith('.invalid'):
                self.rtp_proxy_session.caller.raddress = nh_address
            elif oroute.hostport == DST_WSS_UA:
                self.rtp_proxy_session.caller.raddress = self.global_config['_wss_server'].getSIPaddr()[0]
            if body is not None:
                body = body.getCopy()
            self.proxied = True
        if '_allowed_pts' in self.global_config:
            prev_orc = self.uaO.on_remote_sdp_change
            if prev_orc is not None:
                prev_orc = WeakMethod(prev_orc)
            self.uaO.on_remote_sdp_change = partial(self.filter_SDP, prev_orc=prev_orc)
        self.uaO.kaInterval = self.global_config['keepalive_orig']
        if 'group_timeout' in oroute.params:
            timeout, skipto = oroute.params['group_timeout']
            Timeout(self.group_expires, timeout, 1, skipto)
        if self.global_config.getdefault('hide_call_id', False):
            cId = SipCallId(md5(str(cId).encode()).hexdigest() + ('-b2b_%d' % oroute.rnum))
        else:
            cId += '-b2b_%d' % oroute.rnum
        event = CCEventTry((cId, oroute.cli, cld, body, auth, \
          oroute.params.get('caller_name', self.caller_name)))
        if self.eTry.max_forwards != None:
            event.max_forwards = self.eTry.max_forwards - 1
            if event.max_forwards <= 0:
                self.uaA.recvEvent(CCEventFail((483, 'Too Many Hops')))
                self.state = CCStateDead
                return
        event.reason_rfc3326 = self.eTry.reason_rfc3326
        po_proc = oroute.params.get('po_proc', None)
        if po_proc is not None:
            po_proc(self, event)
        self.uaO.recvEvent(event)

    def disconnect(self, rtime = None, origin = None, media_index = None):
        if origin == 'media_timeout' and self.rtp_proxy_session is not None:
            self.rtp_proxy_session.media_timeout_index = media_index
        self.uaA.disconnect(rtime = rtime, origin = origin)

    def oConn(self, ua, rtime, origin):
        if self.acctO != None:
            self.acctO.conn(ua, rtime, origin)

    def aConn(self, ua, rtime, origin):
        self.state = CCStateConnected
        self.acctA.conn(ua, rtime, origin)

    def aDisc(self, ua, rtime, origin, result = 0):
        if self.state == CCStateWaitRoute and self.auth_proc != None:
            self.auth_proc.cancel()
            self.auth_proc = None
        if self.uaO != None and self.state != CCStateDead:
            self.state = CCStateDisconnecting
        else:
            self.state = CCStateDead
        if self.acctA != None:
            self.acctA.disc(ua, rtime, origin, result)
        self.rtp_proxy_session = None

    def aDead(self, ua):
        if (self.uaO == None or isinstance(self.uaO.state, self.uaA.UaStateDead)):
            if self.global_config['_cmap'].debug_mode:
                print('garbadge collecting', self)
            self.acctA = None
            self.acctO = None
            self.global_config['_cmap'].ccmap.remove(self)

    def oDead(self, ua):
        if ua == self.uaO and isinstance(self.uaA.state, self.uaA.UaStateDead):
            if self.global_config['_cmap'].debug_mode:
                print('garbadge collecting', self)
            self.acctA = None
            self.acctO = None
            self.global_config['_cmap'].ccmap.remove(self)

    def group_expires(self, skipto):
        if self.state != CCStateARComplete or len(self.routes) == 0 or self.routes[0][0] > skipto or \
          (not isinstance(self.uaA.state, self.uaA.UasStateTrying) and not isinstance(self.uaA.state, self.uaA.UasStateRinging)):
            return
        # When the last group in the list has timeouted don't disconnect
        # the current attempt forcefully. Instead, make sure that if the
        # current originate call leg fails no more routes will be
        # processed.
        if skipto == self.routes[-1][0] + 1:
            self.routes = []
            return
        while self.routes[0][0] != skipto:
            self.routes.pop(0)
        self.uaO.disconnect()

# ---------------------------------------------------------------------------
# Config-driven key rotation/revocation.
#
# _build_sip25519_realms(global_config) builds the per-realm sip25519
# runtime config (authenticators with FRESH nonce MAC keys + fresh
# nonce/replay/cache state per (realm, algorithm)); it is used at start
# up AND by the live reload.  sip25519_reload_config() validates a newly
# parsed config and atomically swaps it in; when the new config is
# invalid the previous configuration is kept (fail-closed, secret-free
# error).  When a realm's long-term server key and algorithm set are
# unchanged the existing authenticator is reused (nonce/replay state
# stays valid; only the trust store is swapped in) so that a cached
# ACCEPT is re-checked against the NEW trust on retransmission (the
# revocation path).  When the server key changes the authenticator is
# rebuilt, so outstanding nonces from the old key/MAC are rejected
# cleanly (unknown nonce), never accepted.
# ---------------------------------------------------------------------------

def _sip25519_bool_option(global_config, section, key):
    """Parse a yes/no option from a config section (fail-closed on a
    malformed value)."""
    from sippy.Security.Sip25519.config import Sip25519ConfigError, \
        _section_value
    raw = _section_value(global_config, section, key)
    if raw == '':
        return False
    if raw.lower() in ('1', 'yes', 'true', 'on'):
        return True
    if raw.lower() in ('0', 'no', 'false', 'off'):
        return False
    raise Sip25519ConfigError('malformed [%s] option: %s=%r (expected '
                              'yes/no)' % (section, key, raw))

def _sip25519_uac_late_offer(global_config):
    """UAC-side late-offer (draft section 13) opt-in from the shared
    [sip25519] section: when enabled, the outbound sip25519 legs force
    qop=auth-int for offerless INVITEs, verify the 2xx offer-proof
    before applying the SDP, and answer the dialog ACK with the INVITE
    credentials unmodified + answer-proof (fail closed)."""
    return _sip25519_bool_option(global_config, 'sip25519', 'late_offer')

def _sip25519_late_offer_opts(global_config):
    """Late-offer (draft section 13) per-realm policy options, read from
    the SAME [sip25519] / [sip25519.<realm>] sections as the realm
    config (shared [sip25519] values apply to every realm in its
    'realm' list; a per-realm section overrides):
      late_offer=yes|no       (default no) -- the UAS attaches the
                          offer-proof to a 2xx SDP late offer for an
                          eligible offerless authenticated INVITE and
                          verifies the dialog-ACK answer-proof;
      late_offer_sdp_file=<p> -- file with the default SDP offer the
                          B-leg originates with when the A-leg INVITE is
                          offerless (absent -> no late offer can be
                          generated on this route even with
                          late_offer=yes).
    Returns {realm: {'late_offer': bool, 'late_offer_sdp': str|None}}.
    Configuration errors raise Sip25519ConfigError (startup failure)."""
    from sippy.Security.Sip25519.config import (
        Sip25519ConfigError, _section_value)
    def read(section):
        lo = _sip25519_bool_option(global_config, section, 'late_offer')
        sdp_file = _section_value(global_config, section,
                                  'late_offer_sdp_file')
        sdp = None
        if sdp_file:
            try:
                with open(sdp_file, 'r') as f:
                    sdp = f.read()
            except OSError as e:
                raise Sip25519ConfigError(
                    'cannot read sip25519 late_offer_sdp_file %s: %s'
                    % (sdp_file, e.strerror))
            if not sdp.strip():
                raise Sip25519ConfigError(
                    'sip25519 late_offer_sdp_file %s is empty' % sdp_file)
        return {'late_offer': lo, 'late_offer_sdp': sdp}
    opts = {}
    try:
        has_master = global_config.has_section('sip25519')
    except Exception:
        has_master = False
    if has_master:
        shared = read('sip25519')
        realm_list = _section_value(global_config, 'sip25519', 'realm')
        for realm in realm_list.replace(',', ' ').split():
            if realm:
                opts[realm.lower()] = dict(shared)
    try:
        sections = global_config.sections()
    except Exception:
        sections = []
    for section in sections:
        if not section.startswith('sip25519.'):
            continue
        realm = section[len('sip25519.'):]
        if not realm:
            continue
        if global_config.has_option(section, 'late_offer') \
          or global_config.has_option(section, 'late_offer_sdp_file'):
            opts[realm.lower()] = read(section)
    return opts

def _build_sip25519_realms(global_config):
    from sippy.Security.Sip25519.config import (
        sip25519_uas_realms, Sip25519ConfigError, R25519_ALGO)
    import secrets
    from sippy.Security.Sip25519 import x25519_algs, x25519_hmac_algs
    from sippy.Security.Sip25519.registry import STATUS_IMPLEMENTED
    from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
    from sippy.Security.Sip25519.auth_flow import (
        Sip25519Authenticator, ReplayState, TransactionResultCache)
    realms = {}
    # Late-offer policy options (draft section 13) for the sip25519
    # realms (absent -> disabled; the classic behavior is unchanged;
    # options on a realm that is not a sip25519 realm are inert).
    lo_opts = _sip25519_late_offer_opts(global_config)
    try:
        for realm, rcfg in sip25519_uas_realms(global_config).items():
            # ONE authenticator per configured algorithm
            # (one challenge each).  Each authenticator gets
            # its own registry (only its algorithm is implemented in
            # it), its own FRESH random nonce MAC key (never the
            # long-term X25519 server secret; a reload/restart
            # invalidates outstanding nonces), and its own
            # nonce/replay/cache state, so nonce/replay state is never
            # shared across algorithm formulas.
            authenticators = []
            nonce_mac_keys = []
            for algo in rcfg['algos']:
                if algo == x25519_algs.ALGORITHM:
                    registry = x25519_algs.make_registry()
                elif algo == x25519_hmac_algs.ALGORITHM:
                    registry = x25519_hmac_algs.make_hmac_registry()
                elif algo == R25519_ALGO:
                    # Other algorithms do not require the Schnorr API.
                    try:
                        from sippy.Security.Sip25519 import \
                            ristretto_schnorr
                    except ImportError:
                        raise Sip25519ConfigError(
                            'sip25519 realm %s: %s requires eddsa with '
                            'Ristretto255 Schnorr support' % (realm, algo))
                    # Frozen registry with only the R25519 strategy
                    # (same contract as the X registries).
                    registry = ristretto_schnorr.make_r25519_registry()
                else:
                    raise Sip25519ConfigError(
                        'sip25519 realm %s: algorithm %s is not '
                        'implemented' % (realm, algo))
                strategy = registry.get(algo)
                if strategy is None or \
                  strategy.status != STATUS_IMPLEMENTED:
                    raise Sip25519ConfigError(
                        'sip25519 realm %s: algorithm %s is not '
                        'implemented' % (realm, algo))
                # Plan 7: the nonce MAC key is a FRESH random key
                # per (realm, algorithm) authenticator -- separate
                # from the X25519 server secret and from the other
                # authenticators' keys.
                nonce_mac_key = secrets.token_bytes(32)
                nonce_mac_keys.append(nonce_mac_key)
                codec = NonceCodec(mac_key = nonce_mac_key)
                table = LiveNonceTable()
                replay = ReplayState()
                cache = TransactionResultCache()
                authenticators.append(Sip25519Authenticator(
                    realm, rcfg['server_secret'], registry,
                    rcfg['trust'], codec, table, replay,
                    result_cache = cache, algorithm = algo))
            realms[realm] = dict(rcfg,
                authenticator = authenticators[0],
                server_pubkey = authenticators[0].server_pubkey,
                authenticators = tuple(authenticators),
                nonce_mac_key = nonce_mac_keys[0],
                nonce_mac_keys = tuple(nonce_mac_keys))
    except Sip25519ConfigError:
        raise
    except Exception as exception:
        raise Sip25519ConfigError('sip25519 configuration: %s' % exception)
    for realm, rcfg in realms.items():
        o = lo_opts.get(realm)
        if o is not None:
            rcfg['late_offer'] = o['late_offer']
            rcfg['late_offer_sdp'] = o['late_offer_sdp']
        else:
            rcfg['late_offer'] = False
            rcfg['late_offer_sdp'] = None
    return realms

def sip25519_reload_config(global_config, new_config):
    """Atomically swap the running sip25519 configuration.

    new_config is a FRESHLY parsed MyConfigParser holding the new
    [sip25519] / [sip25519.<realm>] sections (a section removed from
    the new file is genuinely removed -- no merge with the old file).
    Validation is complete before any swap: when the new config is
    invalid, the running configuration is kept untouched and
    (False, secret-free error) is returned.  On success the new realms
    are installed (atomic dict swap; the UAS gate reads the dict on
    every request) and (True, summary) is returned.  For a realm whose
    long-term server key and algorithm set are unchanged the existing
    authenticator is reused (its nonce MAC key / nonce / replay / cache
    state stay valid) and only its trust store is swapped in -- a
    cached ACCEPT is then re-checked against the NEW trust on
    retransmission (the revocation path).  A changed server key
    gets a rebuilt authenticator: outstanding nonces minted under the
    old key/MAC are unknown to the fresh nonce table and are rejected
    cleanly (never accepted).

    Neither return value nor log line ever contains key material.
    """
    from sippy.Security.Sip25519.config import (
        Sip25519ConfigError, sip25519_uac_config)
    try:
        new_realms = _build_sip25519_realms(new_config)
        new_uac = sip25519_uac_config(new_config)
    except Sip25519ConfigError as e:
        return (False, 'sip25519 reload failed, keeping previous '
                       'configuration: %s' % e)
    except Exception as e:
        return (False, 'sip25519 reload failed, keeping previous '
                       'configuration: %s' % e)
    old_realms = global_config.getdefault('_sip25519_realms', None) or {}
    for realm, nrcfg in new_realms.items():
        orc = old_realms.get(realm)
        if orc is not None \
          and orc.get('server_secret') == nrcfg['server_secret'] \
          and orc.get('algos') == nrcfg['algos']:
            nrcfg['authenticator'] = orc['authenticator']
            nrcfg['authenticators'] = orc['authenticators']
            nrcfg['nonce_mac_key'] = orc['nonce_mac_key']
            nrcfg['nonce_mac_keys'] = orc['nonce_mac_keys']
            for a in orc['authenticators']:
                a.trust = nrcfg['trust']
    global_config['_sip25519_realms'] = new_realms
    global_config['_sip25519_uac'] = new_uac
    global_config['_sip25519_uac_late_offer'] = \
        _sip25519_uac_late_offer(new_config)
    return (True, 'sip25519 reload ok: %d realm(s)' % len(new_realms))

class CallMap(object):
    ccmap = None
    el = None
    debug_mode = False
    safe_restart = False
    safe_stop = False
    global_config = None
    proxy = None
    #rc1 = None
    #rc2 = None

    def __init__(self, global_config):
        self.global_config = global_config
        self.ccmap = []
        self.el = Timeout(self.GClector, 60, -1)
        # Opt-in sip25519 local/mixed realms.  Empty by
        # default -> the classic Digest/RADIUS behavior is unchanged.
        # Stored on the config namespace so CallController can reach it.
        # The builder is shared with the
        # live reload (sip25519_reload_config).
        global_config['_sip25519_realms'] = _build_sip25519_realms(
            global_config)
        # Opt-in sip25519 UAC client credential + peer pins.
        # None by default -> the classic Digest behavior is unchanged.
        # The client key is loaded into memory only and never logged.
        from sippy.Security.Sip25519.config import (
            sip25519_uac_config, Sip25519ConfigError)
        try:
            global_config['_sip25519_uac'] = sip25519_uac_config(global_config)
        except Sip25519ConfigError:
            raise
        except Exception as exception:
            raise Sip25519ConfigError('sip25519 uac configuration: %s' % exception)
        # UAC-side late-offer (draft section 13) opt-in (default off).
        global_config['_sip25519_uac_late_offer'] = \
            _sip25519_uac_late_offer(global_config)
        # SIGHUP keeps the historical, unconditional
        # disconnect-all semantics (operator-visible signal semantics
        # must not depend on whether a sip25519 section is present).
        # The live reload is exposed through the management CLI
        # (SimpleAPI 'sip25519_reload' command) and the
        # CallMap.sip25519_reload API.
        Signal(SIGHUP, self.discAll, SIGHUP)
        Signal(SIGUSR2, self.toggleDebug, SIGUSR2)
        Signal(SIGPROF, self.safeRestart, SIGPROF)
        Signal(SIGTERM, self.safeStop, SIGTERM)
        #gc.disable()
        #gc.set_debug(gc.DEBUG_STATS)
        #gc.set_threshold(0)
        #print(gc.collect())

    def remoteIPAuth(self, stran):
        aips = self.global_config.getdefault('_accept_ips', None)
        if stran[1] == 'wss':
            req_source = SRC_WSS
        elif self.proxy is not None and self.proxy.destination == stran:
            req_source = SRC_PROXY
        else:
            req_source = stran[0][0]
        return req_source if (aips is None or req_source in aips) else None

    def sip25519_reload(self, cfg_file):
        """Live reload of the [sip25519] trust/pin configuration.

        Parses cfg_file with a FRESH MyConfigParser (no merge: a section
        removed from the new file is genuinely gone), validates it
        completely, then atomically swaps the running configuration via
        sip25519_reload_config().  A failed load keeps the previous
        configuration untouched (fail-closed).  Returns (ok, secret-free
        summary); key material is never logged.  In-flight challenges
        survive only when the long-term server key is unchanged (the
        authenticator is reused); a changed server key means fresh nonce
        state, so outstanding old-key nonces are rejected cleanly.
        """
        from sippy.MyConfigParser import MyConfigParser
        # Fail-closed and exception-safe: any failure (unreadable file,
        # invalid config, ...) keeps the previous configuration and is
        # reported secret-free to the log and the caller (ok=False, msg).
        # This method never raises, so no caller (CLI command, operator
        # script) can crash or stop the event loop through it.
        try:
            new_config = MyConfigParser()
            new_config.read(cfg_file)
            ok, msg = sip25519_reload_config(self.global_config, new_config)
        except Exception as e:
            ok, msg = (False, 'sip25519 reload failed, keeping previous '
                            'configuration: %s' % e)
        # Secret-free log line (b2bua logging path: logger.write).
        self.global_config['_sip_logger'].write(msg)
        return (ok, msg)

    def recvRequest(self, req, sip_t):
        try:
            to_tag = req.getHFBody('to').getTag()
        except Exception as exception:
            dump_exception('can\'t parse SIP request', extra = req)
            return (None, None, None)
        if to_tag != None:
            # Request within dialog, but no such dialog
            return (req.genResponse(481, 'Call Leg/Transaction Does Not Exist'), None, None)
        if req.getMethod() == 'INVITE':
            if self.safe_restart or self.safe_stop:
                return (req.genResponse(503, 'Service Unavailable (restarting)'), None, None)
            # New dialog
            if req.countHFs('via') > 1:
                via = req.getHFBody('via', 1)
            else:
                via = req.getHFBody('via', 0)
            stran = req.getSource(ver=2)

            # First check if request comes from IP that
            # we want to accept our traffic from
            req_source = self.remoteIPAuth(stran)
            if req_source is None:
                resp = req.genResponse(403, 'Forbidden')
                return (resp, None, None)

            source, transport = stran
            remote_ip = via.getTAddr()[0] if req_source != SRC_WSS else source[0]

            challenge = None
            sip25519_challenges = []
            if self.global_config['auth_enable']:
                # Prepare challenge if no authorization header is present.
                # Depending on configuration, we might try remote ip auth
                # first and then challenge it or challenge immediately.
                sip25519_rcfg = None
                if self.global_config.getdefault('_sip25519_realms', None) \
                  and req.countHFs('authorization') == 0:
                    sip25519_rcfg = self.global_config['_sip25519_realms'].get(req.getRURI().host.lower())
                    if sip25519_rcfg is not None:
                        # One WWW-Authenticate per configured sip25519
                        # algorithm.  build_challenge() also mints
                        # and records the nonce, so the challenge and the
                        # nonce state stay in sync.
                        for authenticator in sip25519_rcfg['authenticators']:
                            sip25519_challenges.append(
                                SipHeader(body = authenticator.build_challenge()[0]))
                if self.global_config['digest_auth'] and \
                  req.countHFs('authorization') == 0:
                    challenge = SipHeader(name = 'www-authenticate')
                    challenge.getBody().realm = req.getRURI().host
                # A realm configured 'local' challenges
                # immediately with the sip25519 algorithm(s) and never
                # contacts RADIUS.
                if sip25519_rcfg is not None and \
                  sip25519_rcfg['mode'] == 'local' and \
                  req.countHFs('authorization') == 0:
                    resp = req.genResponse(401, 'Unauthorized')
                    for hf in sip25519_challenges:
                        resp.appendHeader(hf)
                    return (resp, None, None)
                # Send challenge immediately if digest is the
                # only method of authenticating
                if challenge != None and self.global_config.getdefault('digest_auth_only', False):
                    resp = req.genResponse(401, 'Unauthorized')
                    # mixed realm: offer the sip25519 algorithm(s) on the
                    # same 401
                    for hf in sip25519_challenges:
                        resp.appendHeader(hf)
                    resp.appendHeader(challenge)
                    return (resp, None, None)
            pass_headers = []
            for header in self.global_config['_pass_headers']:
                hfs = req.getHFs(header)
                if len(hfs) > 0:
                    pass_headers.extend(hfs)
            req_target = req.getRURI()
            cc = CallController(remote_ip, source, req_source, req_target, self.global_config, pass_headers)

            if '_pre_auth_proc' in self.global_config:
                self.global_config['_pre_auth_proc'](cc, req)

            cc.challenge = challenge
            cc.sip25519_challenges = sip25519_challenges if sip25519_challenges else None
            rval = cc.uaA.recvRequest(req, sip_t)
            self.ccmap.append(cc)
            return rval
        if self.proxy != None and req.getMethod() in ('REGISTER', 'SUBSCRIBE'):
            return self.proxy.recvRequest(req)
        if req.getMethod() in ('NOTIFY', 'PING'):
            # Whynot?
            return (req.genResponse(200, 'OK'), None, None)
        return (req.genResponse(501, 'Not Implemented'), None, None)

    def discAll(self, signum = None):
        if signum != None:
            print('Signal %d received, disconnecting all calls' % signum)
        for cc in tuple(self.ccmap):
            cc.disconnect()

    def toggleDebug(self, signum):
        if self.debug_mode:
            print('Signal %d received, toggling extra debug output off' % signum)
        else:
            print('Signal %d received, toggling extra debug output on' % signum)
        self.debug_mode = not self.debug_mode

    def safeRestart(self, signum):
        print('Signal %d received, scheduling safe restart' % signum)
        self.safe_restart = True

    def safeStop(self, signum):
        print('Signal %d received, scheduling safe stop' % signum)
        self.discAll(signum)
        self.safe_stop = True
        self.global_config['_executeStop_count'] = 0
        self.er_timer = Timeout(self.executeStop, 0.5, -1)

    def getActiveCalls(self):
        return tuple(x for x in self.ccmap if x.state in (CCStateConnected, CCStateARComplete))

    def executeStop(self):
        if not self.safe_stop:
            return
        self.global_config['_executeStop_count'] += 1
        acalls = self.getActiveCalls()
        nactive = len(acalls)
        print('[%d]: executeStop is invoked, %d calls in map, %d active' % \
          (self.global_config['_my_pid'], len(self.ccmap), nactive))
        if self.global_config['_executeStop_count'] >= 5 and nactive > 0:
            print('executeStop: some sessions would not die, forcing exit:')
            for cc in acalls:
                print('\t' + str(cc))
            nactive = 0
        if nactive > 0:
            return
        self.er_timer.cancel()
        del self.er_timer
        sys.stdout.flush()
        sys.stderr.flush()
        ED2.breakLoop()
        return

    def GClector(self):
        print('GC is invoked, %d calls in map' % len(self.ccmap))
        if self.debug_mode:
            print(self.global_config['_sip_tm'].tclient, self.global_config['_sip_tm'].tserver)
            for cc in tuple(self.ccmap):
                try:
                    print(cc.uaA.state, cc.uaO.state)
                except AttributeError:
                    print(None)
        else:
            print('[%d]: %d client, %d server transactions in memory' % \
              (os.getpid(), len(self.global_config['_sip_tm'].tclient), len(self.global_config['_sip_tm'].tserver)))
        if self.safe_restart:
            if len(self.getActiveCalls()) == 0:
                self.global_config['_sip_tm'].shutdown()
                os.chdir(self.global_config['_orig_cwd'])
                argv = [sys.executable,]
                argv.extend(self.global_config['_orig_argv'])
                os.execv(sys.executable, argv)
                # Should not reach this point!
            self.el.ival = 1
        #print(gc.collect())
        if len(gc.garbage) > 0:
            print(gc.garbage)

    def listActiveCalls(self):
        rr = []
        for cc in self.ccmap:
            r = [str(cc.cId), cc.state.sname]
            if cc.uaA != None:
                (_h, _p), _t = cc.uaA.getRAddr0()
                r.append((cc.uaA.state.sname, _t, _h, _p,
                          cc.uaA.getCLD(), cc.uaA.getCLI()))
            else:
                r.append(None)
            if cc.uaO != None:
                (_h, _p), _t = cc.uaA.getRAddr0()
                r.append((cc.uaO.state.sname, _t, _h, _p,
                         cc.uaO.getCLI(), cc.uaO.getCLD()))
            else:
                r.append(None)
            rr.append(tuple(r))
        return tuple(rr)

def reopen(signum, logfile):
    print('Signal %d received, reopening logs' % signum)
    fd = os.open(logfile, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    os.dup2(fd, sys.__stdout__.fileno())
    os.dup2(fd, sys.__stderr__.fileno())
    os.close(fd)

def usage(global_config, brief = False):
    print('usage: b2bua.py [--option1=value1] [--option2=value2] ... [--optionN==valueN]')
    if not brief:
        print('\navailable options:\n')
        global_config.options_help()
    sys.exit(1)

def main_func():
    global_config = MyConfigParser()
    global_config['digest_auth'] = True
    global_config['start_acct_enable'] = False
    global_config['keepalive_ans'] = 0
    global_config['keepalive_orig'] = 0
    global_config['auth_enable'] = True
    global_config['acct_enable'] = True
    global_config['_pass_headers'] = []
    global_config['_orig_argv'] = sys.argv[:]
    global_config['_orig_cwd'] = os.getcwd()
    try:
        opts, args = getopt.getopt(sys.argv[1:], 'fDl:p:d:P:L:s:a:t:T:k:m:A:ur:F:R:h:c:M:HC:W:x:',
          global_config.get_longopts())
    except getopt.GetoptError:
        usage(global_config)
    global_config['foreground'] = False
    global_config['pidfile'] = '/var/run/b2bua.pid'
    global_config['logfile'] = '/var/log/b2bua.log'
    global_config['b2bua_socket'] = '/var/run/b2bua.sock'
    global_config['_sip_address'] = SipConf.my_address
    global_config['_sip_port'] = SipConf.my_port
    global_config['_my_pid'] = os.getpid()
    rtp_proxy_clients = []
    writeconf = None
    for o, a in opts:
        if o == '-f':
            global_config['foreground'] = True
            continue
        if o == '-l':
            global_config.check_and_set('sip_address', a)
            continue
        if o == '-p':
            global_config.check_and_set('sip_port', a)
            continue
        if o == '-P':
            global_config.check_and_set('pidfile', a)
            continue
        if o == '-L':
            global_config.check_and_set('logfile', a)
            continue
        if o == '-s':
            global_config.check_and_set('static_route', a)
            continue
        if o == '-a':
            global_config.check_and_set('accept_ips', a)
            continue
        if o == '-D':
            global_config['digest_auth'] = False
            continue
        if o == '-A':
            acct_level = int(a.strip())
            if acct_level == 0:
                global_config['acct_enable'] = False
                global_config['start_acct_enable'] = False
            elif acct_level == 1:
                global_config['acct_enable'] = True
                global_config['start_acct_enable'] = False
            elif acct_level == 2:
                global_config['acct_enable'] = True
                global_config['start_acct_enable'] = True
            else:
                sys.__stderr__.write('ERROR: -A argument not in the range 0-2\n')
                usage(global_config, True)
            continue
        if o == '-t':
            global_config.check_and_set('static_tr_in', a)
            continue
        if o == '-T':
            global_config.check_and_set('static_tr_out', a)
            continue
        if o == '-k':
            ka_level = int(a.strip())
            if ka_level == 0:
                pass
            elif ka_level == 1:
                global_config['keepalive_ans'] = 32
            elif ka_level == 2:
                global_config['keepalive_orig'] = 32
            elif ka_level == 3:
                global_config['keepalive_ans'] = 32
                global_config['keepalive_orig'] = 32
            else:
                sys.__stderr__.write('ERROR: -k argument not in the range 0-3\n')
                usage(global_config, True)
        if o == '-m':
            global_config.check_and_set('max_credit_time', a)
            continue
        if o == '-u':
            global_config['auth_enable'] = False
            continue
        if o == '-r':
            global_config.check_and_set('rtp_proxy_client', a)
            continue
        if o == '-F':
            global_config.check_and_set('allowed_pts', a)
            continue
        if o == '-R':
            global_config.check_and_set('radiusclient.conf', a)
            continue
        if o == '-h':
            for a in a.split(','):
                global_config.check_and_set('pass_header', a)
            continue
        if o == '-x':
            global_config.check_and_set('pre_auth_proc', a)
            continue
        if o == '-c':
            global_config.check_and_set('b2bua_socket', a)
            continue
        if o == '-M':
            global_config.check_and_set('max_radiusclients', a)
            continue
        if o == '-H':
            global_config['hide_call_id'] = True
            continue
        if o in ('-C', '--config'):
            global_config.read(a.strip())
            # Record the config file for explicit management-CLI reloads.
            global_config['_sip25519_cfg_file'] = a.strip()
            continue
        if o.startswith('--'):
            global_config.check_and_set(o[2:], a)
            continue
        if o == '-W':
            writeconf = a.strip()
            continue

    if '_rtp_proxy_clients' in global_config:
        for a in global_config['_rtp_proxy_clients']:
            rtp_proxy_clients.append(a)

    if 'static_route' in global_config:
        global_config['_static_routes'] = {'':B2BRoute(global_config['static_route'])}
    elif not global_config['auth_enable']:
        sys.__stderr__.write('ERROR: static route should be specified when Radius auth is disabled\n')
        usage(global_config, True)

    if writeconf != None:
        global_config.write(open(writeconf, 'w'))

    if not global_config['foreground']:
        daemonize(logfile = global_config['logfile'])

    global_config['_sip_logger'] = SipLogger('b2bua')

    if global_config['auth_enable'] or global_config['acct_enable']:
        global_config['_radius_client'] = RadiusAuthorisation(global_config)
    global_config['_uaname'] = 'Sippy B2BUA (RADIUS)'

    global_config['_cmap'] = CallMap(global_config)

    clis = B2BSimpleAPI(global_config)

    if len(rtp_proxy_clients) > 0:
        global_config['_rtp_proxy_clients'] = []
        for address in rtp_proxy_clients:
            kwa = {'nsetup_f': clis.set_rtp_io_socket} if address.startswith('rtp.io:') else {}
            rtpc = Rtp_proxy_client(global_config, spath = address, **kwa)
            if not address.startswith('rtp.io:'):
                rtpc.notify_socket = global_config['b2bua_socket']
            global_config['_rtp_proxy_clients'].append(rtpc)

    if 'sip_proxy' in global_config:
        host_port = global_config['sip_proxy'].split(':', 1)
        if len(host_port) == 1:
            global_config['_sip_proxy'] = (host_port[0], 5060)
        else:
            global_config['_sip_proxy'] = (host_port[0], int(host_port[1]))
        global_config['_cmap'].proxy = StatefulProxy(global_config, global_config['_sip_proxy'])

    if global_config.getdefault('xmpp_b2bua_id', None) != None:
        global_config['_xmpp_mode'] = True
    stm = SipTransactionManager(global_config, global_config['_cmap'].recvRequest)

    if 'wss_socket' in global_config:
        parts = global_config['wss_socket'].split(':', 3)
        wss_laddr = (parts[0], int(parts[1]))
        wss_certfile = parts[2]
        wss_keyfile = parts[3]
        wss_opts = Wss_server_opts(wss_laddr, stm.handleIncoming, certfile=wss_certfile, keyfile=wss_keyfile)
        global_config['_wss_server'] = Wss_server(global_config, wss_opts)
        if 'static_route' in global_config and 'sip_proxy' in global_config:
            global_config['_static_routes'][SRC_PROXY] = B2BRoute(DST_WSS_UA)

    global_config['_sip_tm'] = stm
    global_config['_sip_tm'].nat_traversal = global_config.getdefault('nat_traversal', False)

    if 'ui' in global_config:
        from sippy.UI.Controller import UIController
        global_config['_ui_controller'] = UIController(global_config)

    if not global_config['foreground']:
        open(global_config['pidfile'], 'w').write(str(os.getpid()) + '\n')
        Signal(SIGUSR1, reopen, SIGUSR1, global_config['logfile'])

    try:
        ED2.loop()
    finally:
        if '_wss_server' in global_config:
            global_config['_wss_server'].shutdown()
        clis.shutdown()

if __name__ == '__main__':
    main_func()
