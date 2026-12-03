#!/usr/bin/env python
#
# Single-core microbenchmark (NOT part of the default test
# run; executed as a script).  Measures, per algorithm
# (X25519-HKDF-SHA256, X25519-HMAC-SHA256, R25519-SCHNORR-SHA256):
#   - UAS verify ops/s  : authenticator.verify() over a pool of fresh,
#     valid proofs (fresh nonce + unique transaction id each) -- the
#     build cost is excluded (pre-built pool, warmed up).
#   - UAC response build ops/s: one fresh challenge + one UAC
#     Authorization build per op (auth-int, body-bound).
# Fixed iteration counts; median of 5 blocks.  Single-threaded = per
# core.
# No optimisation work (measurement only).
#
# Usage: python tests/bench/bench_m5_st3.py [out.txt]
#
import os
import random
import statistics
import sys
import time

HERE = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, '..')))

from sippy.Security.Sip25519 import x25519_algs
from sippy.Security.Sip25519 import x25519_hmac_algs
from sippy.Security.Sip25519 import ristretto_schnorr as R
from sippy.Security.Sip25519.trust import PublicTrustStore, TrustEntry, \
    PeerPins
from sippy.Security.Sip25519.nonce_ext import NonceCodec, LiveNonceTable
from sippy.Security.Sip25519.auth_flow import (
    ReplayState, TransactionResultCache, Sip25519Authenticator,
    Sip25519UAC)
from tests.test_sip25519_r25519_uac import r_scalar

REALM = '127.0.0.1'
URI = 'sip:dst@127.0.0.1'
BODY = b'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n'
REQ_BYTES = ('INVITE %s SIP/2.0\r\n' % URI).encode() + \
    b'Via: SIP/2.0/UDP 127.0.0.1:60000;branch=z9hG4bKbench\r\n' + \
    b'From: <sip:alice@127.0.0.1>;tag=t1\r\n' + \
    b'To: <sip:dst@127.0.0.1>\r\n' + \
    b'Call-ID: bench@127.0.0.1\r\nCSeq: 1 INVITE\r\n\r\n'
XHKDF = x25519_algs.ALGORITHM
XHMAC = x25519_hmac_algs.ALGORITHM
R_ALGO = 'R25519-SCHNORR-SHA256'
ALGOS = (XHKDF, XHMAC, R_ALGO)
N_PER_BLOCK = 300
BLOCKS = 5
SEED = 20261121


def _registry(algo):
    if algo == R_ALGO:
        return R.make_r25519_registry()
    if algo == XHMAC:
        return x25519_hmac_algs.make_hmac_registry()
    return x25519_algs.make_registry()


def _derive_pubkey(algo, secret):
    if algo == R_ALGO:
        return R.derive_public_key(secret)
    return x25519_algs.derive_public_key(secret)


def _secret(rng, algo):
    if algo == R_ALGO:
        return r_scalar(rng)
    return rng.randbytes(32)


def _setup(algo, rng):
    reg = _registry(algo)
    trust = PublicTrustStore()
    client_secret = _secret(rng, algo)
    server_secret = _secret(rng, algo)
    cpk = _derive_pubkey(algo, client_secret)
    spk = _derive_pubkey(algo, server_secret)
    trust.add(TrustEntry(REALM, 'alice', cpk, algo))
    authn = Sip25519Authenticator(
        REALM, server_secret, reg, trust, NonceCodec(),
        LiveNonceTable(), ReplayState(),
        result_cache=TransactionResultCache(),
        algorithm=algo, qop_list=['auth', 'auth-int'])
    pins = PeerPins()
    pins.add_pin('127.0.0.1', spk)
    uac = Sip25519UAC(reg, pins, client_secret, username='alice')
    return authn, uac


def _build_proof(authn, uac, algo, rng):
    """One fresh valid auth-int proof (fresh nonce)."""
    if algo == R_ALGO:
        cc = rng.randbytes(32)
        ch, _tok = authn.build_challenge('INVITE', URI, cc)
        srv = dict(ch.otherparams).get('server-response')
        return uac.build_authorization_header(
            ch, '127.0.0.1', REALM, 'INVITE', URI, BODY,
            client_challenge=cc, server_response=srv,
            qop_list='auth,auth-int')
    ch, _tok = authn.build_challenge()
    return uac.build_authorization_header(
        ch, '127.0.0.1', REALM, 'INVITE', URI, BODY)


def _verify_pool(authn, uac, algo, rng, n):
    out = []
    for i in range(n):
        out.append((
            _build_proof(authn, uac, algo, rng),
            'bench-%s-%d' % (algo.replace('-', '_'), i)))
    return out


def _median_of_5(make_run):
    rates = []
    for b in range(BLOCKS):
        run = make_run(b)   # per-block prep (unmeasured) + run closure
        t0 = time.perf_counter()
        run()
        t1 = time.perf_counter()
        rates.append(N_PER_BLOCK / (t1 - t0))
    return statistics.median(rates)


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else None
    lines = []
    def emit(s=''):
        lines.append(s)
        print(s)
    emit('M5 ST3 T11 single-core microbenchmark (median of %d blocks x '
         '%d ops; fixed seed %d)' % (BLOCKS, N_PER_BLOCK, SEED))
    emit('targets [REC]: >=500 ops/s X25519 verify, >=200 ops/s R25519 '
         'verify (UAC build: no numeric target)')
    for i, algo in enumerate(ALGOS):
        rng = random.Random(SEED + 1000 * (i + 1))
        authn, uac = _setup(algo, rng)
        tag = algo.replace('-', '_')

        def vrun(b, _tag=tag):
            # Fresh valid proofs per block (unmeasured prep): each proof
            # has a fresh nonce and is verified exactly once.
            pool = _verify_pool(authn, uac, algo, rng, N_PER_BLOCK)

            def run():
                for j in range(N_PER_BLOCK):
                    r = authn.verify({
                        'authorization': pool[j][0],
                        'method': 'INVITE',
                        'request_uri': URI,
                        'body_octets': BODY,
                        'request_bytes': REQ_BYTES,
                        'transaction_id': 'bench-v-%s-b%dj%d'
                                         % (_tag, b, j)})
                    assert r.kind == 'accept', r.kind
            return run
        verify_ops = _median_of_5(vrun)
        # UAC response build: one fresh challenge + one auth response.
        brng = random.Random(SEED + 50000 * (i + 1))

        def brun(b):
            def run():
                for _j in range(N_PER_BLOCK):
                    _build_proof(authn, uac, algo, brng)
            return run
        build_ops = _median_of_5(brun)
        target = 500.0 if algo != R_ALGO else 200.0
        verdict = 'PASS' if verify_ops >= target else 'MISS'
        emit('%-22s verify: %8.1f ops/s  (%s, target >=%d)'
             % (algo, verify_ops, verdict, target))
        emit('%-22s uac build: %8.1f ops/s (fresh challenge + auth '
             'header)' % (algo, build_ops))
    if out_path is not None:
        with open(out_path, 'w') as f:
            f.write('\n'.join(lines) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
