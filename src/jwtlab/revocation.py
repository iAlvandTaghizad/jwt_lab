"""Revocation delay: how long does a revoked token keep working?

A token is issued at simulated second 0 and revoked at second t0. A client
presents it once per second. The revocation delay is

    delay = (first second at which the token is rejected) - t0

Three strategies (experiments/README.md):

  lifetime      no revocation mechanism; the token only dies at exp (+ leeway)
                or when hardening.py's max-age rule fires.  param = lifetime (s)
  denylist      the validator holds a jti denylist, copied from the central
                store every `sync` seconds (0 = on every request).  param = sync (s)
  introspection RFC 7662 style: the validator asks the issuer "is this token
                active?" and caches the answer for `ttl` seconds.  param = ttl (s)

Simulated time, real validators
-------------------------------
PyJWT and joserfc read the real clock and cannot be given a `now`. Validation
only depends on (now - claim times), so instead of moving the clock we move the
token: "the token at simulated second T" is a token whose iat is T seconds
before the real now. Every decision below is therefore made by the real
D_hardened validator of each library.

Every check involved is monotone in time (once rejected, the token stays
rejected), so the first rejected second is found by bisection.

Steady traffic model: requests arrive every second from second 0. Under this
model the denylist copy and the introspection cache are both refreshed on a
fixed grid (multiples of `sync` / `ttl`), so their delay distributions are the
same; they differ in per-request cost and in the state the validator holds,
which `measure_latency` measures with a real local HTTP introspection server.
"""
from __future__ import annotations

import base64
import http.client
import json
import math
import random
import statistics
import threading
import time
import warnings
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode

from . import issuer
from .interface import Result, ValidationContext, Validator

warnings.filterwarnings("ignore", module="joserfc")

REQUEST_INTERVAL_S = 1


# ---------------------------------------------------------------- tokens ----

def mint(ctx: ValidationContext, sim_t: int, lifetime_s: int, jti: str) -> tuple[str, int]:
    """A token issued at simulated second 0, as seen at simulated second `sim_t`.

    Returns (token, real_second) so the caller can detect a clock tick between
    minting and validating.
    """
    p = ctx.policy
    now = int(time.time())
    iat = now - sim_t
    claims = {"iss": p.issuer, "aud": p.audience, "sub": "user-1001",
              "client_id": p.client_id, "iat": iat, "exp": iat + lifetime_s, "jti": jti}
    header = {"alg": "RS256", "typ": p.expected_typ, "kid": p.trusted_kids[0]}
    return issuer.sign_rs256(header, claims, ctx.current_key.private_pem), now


def validate_at(validate: Validator, ctx: ValidationContext, sim_t: int,
                lifetime_s: int, jti: str) -> Result:
    """Run the real validator on the token as it looks at simulated second sim_t."""
    while True:
        token, sec = mint(ctx, sim_t, lifetime_s, jti)
        res = validate(token, ctx)
        if int(time.time()) == sec:   # no second boundary crossed: result is exact
            return res


# ------------------------------------------------------------ strategies ----

def last_refresh(sim_t: int, period_s: int) -> int:
    """Second of the most recent refresh on a grid 0, period, 2*period, ...

    period 0 means "refresh on every request".
    """
    if period_s <= 0:
        return sim_t
    return (sim_t // period_s) * period_s


@dataclass(frozen=True)
class Strategy:
    name: str          # lifetime | denylist | introspection
    param_s: int       # lifetime, sync interval or cache ttl
    lifetime_s: int    # token lifetime

    def decide(self, validate: Validator, ctx: ValidationContext, sim_t: int,
               t0: int, jti: str) -> Result:
        """Decision for the request at simulated second sim_t (revoked at t0)."""
        if self.name == "lifetime":
            local = replace(ctx, revoked_jtis=set())
            return validate_at(validate, local, sim_t, self.lifetime_s, jti)
        if self.name == "denylist":
            synced = last_refresh(sim_t, self.param_s)
            denylist = {jti} if synced >= t0 else set()
            local = replace(ctx, revoked_jtis=denylist)
            return validate_at(validate, local, sim_t, self.lifetime_s, jti)
        if self.name == "introspection":
            local = replace(ctx, revoked_jtis=set())
            res = validate_at(validate, local, sim_t, self.lifetime_s, jti)
            if not res.accepted:
                return res
            fetched = last_refresh(sim_t, self.param_s)
            active = fetched < t0          # answer as of the cached fetch
            return res if active else Result(False, "InactiveToken")
        raise ValueError(self.name)


def first_rejection(strategy: Strategy, validate: Validator, ctx: ValidationContext,
                    t0: int, jti: str = "j-rev") -> tuple[int, str]:
    """(first rejected second >= t0, error name), by bisection."""
    hi = strategy.lifetime_s + ctx.policy.leeway_s + 2
    hi = max(hi, t0)
    res = strategy.decide(validate, ctx, hi, t0, jti)
    if res.accepted:
        raise RuntimeError(f"token still accepted at {hi}s: {strategy}")
    lo_res = strategy.decide(validate, ctx, t0, t0, jti)
    if not lo_res.accepted:
        return t0, lo_res.error or ""
    lo, err = t0, res.error or ""          # lo accepted, hi rejected
    while hi - lo > 1:
        mid = (lo + hi) // 2
        r = strategy.decide(validate, ctx, mid, t0, jti)
        if r.accepted:
            lo = mid
        else:
            hi, err = mid, r.error or ""
    return hi, err


def revocation_times(lifetime_s: int, n: int, seed: int) -> list[int]:
    """n revocation seconds, uniform over the token's lifetime (reproducible)."""
    rng = random.Random(seed)
    return sorted(rng.randrange(0, lifetime_s) for _ in range(n))


# -------------------------------------------------- latency (real HTTP) ----

class _IntrospectionHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"     # keep-alive, like a pooled client
    revoked: set[str] = set()

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        token = parse_qs(body.decode())["token"][0]
        seg = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
        out = json.dumps({"active": claims.get("jti") not in self.revoked}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):   # silence
        pass


class IntrospectionServer:
    """Local RFC 7662-style endpoint on 127.0.0.1 (random free port)."""

    def __init__(self, revoked: set[str]):
        handler = type("H", (_IntrospectionHandler,), {"revoked": revoked})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class IntrospectionClient:
    def __init__(self, port: int):
        self.conn = http.client.HTTPConnection("127.0.0.1", port)

    def active(self, token: str) -> bool:
        self.conn.request("POST", "/introspect", body=urlencode({"token": token}),
                          headers={"Content-Type": "application/x-www-form-urlencoded"})
        return json.loads(self.conn.getresponse().read())["active"]

    def close(self):
        self.conn.close()


def with_introspection(validate: Validator, client: IntrospectionClient) -> Validator:
    """D_hardened + an introspection call on every request (cache miss path)."""
    def v(token: str, ctx: ValidationContext) -> Result:
        res = validate(token, ctx)
        if not res.accepted:
            return res
        return res if client.active(token) else Result(False, "InactiveToken")
    return v


def with_cache_hit(validate: Validator, cache: dict) -> Validator:
    """D_hardened + an introspection cache lookup (cache hit path)."""
    def v(token: str, ctx: ValidationContext) -> Result:
        res = validate(token, ctx)
        if not res.accepted:
            return res
        return res if cache.get(token, False) else Result(False, "InactiveToken")
    return v


def time_calls(fn, token: str, ctx: ValidationContext, n: int, warmup: int) -> tuple[float, float]:
    """(median, p95) in microseconds, nearest-rank p95 (same as bench/latency.py)."""
    for _ in range(warmup):
        fn(token, ctx)
    perf = time.perf_counter_ns
    samples = []
    for _ in range(n):
        t = perf()
        fn(token, ctx)
        samples.append((perf() - t) / 1000)
    samples.sort()
    return statistics.median(samples), samples[max(0, math.ceil(0.95 * n) - 1)]


def denylist_of_size(n: int) -> set[str]:
    return {f"j-revoked-{i}" for i in range(n)}
