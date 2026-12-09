"""Tests for the lifecycle experiments (revocation delay, key rotation).

Each test checks the simulation against the value that follows from the
definition, using the real D_hardened validator of every library.
"""
import pytest

from jwtlab.adapters import ALL
from jwtlab.interface import Policy, ValidationContext
from jwtlab.keys import load_keys
from jwtlab.revocation import (IntrospectionClient, IntrospectionServer, Strategy,
                               first_rejection, mint, with_introspection)
from jwtlab.rotation import Decider, Scenario, phases, simulate

CTX = ValidationContext(Policy(), load_keys(), set())
LEEWAY = CTX.policy.leeway_s
HARDENED = [(a.LIBRARY, a.CONFIGS["D_hardened"]) for a in ALL]
IDS = [lib for lib, _ in HARDENED]


def next_grid(t0: int, period: int) -> int:
    """First refresh second >= t0 on the grid 0, period, 2*period, ..."""
    return t0 if period == 0 else -(-t0 // period) * period


# ------------------------------------------------------------ revocation ----

@pytest.mark.parametrize("lib,fn", HARDENED, ids=IDS)
@pytest.mark.parametrize("t0", [0, 17, 59])
def test_lifetime_only_dies_at_exp_plus_leeway(lib, fn, t0):
    first, err = first_rejection(Strategy("lifetime", 60, 60), fn, CTX, t0)
    assert first == 60 + LEEWAY
    assert "Expired" in err


@pytest.mark.parametrize("lib,fn", HARDENED, ids=IDS)
def test_lifetime_one_hour_is_capped_by_max_age(lib, fn):
    first, err = first_rejection(Strategy("lifetime", 3600, 3600), fn, CTX, 100)
    assert (first, err) == (CTX.policy.max_age_s, "TooOld")


@pytest.mark.parametrize("lib,fn", HARDENED, ids=IDS)
@pytest.mark.parametrize("name,expected_err", [("denylist", "Revoked"), ("introspection", "InactiveToken")])
@pytest.mark.parametrize("period,t0", [(0, 123), (10, 120), (10, 121), (60, 61)])
def test_sync_and_cache_delay_follow_the_refresh_grid(lib, fn, name, expected_err, period, t0):
    first, err = first_rejection(Strategy(name, period, 900), fn, CTX, t0)
    assert first == next_grid(t0, period)
    assert err == expected_err


@pytest.mark.parametrize("lib,fn", HARDENED, ids=IDS)
def test_rejection_is_monotone(lib, fn):
    st = Strategy("denylist", 10, 900)
    first, _ = first_rejection(st, fn, CTX, 33)
    assert st.decide(fn, CTX, first - 1, 33, "j-rev").accepted
    assert not any(st.decide(fn, CTX, t, 33, "j-rev").accepted for t in range(first, first + 5))


def test_introspection_server_answers_per_jti():
    with IntrospectionServer(revoked={"j-bad"}) as srv:
        client = IntrospectionClient(srv.port)
        try:
            v = with_introspection(HARDENED[0][1], client)
            good, _ = mint(CTX, 0, 900, "j-good")
            bad, _ = mint(CTX, 0, 900, "j-bad")
            assert v(good, CTX).accepted
            assert v(bad, CTX).error == "InactiveToken"
        finally:
            client.close()


# -------------------------------------------------------------- rotation ----

T0 = 10_000


@pytest.fixture(scope="module", params=HARDENED, ids=IDS)
def decide(request):
    return Decider(request.param[1], CTX)


@pytest.mark.parametrize("phase", [1, 100, 299])
def test_fixed_cache_gap_and_window_equal_remaining_lifespan(decide, phase):
    r = simulate(Scenario("fixed", 300), decide, T0, phase)
    assert r["old_ok_before_t0"]
    assert r["new_key_gap_s"] == 300 - phase
    assert r["old_key_window_s"] == 300 - phase


def test_fresh_fetch_at_rotation_means_no_gap(decide):
    r = simulate(Scenario("fixed", 300), decide, T0, 0)
    assert (r["new_key_gap_s"], r["old_key_window_s"]) == (0, 0)


@pytest.mark.parametrize("phase", [1, 150])
def test_prepublish_closes_gap_but_not_old_window(decide, phase):
    r = simulate(Scenario("fixed", 300, prepublish_s=300), decide, T0, phase)
    assert r["new_key_gap_s"] == 0
    assert r["old_key_window_s"] == 300 - phase


@pytest.mark.parametrize("phase", [1, 150])
def test_refetch_on_unknown_kid(decide, phase):
    r = simulate(Scenario("refetch_unknown", 300), decide, T0, phase)
    assert r["new_key_gap_s"] == 0
    assert r["old_key_window_s"] <= 1      # old request is served first in the same second


def test_rate_limit_bounds_flood_fetches(decide):
    free = simulate(Scenario("refetch_unknown", 300, flood=True), decide, T0, 10)
    limited = simulate(Scenario("refetch_unknown", 300, min_refetch_s=60, flood=True), decide, T0, 10)
    assert limited["fetches_per_h"] <= 61 < free["fetches_per_h"]


def test_decider_uses_real_validator(decide):
    assert decide("k0", frozenset({"k0"})).accepted
    assert decide("k1", frozenset({"k1"})).accepted
    assert decide("k1", frozenset({"k0"})).error == "UnknownKid"
    assert decide("attacker", frozenset({"k0", "k1"})).error == "UnknownKid"


def test_phases_cover_one_cycle():
    assert phases(0) == [0]
    p = phases(300)
    assert len(p) == 10 and all(0 <= x < 300 for x in p)
