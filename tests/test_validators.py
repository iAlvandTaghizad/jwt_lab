"""Regression tests.

- The hardened config of every library must match the policy on every case.
- Every registered validator must return a Result and never raise.
- Corpus sanity: unique ids, valid labels.

Weaker configs (A/B/C) are NOT expected to pass; their errors are the
measurements and are recorded by `python -m jwtlab.evaluate`.
"""
import time

import pytest

from jwtlab.adapters import ALL
from jwtlab.corpus import REVOKED_JTIS, build_corpus
from jwtlab.interface import Policy, Result, ValidationContext
from jwtlab.keys import load_keys

CTX = ValidationContext(Policy(), load_keys(), set(REVOKED_JTIS))
CASES = build_corpus(CTX)
CONFIGS = [(a.LIBRARY, name, fn) for a in ALL for name, fn in a.CONFIGS.items()]

# Token times are relative to the moment the corpus is built, but the libraries
# check them against the wall clock. V03 (expired 10 s ago, 30 s leeway) is
# only valid for 20 s after it is minted, and the full suite takes longer than
# that. So the hardened test re-mints the corpus whenever it is older than
# MAX_CORPUS_AGE_S, which leaves V03 at least 15 s of margin.
MAX_CORPUS_AGE_S = 5
_fresh = {"at": float("-inf"), "tokens": {}}


def fresh_token(case_id: str) -> str:
    if time.monotonic() - _fresh["at"] > MAX_CORPUS_AGE_S:
        _fresh["tokens"] = {c.id: c.token for c in build_corpus(CTX)}
        _fresh["at"] = time.monotonic()
    return _fresh["tokens"][case_id]


def test_corpus_sanity():
    ids = [c.id for c in CASES]
    assert len(ids) == len(set(ids))
    assert all(c.expected in ("accept", "reject") for c in CASES)


@pytest.mark.parametrize("lib,cfg,fn", CONFIGS, ids=[f"{l}-{c}" for l, c, _ in CONFIGS])
@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_never_raises(lib, cfg, fn, case):
    assert isinstance(fn(case.token, CTX), Result)


HARDENED = [(a.LIBRARY, a.CONFIGS["D_hardened"]) for a in ALL if "D_hardened" in a.CONFIGS]


@pytest.mark.parametrize("lib,fn", HARDENED, ids=[l for l, _ in HARDENED])
@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_hardened_matches_policy(lib, fn, case):
    r = fn(fresh_token(case.id), CTX)
    assert r.accepted == (case.expected == "accept"), f"{case.note} -> {r.error}"
