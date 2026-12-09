# AI use declaration (required by the course)

| Who | Tool / model | Date | What it was used for | What a human checked or changed |
|---|---|---|---|---|
| Ali | Claude (Anthropic), Opus 5.5 | 2026-11-23 | Initial repo skeleton: issuer, corpus, interface, PyJWT adapter, evaluator, tests, task briefs | Reviewed all the code and documents; read the evaluator and adapters to understand how they work; ran the tests and the evaluation myself on a different machine and compared them with the written results: results were the same and latency not much different. No code changed. |
| Naz | Claude (Anthropic), Sonnet 5.5 | 2026-12-07 | Explaining the repo and Python/Git setup; drafting `joserfc_adapter.py`, the joserfc section of `docs/policy.md` and `docs/joserfc_adapter.md` | Ran pytest (201 passed) and jwtlab.evaluate on my own Mac; checked that the joserfc rows appear in the results. |
| Naz | Claude (Anthropic), Sonnet 5.5 | 2026-12-09 | Drafting `bench/latency.py` and `docs/latency_benchmark.md`; explaining the method | Ran the benchmark twice on my own Mac (Apple M1 Pro); medians of the two runs differ by less than 1%. |
| Ali | Claude (Anthropic), Opus 5.5 | 2026-12-09 | Reviewing Naz's branch (re-running tests, evaluator and benchmark, checking her claims); writing the revocation and key-rotation experiments (`src/jwtlab/revocation.py`, `rotation.py`, `experiments/`), `tests/test_lifecycle.py`, `experiments/joserfc_decode_only.py` and `docs/lifecycle_experiments.md` | Reviewed and confirmed PR #4 (code, results and write-up) before merging; `pytest -q`: 249 passed. |
