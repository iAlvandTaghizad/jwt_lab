# Experiments

Run from the repo root with `PYTHONPATH=src` (PowerShell: `$env:PYTHONPATH="src"`).

| Script | Question | Output | Write-up |
|---|---|---|---|
| `revocation.py` | How long is a revoked token still accepted (lifetime only, jti denylist, introspection), and what does each mechanism cost per request? | `results/revocation_delay.csv`, `revocation_summary.csv`, `revocation_latency.csv` | `docs/lifecycle_experiments.md` |
| `rotation.py` | During a k0 → k1 rotation, how long are valid tokens rejected and how long does the retired key still work, depending on the JWKS cache? | `results/rotation_runs.csv`, `rotation_summary.csv` | `docs/lifecycle_experiments.md` |
| `joserfc_decode_only.py` | What does joserfc accept if only `decode()` is called, without the claims registry? | `results/joserfc_decode_only.csv` | `docs/joserfc_adapter.md` |

```bash
PYTHONPATH=src python experiments/revocation.py          # ~1-2 min (--quick for a smoke run)
PYTHONPATH=src python experiments/rotation.py            # a few seconds
PYTHONPATH=src python experiments/joserfc_decode_only.py # a second
```

The experiment logic lives in `src/jwtlab/revocation.py` and
`src/jwtlab/rotation.py` and is tested in `tests/test_lifecycle.py`. Both
experiments use simulated time with the real `D_hardened` validators; see the
module docstrings for how.
