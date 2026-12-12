# JWT Validation and Token Lifecycle Testing

CYS5021 Cybersecurity term project, topic 16.

**Research question (draft):** How often do JWT libraries, used with default
settings, accept tokens that a policy based on RFC 8725 should reject, compared
with explicit configuration and a hardened validator? And what do revocation
and key rotation strategies cost in delay and latency?

Everything is local and synthetic: keys, tokens and identities are generated
for the lab. No real credentials or third-party systems are used.

## Layout
```
src/jwtlab/
  keys.py           synthetic RSA keys (fixtures/keys/, generated on first run)
  issuer.py         independent token signer (cryptography only)
  corpus.py         labeled test tokens (ground truth)
  interface.py      Policy, ValidationContext, Result, config names
  hardening.py      policy checks libraries don't do (typ, kid, revocation, max age)
  adapters/         one module per library, configs A_misused..D_hardened
  evaluate.py       runs everything, writes results/
  revocation.py     revocation-delay simulation (used by experiments/)
  rotation.py       key-rotation / JWKS-cache simulation (used by experiments/)
tests/              pytest regression tests
bench/              latency benchmark
experiments/        revocation + key rotation experiments, joserfc decode-only check
docs/               policy (oracle), task briefs, mapping, AI use
```

## Setup
Requires Python 3.11+ (developed on 3.13).
```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Run
Run every command from the repository root (the folder that contains this
README), so the relative paths `src/`, `fixtures/keys/` and `results/` resolve.
```bash
pytest -q                                  # regression tests
PYTHONPATH=src python -m jwtlab.evaluate   # writes results/*.csv, prints tables
PYTHONPATH=src python bench/latency.py     # latency benchmark (several minutes)
PYTHONPATH=src python experiments/revocation.py
PYTHONPATH=src python experiments/rotation.py
PYTHONPATH=src python experiments/joserfc_decode_only.py
```
On Windows, set `PYTHONPATH` once, then run the same commands without the
`PYTHONPATH=src` prefix:
- PowerShell: `$env:PYTHONPATH="src"`
- Command Prompt (`cmd.exe`): `set PYTHONPATH=src`

## Outputs
| File | Content |
|---|---|
| results/corpus.jsonl | exact tokens of the run |
| results/decisions.csv | one row per library × config × case |
| results/summary.csv | TP / FN / TN / FP per library × config |
| results/by_class.csv | result per case and config |
| results/latency.csv | validation latency per library × config × case (`bench/latency.py`) |
| results/revocation_*.csv | revocation delay per strategy, and per-request cost |
| results/rotation_*.csv | new-key gap, old-key window, JWKS fetches per cache setting |
| results/joserfc_decode_only.csv | joserfc with `decode()` only, per case |

The evaluation, decode-only, revocation-delay and rotation results are
deterministic: a re-run should match the committed CSVs exactly. Three outputs
will not: `results/latency.csv` and `results/revocation_latency.csv` contain
timings that depend on the machine, and `results/corpus.jsonl` contains tokens
stamped with the time of the run.

Write-ups: `docs/joserfc_adapter.md`, `docs/latency_benchmark.md`,
`docs/lifecycle_experiments.md`.

FN = a bad token was **accepted** (security failure). FP = a valid token was **rejected**.
