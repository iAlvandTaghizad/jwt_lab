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
tests/              pytest regression tests
bench/              latency benchmark
experiments/        revocation + key rotation experiments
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
```bash
pytest -q                                  # regression tests
PYTHONPATH=src python -m jwtlab.evaluate   # writes results/*.csv, prints tables
```
(Windows PowerShell: `$env:PYTHONPATH="src"; python -m jwtlab.evaluate`)

## Outputs
| File | Content |
|---|---|
| results/corpus.jsonl | exact tokens of the run |
| results/decisions.csv | one row per library × config × case |
| results/summary.csv | TP / FN / TN / FP per library × config |
| results/by_class.csv | result per case and config |

FN = a bad token was **accepted** (security failure). FP = a valid token was **rejected**.
