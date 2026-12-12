# Reproduction Check (owner: teammate 2)

Checkpoint: Dec 10  
Status: Pass (with minor Windows/CMD documentation notes)

## 1. Environment
- OS: Windows 11 (`Windows-10-10.0.26300-SP0`, x86_64)
- Python: Python 3.11.9
- Key Package Versions: `PyJWT 2.15.0`, `joserfc 1.8.0`, `cryptography 50.0.1`, `pytest 9.1.1`
- Setup Method: Fresh ZIP download of `main` branch + isolated `.venv` in Windows Command Prompt (`cmd.exe`)

## 2. Step-by-Step Execution (`README.md`)

| Step | Command / Instruction | Outcome | Notes |
|---|---|---|---|
| 1 | Obtain repository | Workaround needed | `git clone` failed due to local credential/auth prompt on private repo; downloaded and extracted `jwt_lab-main.zip` instead. |
| 2 | `python -m venv .venv` + `.venv\Scripts\activate` | Success | Created and activated `.venv` cleanly in `cmd.exe`. |
| 3 | `pip install -r requirements.txt` | Success | Installed all pinned dependencies cleanly (`PyJWT`, `joserfc`, `cryptography`, `pytest`). |
| 4 | `pytest -q` | Success | `259 passed, 1 warning in 12.69s` (expected `joserfc` deprecation warning for `"none"`). Worked without setting `PYTHONPATH` first. |
| 5 | `set PYTHONPATH=src` + `python -m jwtlab.evaluate` | Success | `README.md` gives Linux/macOS (`PYTHONPATH=src`) and PowerShell (`$env:PYTHONPATH="src"`) syntax, but omits Windows `cmd.exe` (`set PYTHONPATH=src`). Once set, `evaluate` ran cleanly. |
| 6 | `python bench/latency.py` | Success | Completed in ~2 minutes and wrote `results/latency.csv`. |
| 7 | `python experiments/revocation.py` | Success | Completed cleanly and wrote `results/revocation_delay.csv`, `revocation_summary.csv`, and `revocation_latency.csv`. |
| 8 | `python experiments/rotation.py` | Success | Completed cleanly and wrote `results/rotation_runs.csv` and `rotation_summary.csv`. |
| 9 | `python experiments/joserfc_decode_only.py` | Success | Accepted 12/18 bad tokens and 3/3 valid tokens; wrote `results/joserfc_decode_only.csv`. |

## 3. Unclear Steps & Missing Prerequisites Found in `README.md`
1. Windows Command Prompt (`cmd.exe`) `PYTHONPATH` syntax missing: `README.md` documents `PYTHONPATH=src` (bash/zsh) and `$env:PYTHONPATH="src"` (PowerShell), but does not mention `set PYTHONPATH=src` for users running default Windows Command Prompt (`cmd.exe`).
2. Working directory assumption: All commands assume execution from the repository root (`jwt_lab/`) so relative paths (`src`, `fixtures/keys/`, `results/`) resolve properly; this is implicit rather than stated in `README.md`.
3. Hardware/runtime variance in outputs: `README.md` notes that `bench/latency.py` takes several minutes, but does not note that latency numbers in `results/latency.csv` and `revocation_latency.csv` are hardware-dependent and will not byte-match committed CSVs.

All three were fixed in `README.md` on Dec 12 (pull request #10).

## 4. Results Comparison with Committed `results/`
- Deterministic evaluation & simulation results (`summary.csv`, `decisions.csv`, `by_class.csv`, `joserfc_decode_only.csv`, `revocation_delay.csv`, `revocation_summary.csv`, `rotation_runs.csv`, `rotation_summary.csv`): Matched identically. Both `pyjwt` and `joserfc` achieved `18 TP / 0 FN / 3 TN / 0 FP` under `D_hardened`, and `joserfc decode()` alone accepted the exact same 12 bad tokens (`T01`–`T04`, `C01`–`C06`, `L01`–`L02`).
- Runtime/hardware-dependent outputs (`corpus.jsonl`, `latency.csv`, `revocation_latency.csv`): Token timestamps in `corpus.jsonl` reflect current execution time (`now`), and median/p95 microsecond latencies differ slightly from committed values due to local CPU/OS differences, as expected.
