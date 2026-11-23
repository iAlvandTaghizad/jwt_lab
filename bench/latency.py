"""Latency benchmark: TEAMMATE 1 TASK (see docs/TASK_teammate1.md).

Goal: per (library, config), the time one validation takes on the VALID
token V01 (and optionally on a rejected token such as S01).

Requirements:
- warm up first (e.g. 200 calls, not measured)
- then measure N = 5000 calls with time.perf_counter_ns(), one timing per call
- repeat the whole measurement R = 5 times
- report median and p95 in microseconds, per repetition and overall
- write results/latency.csv with columns:
      library, config, case, repetition, median_us, p95_us, n
- print Python version, library versions, CPU model (platform.processor()
  or /proc/cpuinfo) so the report can state the hardware

Run:  PYTHONPATH=src python bench/latency.py
"""

# from jwtlab.adapters import ALL
# from jwtlab.corpus import REVOKED_JTIS, build_corpus
# from jwtlab.interface import Policy, ValidationContext
# from jwtlab.keys import load_keys

if __name__ == "__main__":
    raise SystemExit("Not implemented yet: see docs/TASK_teammate1.md")
