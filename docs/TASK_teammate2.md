# Teammate 2 — evidence, requirement mapping and reproducibility

You own the literature base, the requirement-to-test mapping and the
reproduction check. You will present related work and answer questions on it.

## Task 1 — literature table  (checkpoint: **Nov 28**)
File: `docs/sources.md` (a table)

Find **at least 12 candidate sources**; the course needs ≥8 in the report, **≥4 peer-reviewed**.
For each source: full citation, link/DOI, type (peer-reviewed paper / RFC / standard / vendor or OWASP doc), year, and 1–2 sentences: *what it says that matters for JWT validation or token revocation*.

Where to look: IEEE Xplore, ACM Digital Library, SpringerLink, Google Scholar.
Search ideas: "JSON Web Token security", "JWT vulnerabilities", "OAuth 2.0 security analysis", "token revocation", "cryptographic API misuse", "API authentication misconfiguration".
Must include: RFC 7519, RFC 7515, RFC 7517, RFC 8725, RFC 9068, RFC 7009, RFC 7662, OWASP JWT cheat sheet.

Rules:
- **Only list papers you have opened yourself.** Never copy a citation from an AI tool without checking that the paper exists and says what you claim. Fake citations are an integrity problem for the whole group.
- Mark clearly which ones are peer-reviewed.

## Task 2 — requirement → test mapping  (checkpoint: **Dec 2**)
File: `docs/requirements_mapping.md`

For each "MUST"/"SHOULD" in RFC 8725 §3 (and the relevant parts of RFC 7519 §4.1 and RFC 9068 §2), add a row:
requirement (short) | RFC + section | test case id(s) from `src/jwtlab/corpus.py` | covered? (yes/partly/no)

Requirements with no test case are useful: they become "limitations" or new cases. Tell Ali about them.

## Task 3 — reproduction check  (checkpoint: **Dec 7**)
On a machine that has never run the project (e.g. a fresh virtual environment or another laptop):
1. Follow `README.md` **exactly**, step by step, without asking anyone.
2. Write down every step that fails, is unclear or needs knowledge the README doesn't give.
3. Record OS, Python version, and whether your results match the committed ones.
Put this in `docs/reproduction_check.md`. Every problem you find here is a problem the grader won't find.

## Task 4 — statements & slides
- Drafts of: ethics/data statement (everything is synthetic, local, no real credentials), and the group AI-use declaration (collect from everyone).
- Related-work slides (2–3).

## How to hand in
Open a pull request (or send the files to Ali if Git is new to you). Stuck for more than an hour? Ask.
