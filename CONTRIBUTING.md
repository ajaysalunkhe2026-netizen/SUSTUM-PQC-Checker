# Contributing to SUSTUM PQC Checker

Thank you for considering a contribution. SUSTUM is an early-stage, evidence-driven lab project. We welcome careful bug reports, reproducible test cases, detection improvements, documentation and code.

Project initiated and technically led by **Ajay Salunkhe**.

## Project governance and help

- Read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before participating.
- Read [SECURITY.md](SECURITY.md) before reporting a suspected vulnerability. Use GitHub private vulnerability reporting where enabled; do not post exploit details publicly.
- The canonical development target is `stage2-4-browser-native-clean`. Open pull requests against that branch unless a maintainer explicitly directs otherwise. `main` is a legacy landing/transition branch.
- Pick a scoped task from the repository Issues tab. Issues labelled `good first issue` are intended for first-time contributors; confirm interest in the issue before starting substantial work.

## Before you start

1. Read the root [README](README.md) and [feature status / limitations](FEATURE_STATUS.md).
2. Identify which implementation you are changing:
   - Browser-native app: `web/` (TypeScript, Vite, Web Worker).
   - Python / Flask prototype: repository root (Python).
3. Check existing issues and pull requests to avoid duplicate work.
4. For substantial changes, open an issue first to discuss scope and expected evidence.

## Safe test data

- Use synthetic, public or otherwise non-sensitive sample projects.
- Never include private keys, credentials, tokens, customer source code or production secrets in issues, tests, fixtures or pull requests.
- Do not submit malware or archives designed to harm other users.
- For a suspected security vulnerability, follow [SECURITY.md](SECURITY.md) and use private reporting rather than publishing exploit details.

## Browser development setup

Requirements: Node.js and npm.

```bash
git clone --branch stage2-4-browser-native-clean https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker.git
cd SUSTUM-PQC-Checker/web
npm ci
npm test
npm run build
npm run dev
```

The browser scanner runs extraction and analysis in a Web Worker. It does not call the Flask `/scan` endpoint. See [web/README.md](web/README.md) for archive limits, detection scope and security boundaries.

## Python development setup

Requirements: Python 3.10+.

```bash
git clone --branch stage2-4-browser-native-clean https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker.git
cd SUSTUM-PQC-Checker
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m unittest discover -s tests -v
python tests/evaluate_detection.py
python tests/evaluate_real_world.py
```

Run the Python dashboard/API locally with `python app.py`; it listens on `http://127.0.0.1:5050`. Do not expose this unauthenticated prototype publicly.

## Clean-checkout contributor smoke test

Run this end-to-end sequence from a clean clone of `stage2-4-browser-native-clean` to verify both the Python scanner and the browser-native app:

```bash
git clone --branch stage2-4-browser-native-clean https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker.git
cd SUSTUM-PQC-Checker
git rev-parse HEAD
python --version
node -v
npm -v

# Python verification
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m unittest discover -s tests -v
python tests/evaluate_detection.py
python tests/evaluate_real_world.py

# Browser verification
cd web
npm ci
npm test
npm run build
cd ..
```

### Verified clean-checkout baseline

- **Commit SHA:** `17d7ce8b14267d13b69785fc9ed4a9f5fe0c2e6c`
- **Environment:** Windows, Python `3.13.3`, Node.js `v24.12.0`, npm `11.6.2`
- **Measured results:**
  - `unittest`: 73 tests ran, 72 passed, 1 platform-skipped (`test_directory_scanner_skips_symlink_files` on Windows)
  - `evaluate_detection.py`: 23 cases (`tp=12`, `tn=10`, `ambiguous=1`, `precision=1.0`, `recall=1.0`, `f1=1.0`)
  - `evaluate_real_world.py`: 61 cases (`tp=29`, `tn=22`, `ambiguous=10`, `precision=1.0`, `recall=1.0`, `f1=1.0`)
  - Browser (`web/`): 4 test files (36 tests) passed via Vitest; production bundle built via `tsc --noEmit && vite build`

## Starter tasks

These scoped issues are open for contributors:

- [Go dot-import detection fixtures](https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker/issues/9)
- [Browser comment-masking regression cases](https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker/issues/10)
- [Malformed requirements.txt diagnostics](https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker/issues/11)
- [Blind second review of the 61-case corpus](https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker/issues/12)
- [Independent CycloneDX consumer validation](https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker/issues/13)
- [Browser hostile/encrypted ZIP behavior tests](https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker/issues/14)
- [Clean-checkout contributor smoke test](https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker/issues/15)

## What makes a useful contribution?

### Detection changes

- Add a focused positive test for the pattern being detected.
- Add negative controls that should not trigger.
- Include ambiguous cases where a text pattern alone is insufficient.
- Record language, file type, API/pattern, expected result and the evidence supporting the label.
- Avoid claiming runtime use, exploitability or quantum vulnerability from a static text match.

### Dependency inventory changes

- Add fixtures for supported manifest formats and malformed / unsupported cases.
- Preserve declared constraints and provenance; do not represent unresolved ranges as resolved versions.
- Distinguish a manifest declaration from proof of cryptographic use.

### CBOM and export changes

- Add tests for component identity, references, evidence and serialization.
- Keep CycloneDX schema conformance separate from semantic completeness and independent consumer interoperability.
- Do not describe schema validation as a compliance certification.

### Browser and archive changes

- Add tests for valid, malformed and boundary-case archives.
- Preserve path traversal, symlink, entry-count, size and cancellation protections.
- Do not describe current archive handling as a hardened sandbox without independent hostile-archive testing.

## Pull request checklist

Before opening a PR:

- [ ] Explain the problem and the user-visible or engineering impact.
- [ ] Keep the change focused and avoid unrelated refactoring.
- [ ] Add or update tests and fixtures for changed behavior.
- [ ] Run the relevant test and build commands above.
- [ ] Update documentation and the feature status page when behavior or limitations change.
- [ ] State what was measured, what was inferred and what remains unverified.
- [ ] Do not include secrets, private keys or sensitive source material.
- [ ] Include reproduction steps and sample input descriptions where useful.

PRs are reviewed for correctness, evidence, maintainability, security implications and scope. Passing tests do not by themselves establish detection accuracy or production suitability. A maintainer may request changes, additional evidence or narrower claims before merging.

## Issue reports

A useful bug report includes:

- Which implementation you used (browser or Python).
- Commit or release, operating system and relevant runtime versions.
- Minimal non-sensitive sample or a synthetic reproduction.
- Expected behavior and actual behavior.
- Relevant logs or screenshots with secrets removed.
- Whether the result is reproducible.

For a missed detection, include the language, API/pattern, expected indicator and why the evidence supports that expectation. Do not attach proprietary code.

## Recognition

Merged contributions will be credited through GitHub authorship, pull-request history and project release notes where appropriate. Please use your own GitHub account and make sure your commits accurately identify their author.
