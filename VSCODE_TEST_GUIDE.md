# SUSTUM PQC Checker — VS Code Verification Guide

This guide is the local handoff checklist for the development candidate. Run commands from the repository root in the VS Code integrated PowerShell terminal.

## 1. Prerequisites

- Git
- Python 3.11 or newer (use the version supported by the repository dependencies)
- Node.js 22 LTS and npm
- VS Code with the Python extension

Check versions:

```powershell
git --version
python --version
node --version
npm --version
```

## 2. Get the candidate branch

```powershell
git clone https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker.git
cd SUSTUM-PQC-Checker
git fetch origin
git switch stage2-4-browser-native-clean
git pull --ff-only
code .
```

The maintained development branch is `stage2-4-browser-native-clean`. `main` is a legacy landing branch; follow the repository root README for the current contributor route.

## 3. Python engine checks

Create and activate a virtual environment:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Run tests and evaluators:

```powershell
python -m unittest discover -s tests -v
python tests/evaluate_detection.py
python tests/evaluate_real_world.py
```

If a command is not present in the checked-out branch, do not substitute a different script silently; record the exact missing path/command and report it.

## 4. Browser-native scanner checks

```powershell
cd web
npm ci
npm test
npm run build
npm run dev
```

Open the local Vite URL printed by the terminal. Select a small test ZIP first. The browser-native scanner is designed to process the archive in a Web Worker without sending its source archive to the Flask API.

## 5. What to verify manually

- A normal source ZIP completes and shows findings with file/line evidence.
- Comment-only algorithm mentions do not become findings.
- String/config indicators are treated according to the documented evidence model.
- Ambiguous cases remain ambiguous/inconclusive; no unsupported quantum-safe verdict is shown.
- Cancel stops the active browser worker and restores file selection.
- Oversized, malformed, traversal-path and symlink ZIP cases fail safely.
- CBOM JSON downloads and validates against the documented CycloneDX 1.6 schema.
- Browser scan does not issue a source archive upload request.
- Flask prototype remains local-only; do not expose it publicly.

## 6. Report results back

Please share:
- Full terminal output for failed commands (not just a screenshot of the last line).
- Browser console errors, if any.
- A small sanitized test ZIP or its reproducible source fixture when a finding is unexpected.
- OS, Python and Node versions.

Do not upload private source code, credentials, certificates, private keys, or customer archives into an issue or chat. Use synthetic fixtures.

## Scope note

A passing local test run does not establish independent research validation, production security, complete cryptographic discovery, or enterprise readiness. Record exact commit SHA and environment with every validation result.
