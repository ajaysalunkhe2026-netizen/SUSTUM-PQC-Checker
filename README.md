# SUSTUM PQC Checker

**An independent lab project initiated and led by Ajay Salunkhe.**

SUSTUM explores static cryptographic-indicator discovery, dependency inventory and candidate Cryptographic Bill of Materials (CBOM) generation to support PQC migration analysis.

> **Status: early-stage lab prototype — not production.** Detection is heuristic and incomplete. Findings are indicators for engineering review, not proof of runtime use, exploitability, compliance or complete cryptographic-asset coverage.

<p align="center">
  <a href="https://sustum-pqc-checker.vercel.app">Open the browser demo</a> ·
  <a href="web/README.md">Browser documentation</a> ·
  <a href="CONTRIBUTING.md">Contribute</a> ·
  <a href="FEATURE_STATUS.md">Feature status and limitations</a> ·
  <a href="SECURITY.md">Security policy</a> ·
  <a href="CODE_OF_CONDUCT.md">Code of conduct</a>
</p>

## What you can try today

**Canonical development branch: `stage2-4-browser-native-clean`.** Open pull requests against this branch. The GitHub default branch may still be `main` during the transition; `main` is a legacy landing branch and is not the active implementation target. The maintained browser-native candidate is deployed at the demo link above.

- Select a project ZIP for local browser-side extraction and analysis in a Web Worker. The browser app does not send the selected archive to the Flask `/scan` endpoint.
- Inspect supported cryptographic indicators and heuristic findings.
- Review dependency inventory from supported project manifests.
- Search and filter findings by confidence and algorithm.
- Export findings as JSON and CSV, and export a candidate CycloneDX 1.6 CBOM.

The browser implementation has narrower detection and manifest coverage than the Python scanner. See [browser-specific scope and safety boundaries](web/README.md).

## Quick start: browser app

Requirements: Node.js and npm.

```bash
git clone --branch stage2-4-browser-native-clean https://github.com/ajaysalunkhe2026-netizen/SUSTUM-PQC-Checker.git
cd SUSTUM-PQC-Checker/web
npm ci
npm test
npm run build
npm run dev
```

Vite prints the local development URL after `npm run dev`.

## Python / Flask prototype

The repository also contains a separate Python static-analysis prototype and Flask API. It is not the browser app and has a different execution model: the local Flask dashboard/API receives the ZIP archive.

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
python app.py
```

Open `http://127.0.0.1:5050/`. Keep this Flask service local; it does not add authentication or make the service safe for public exposure. For API examples and benchmark caveats, see the Python sections and reports in this repository.

## Evidence and interpretation

- A detected source pattern or dependency declaration is an indicator, not proof that cryptography is reachable or used at runtime.
- No findings does **not** prove that cryptographic assets are absent.
- Recommendations are advisory and require protocol, implementation, interoperability, vendor and policy review.
- CycloneDX schema validation checks document structure against the selected schema; it does not establish discovery completeness, CBOM interoperability or regulatory compliance.
- Any benchmark numbers in the Python documentation are curated regression-corpus results, not representative production accuracy. The source-backed labels still require independent second-reviewer sign-off.

See [FEATURE_STATUS.md](FEATURE_STATUS.md) for the implemented / limited / not-supported distinction and [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes.

## Security and safe use

- Use only non-sensitive sample projects while evaluating the public browser demo.
- Do not upload cryptographic keys, credentials, tokens, private source code or other secrets.
- Browser-side archive limits reduce some risks but do not constitute a hardened archive sandbox or hard OS-level CPU/memory isolation. The current JSZip worker does not claim encrypted-ZIP flag rejection; encrypted-entry rejection is covered only by the Python extraction path.
- The Python/Flask service has no authentication, authorization, tenant isolation, rate limiting or public-deployment hardening.
- Report suspected vulnerabilities privately to the project maintainer rather than publishing exploit details in an issue.

## Project leadership and contributors

SUSTUM was initiated by **Ajay Salunkhe**, who leads the project's architecture and technical direction. Contributions are welcome and will be acknowledged based on the work submitted and merged. See the repository's commit history and release notes for the project record.

## License

MIT. See [LICENSE](LICENSE).
