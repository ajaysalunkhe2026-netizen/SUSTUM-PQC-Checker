 > **Historical implementation record:** This document records work from an earlier branch/phase. It is not the current branch, release status, or contributor entry point. Use the root `README.md`, `FEATURE_STATUS.md`, and `CONTRIBUTING.md` for current instructions. Exact branch/PR references below are historical unless independently re-verified.\n\n# Stages 2–4 implementation record

Branch: `stage2-4-browser-native-clean`. Pull request: #5. Base: `fix/phase1-final`. No merge or deployment has been performed.

## Phase 2 — Browser-native scanner

- Separate Vite + TypeScript static application; scanning does not call Flask `/scan` and does not upload the selected archive.
- ZIP work runs in a dedicated Web Worker. The UI reports progress and permits cancellation by terminating the worker.
- Resource limits: 100 MiB archive, 5,000 total entries, 2,000 candidate files, 2 MiB per candidate file, 50 MiB aggregate candidate bytes, and 30-second elapsed checks before and after extraction operations.
- The UI rejects archives above 100 MiB using `File.size` before reading the archive into an `ArrayBuffer`. File selection is locked during an active scan and restored on cancellation/completion.
- Declared uncompressed sizes and suspicious compression ratios are checked before extracting candidate files; missing/invalid size metadata is rejected; actual extracted sizes are checked again.
- Directory entries receive path normalization, traversal and duplicate checks before being skipped.
- Rejects absolute paths, Windows drive paths, traversal, malformed path segments, duplicate normalized paths and Unix symlinks.
- PQC indicators now recognize selected ML-KEM, ML-DSA and SLH-DSA API/name forms, including common parameter-set names and selected liboqs identifiers. These remain heuristic indicators and do not prove correct parameters, approved implementation, successful operation, hybrid deployment or production use; their quantum-impact indicator remains unknown.
- RSA key generation remains primitive-undetermined until use is known; SHA-1 quantum impact is represented as unknown. Node `createHash("sha1")` is now an indicator.
- Multiple same-line occurrences are retained as separate findings.
- npm and Python version constraints are kept separate from resolved versions; requirements parsing handles common specifiers, extras, markers and direct references while surfacing unsupported pip directives.
- Detection and manifest coverage remain intentionally narrow. This is not feature parity with the Python scanner and is not a full language parser.

## Phase 3 — CBOM model and evidence

- Normalized finding and dependency records preserve source location, detector evidence, confidence, quantum-vulnerability indicator and a cautious migration recommendation.
- CycloneDX 1.6 cryptographic assets use native `cryptoProperties` with `algorithmProperties.primitive`; SUSTUM properties retain family, purpose, evidence and provenance.
- Dependency components retain ecosystem, version evidence, scope and manifest provenance. They are explicitly marked as declared dependencies and `crypto-use-confirmed=false`; manifest presence is never represented as proof of cryptographic use.
- Stable SHA-256-derived component references, deterministic component ordering, application-to-component dependency edges, and internal checks for duplicate/missing/dangling references are implemented.
- CBOM download is blocked when internal validation fails.
- Official schema validation and independent-consumer interoperability remain unverified release gates.

## Phase 4 — Findings intelligence and reporting

- Findings show algorithm, primitive/purpose context, source file and line, confidence, raw evidence, quantum-vulnerability indicator and a review recommendation.
- Interactive search, confidence filter and algorithm filter support triage. User-controlled source/evidence strings are rendered with `textContent`, not HTML interpolation.
- Summary metrics, dependency inventory, diagnostics and explicit limitations are shown.
- JSON and CycloneDX 1.6 CBOM downloads are provided. CSV includes recommendations and neutralizes formula-leading cell values to reduce spreadsheet formula injection risk.
- No compliance, exploitability or complete-inventory verdict is claimed.

## Verification status on the completion branch

The original Stages 2–4 implementation was developed on `stage2-4-browser-native-clean` (PR #5). The remediation and verification pass is on `completion/sustum-product-research` (PR #6); these are separate branch identities.

Latest observed CI on completion head `fcb7d89620c8dddcb7c7dd17aa42c2da86064b17`:

- Browser `npm ci`: PASS.
- Browser Vitest: 36 tests across 4 files PASS, including 7 real ZIP worker integration tests.
- TypeScript check and Vite production build: PASS.
- CBOM fixture generation: PASS.
- Official CycloneDX 1.6 JSON Schema validation: PASS.
- Python unit/API suite: 73 tests PASS.
- Labelled detection regression evaluator: PASS.
- Source-backed real-world pilot evaluator: PASS.

The browser integration fixtures exercise normal source scanning, traversal names, dot-segment aliases, Unix symlinks, high-compression-ratio files, malformed ZIP bytes and invalid UTF-8 entries. Python ZIP tests additionally exercise encrypted-entry rejection and unsupported FIFO special files. Automated browser UI cancellation testing and independent CBOM consumer round-trip remain open.

## Remaining release gates

- Reconcile PR #3 and PR #5 branch histories. Both currently report non-mergeable; PR #6 is a remediation branch based on the browser branch and is not a merge into `main`.
- Freeze the research corpus, obtain blind independent reviewer sign-off, and evaluate on a separate held-out corpus. Existing curated evaluator results are regression evidence, not production accuracy.
- Verify CBOM import/round-trip in an independent consumer; official schema validation establishes structural conformance only.
- Complete browser UI cancellation and additional resource-boundary tests.
- Package and test local delivery, including offline behavior and privacy claims.
- Obtain explicit owner approval before any merge or production deployment.

The candidate is not deployed to the production website and is not being described as production-ready.
