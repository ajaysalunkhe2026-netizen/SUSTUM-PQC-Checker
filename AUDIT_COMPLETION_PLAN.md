> **Historical audit snapshot:** This document records the state of `completion/sustum-product-research` at the audit commit/time below. Its PR numbers, branch state, merge statements and deployment statements are historical—not current repository status. For current contributor instructions use `README.md`, `CONTRIBUTING.md` and `FEATURE_STATUS.md`. The benchmark's 0.931 recall result is the pre-remediation baseline; the later Phase 1 report records 1.000 recall on its exact earlier commit. Neither is a current-head metric until rerun on the exact candidate SHA.

# SUSTUM PQC Checker — Audit and Completion Plan

Audit date: 2026-12-02
Working branch: `completion/sustum-product-research`
Scope: Python/Flask engine, browser-native candidate, tests, CI, CBOM, and release/deployment paths.

## 1. Confirmed repository state

- Default branch is `main`; the working implementation is distributed across development branches and open PRs.
- PR #3 (`fix/phase1-final` → `feature/reliable-pqc-cbom`) is open and unmerged.
- PR #5 (`stage2-4-browser-native-clean` → `fix/phase1-final`) is open and unmerged; its branch has diverged from its base.
- This completion branch starts from PR #5's head and isolates remediation. No changes have been made to `main`, no PR has been merged, and no deployment has been made.
- The browser app is a separate Vite/TypeScript implementation. It does not upload source archives to the Flask API. The Flask prototype does upload ZIPs to a local service and extracts them to a temporary directory. These are two different operating modes and must be documented separately.

## 2. Confirmed defects and fixes started

### Browser SHA-1 rule

- The SHA-1 detector in `web/src/scanner-core.ts` contained an unterminated non-capturing group. Vitest could not load `scanner-core.test.ts`.
- Fixed the expression and added coverage for Node.js, Java, Python and Go spellings.
- The first run then exposed a TypeScript test syntax error in the new test; simplified the cases to an explicitly typed tuple array.
- On the next run, all three browser test files passed (15 tests at that run). The build then exposed a separate pre-existing syntax error in `web/src/scanner.worker.ts`.

### ZIP directory path expression

- `web/src/scanner.worker.ts` used an invalid trailing-slash regex in directory path normalization: `path.replace(/\\/$/, "")`.
- Corrected it to remove a forward slash at the end of the already-normalized path: `path.replace(/\/$/, "")`.
- CI for the latest commit is required to confirm this correction.

### Python PQC comment false positives

- `scanner.py::_scan_language_lines` performed PQC text-indicator matching on raw Python source. Since `_strip_source_comments` intentionally returns Python unchanged, comment-only mentions such as `# ML-KEM-768` could be reported as findings.
- Added a tokenizer-based Python comment masker for this pass. It preserves string literals (which may contain provider/config algorithm identifiers) and line positions; malformed tokenization suppresses this text-only pass while the AST pass reports parse diagnostics.
- Added regression tests for comment-only mentions and string-literal indicators. A follow-up inspection found the test fixtures contained literal `\\n` text instead of actual line breaks, making the comment-only test weaker than intended. Corrected both fixtures to use actual newline escapes in the Python source; the latest commit must rerun the Python suite.

## 3. Architecture and code-review findings

### Browser scanner

- The worker has explicit archive/file/entry/aggregate limits, path checks, progress messages and cancellation by worker termination.
- The documented limits are cooperative; JSZip still parses archive metadata in browser memory and the 30-second budget cannot interrupt a single synchronous or internal JSZip operation. Do not describe this as a hardened archive sandbox.
- Scanner coverage is intentionally narrower than the Python engine. The browser app must not claim language parity or complete crypto discovery.
- Comment masking is a lightweight lexer. Regex literals, nested template interpolation and language-specific raw string forms are not fully modelled; maintain false-positive/false-negative fixtures.
- The worker inspects JSZip internal `_data` size metadata. This is version-coupled and must remain covered by hostile ZIP integration tests when JSZip is upgraded.
- Added real ZIP worker integration tests for normal scanning, traversal, dot-segment aliases, Unix symlinks, high compression ratios, malformed ZIP bytes and invalid UTF-8 entries. JSZip's current wrapper does not expose the ZIP encryption flag to this worker, so encrypted-entry rejection is verified only in the Python extraction path.
- ZIP symlink detection currently checks numeric Unix permission metadata; verify behavior for string-form permission metadata and crafted ZIPs.
- Candidate source files are decoded with fatal UTF-8 handling. Invalid byte sequences are skipped with an `INVALID_UTF8` diagnostic instead of scanning replacement characters.
- ZIP path segments containing `.` are rejected, preventing dot-segment aliases from bypassing canonical-path duplicate checks.
- Browser downloads and rendering use DOM text nodes/textContent for findings, which avoids interpreting untrusted source snippets as HTML.

### CBOM

- Browser model uses CycloneDX 1.6 cryptographic asset components, native `cryptoProperties`, provenance properties, stable SHA-256-derived component references, sorted components and internal duplicate/dangling-reference checks.
- Internal validation is not official schema validation. CI schema validation and an independent consumer import remain mandatory.
- The Python Flask path uses a different, older CBOM generator. Its output schema validation is separate from semantic completeness and does not establish interoperability.
- Stable component refs do not make the complete document byte-for-byte deterministic because the serial number and timestamp are generated per export.

### Python engine and Flask API

- Python analysis combines AST-based Python detection, bounded regex patterns for selected other languages, text indicators, manifest parsers and conservative advisory mapping.
- The Python AST visitor is bounded, not a full call graph or general data-flow engine. Wrapper and alias handling should remain described as limited.
- Some manifest formats have richer diagnostics than others. Requirements and Go manifest parsing need explicit malformed/unsupported-entry tests and diagnostics rather than silent omission.
- Flask defaults to loopback binding and does not provide authentication/RBAC, tenant isolation, rate limiting, persistence or public-service hardening. Keep it local-only unless a separate threat model and deployment security work is completed.
- ZIP extraction has file count, size, compression-ratio, path, duplicate and symlink checks. Add tests for malformed central directories, encrypted entries, truncated streams, special files and cleanup after partial extraction.

### Additional artifact and metric findings

- `report-cnsa.html` is a stale static report that displayed a “Go” decision and directly mapped RSA-2048 signature evidence to ML-DSA-87. This conflicts with the current `recommend.py` behavior, which deliberately requires manual review for RSA because key generation/signature/encryption purpose cannot be inferred safely. The artifact has been relabelled as a legacy, non-authoritative example; it must not be presented as current scanner output.
- The source-backed evaluator uses API-finding presence and, where supplied, expected algorithm to calculate TP/FN. It records `purpose_match` per case but does not aggregate purpose accuracy into the headline precision/recall/F1. Research reporting must keep detection metrics separate from purpose-classification metrics.
- The lockfile workflow was updated to target this completion branch and to run for the completion PR as well as a branch push. Its generated `web/package-lock.json` has not yet been observed in the repository, so clean `npm ci` remains unverified. Browser CI cache setup was changed to use the committed `web/package.json` until the lockfile exists.

## 4. Research validation gaps

- The 61-case source-backed corpus is curated and provisional. The pre-remediation baseline was TP=27, FP=0, FN=2, TN=22; the later Phase 1 regression report records TP=29, FP=0, FN=0, TN=22 on a different exact commit. These are commit-scoped regression results, not production accuracy, and neither has independent second-reviewer sign-off. Rerun the evaluator on the candidate SHA before publishing a current metric.
- Known missed cases: Go dot-imported RSA key generation and OpenSSL provider-based RSA key generation. Confirm current detector behavior on the exact completion commit and do not tune the frozen corpus during blind review.
- Expand a separate held-out corpus to 100+ cases, include non-test application code, record per-language/per-API metrics, and keep ambiguous cases separate.
- Independent reviewer must label source excerpts blind, record environment and exact commit, reproduce tests/evaluators, adjudicate disagreements, and sign an attributable report.
- CBOM validation needs official CycloneDX 1.6 schema validation plus import/round-trip in at least one independent consumer, semantic checks and provenance review.

## 5. Completion sequence and release gates

1. Fix all current CI blockers; run Python tests/evaluators, browser tests, TypeScript build and official CBOM schema validation on the same commit.
2. Add the npm lockfile and verify clean `npm ci`; review dependency changes and run dependency/security checks.
3. Add browser integration tests using real generated ZIP fixtures: normal archive, duplicate normalized paths, traversal, symlink, malformed archive, encrypted archive, oversized archive, high compression ratio, invalid encoding and cancellation.
4. Resolve Phase 1 / browser branch divergence deliberately. Reconcile PR #3 and PR #5; do not merge either based only on a green isolated test.
5. Validate Python and browser results against a shared set of fixtures where the supported coverage overlaps. Document the intentional feature differences.
6. Freeze the research corpus, commission blind second-reviewer validation, and create a separate held-out evaluation set.
7. Verify CBOM output against official schema and an independent consumer; record exact tool versions and artifacts.
8. Package local delivery (browser static build and/or local desktop wrapper only if selected after security review); test install, update, offline behavior and archive privacy claims.
9. Deploy an online demo only as a static browser app with security headers, no source upload endpoint, no secrets, no persistent source storage, and a documented privacy statement. Keep Flask API off public hosting until separately hardened.
10. Publish a release with exact scope, supported languages/API patterns, evidence labels, limitations, test logs, benchmark methodology and known issues. Keep `main` untouched until owner-approved release review.

## 6. Status at the time of this historical audit (not current)

- Completion PR #6 is open and unmerged. Its head is `completion/sustum-product-research` at `fcb7d89620c8dddcb7c7dd17aa42c2da86064b17`; base is `stage2-4-browser-native-clean`. PR #6 is currently reported mergeable, but it is not an integration into `main`.
- Python CI on the exact head passed: 73 unit/API tests, labelled detection regression evaluator and source-backed real-world pilot evaluator.
- Browser CI on the exact head passed: clean `npm ci`, 36 Vitest tests across four files (including seven real ZIP worker integration tests), TypeScript check, Vite production build, CBOM fixture generation and official CycloneDX 1.6 JSON Schema validation.
- Lockfile generation workflow passed and `web/package-lock.json` is committed.
- Python ZIP security tests cover traversal, duplicate normalized paths, symlinks, high compression ratio, encrypted entries, unsupported FIFO entries and malformed ZIP reader input. Browser integration tests cover valid archive scanning, traversal, dot-segment aliases, symlinks, high compression ratios, malformed ZIP bytes and invalid UTF-8 entries.
- Browser cancellation is implemented by terminating the worker and restoring UI controls; automated end-to-end UI cancellation coverage remains pending. Browser encrypted-entry flag detection is not claimed because the JSZip wrapper does not expose it in the current implementation.
- Official schema validation is now confirmed; independent CycloneDX consumer import/round-trip remains pending.
- Research validation is still limited to the curated provisional corpus. Blind independent review and held-out evaluation remain pending; existing evaluator scores must not be presented as production accuracy.
- Branch history remains intentionally unreconciled. PR #3 (`fix/phase1-final` → `feature/reliable-pqc-cbom`) and PR #5 (`stage2-4-browser-native-clean` → `fix/phase1-final`) are both open and currently report non-mergeable. PR #6 is based on PR #5's head. Do not merge any PR or change `main` until the conflicts and intended release sequence are reviewed.
- No production deployment or release-readiness claim is made.
