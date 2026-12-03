# Feature status and limitations

This page describes the current documented scope. It is not a guarantee of detection accuracy or production suitability.

## Browser-native candidate (`web/`)

| Area | Current status | Important boundary |
|---|---|---|
| ZIP input and local analysis | Implemented | Runs in a Web Worker; browser does not call Flask `/scan` or upload the selected archive |
| Archive controls | Implemented with limits | Limits reduce risk; JSZip central-directory parsing is not a hardened sandbox or hard OS-level resource limit. Browser encrypted-entry rejection is not claimed; Python extraction has encrypted-entry rejection tests |
| Cryptographic indicators | Partial / heuristic | Selected ML-KEM, ML-DSA, SLH-DSA and other documented patterns only; no complete language coverage |
| Dependency inventory | Partial | Basic support for package.json, requirements.txt and go.mod; no complete package-manager resolution |
| Findings search and filtering | Implemented | Findings are static indicators, not runtime proof |
| JSON, CSV and candidate CBOM exports | Implemented | Internal consistency checks do not establish independent CBOM consumer interoperability |
| Official CycloneDX schema and independent consumer interoperability | Release validation boundary | Do not infer semantic completeness or compliance from schema conformance |
| Authentication, authorization, persistence and tenant isolation | Not provided | Do not treat the public demo as a hosted security service |

See [web/README.md](web/README.md) for detailed implementation limits and archive boundaries.

## Python / Flask prototype

| Area | Current documented status | Important boundary |
|---|---|---|
| Python AST indicators | Implemented for selected patterns | Alias, wrapper and key-object tracking are bounded and tested only in stated cases |
| Java, JavaScript/TypeScript, Go and C/C++ patterns | Heuristic API-pattern discovery | Not compiler-grade parsing; unsupported constructs and indirect calls may be missed |
| Dependency inventory | Format-specific parsing | Does not execute package managers or independently resolve dependency graphs |
| Advisory mapping | Implemented for a small set | Recommendations require human review |
| ZIP API controls | Implemented | Does not make the unauthenticated Flask service safe for public exposure |
| CycloneDX 1.6 candidate output | Implemented | Structural schema validation is not discovery completeness, compliance or independent interoperability |
| Source-backed 61-case corpus | Curated regression benchmark | Labels provisional; independent second-reviewer sign-off outstanding |

See the root [README](README.md), [P1.1 benchmark report](P1_1_REAL_WORLD_BENCHMARK.md), [industry roadmap](INDUSTRY_GRADE_ROADMAP.md) and [independent validation handoff](INDEPENDENT_VALIDATION_HANDOFF.md) for methodology and remaining work.

## Explicitly outside current scope

Neither implementation provides complete cryptographic-asset discovery. Runtime behavior, binary-only cryptography, live TLS endpoint discovery, certificate stores, HSMs, remote services and runtime-loaded keys are outside the stated scope. The browser and Python implementations do not have feature parity.

## How to read results

- **Indicator:** a supported source pattern or manifest declaration was found.
- **Finding:** a tool-generated record that requires engineering review.
- **Candidate inventory / CBOM:** structured output for further validation, not a complete estate inventory.
- **Schema-valid:** structurally conforms to the selected CycloneDX schema; this does not prove semantic accuracy or consumer interoperability.
- **No findings:** absence of detected patterns, not proof that cryptography is absent.
