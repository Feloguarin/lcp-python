# lcp-python

Apache-2.0 Python implementation of the [Legal Context Protocol (LCP) v1](https://github.com/legal-context-protocol/legal-context-protocol), including `/.well-known/legal-context.json` discovery, SHA-256 `atrHash` and `clauseId` verification, Level 3 Ed25519 signed acceptance receipts, a prompt-injection-safe Buyer Policy Gate, a Level 4 Binding AI Arbitrator & Escrow engine, and a `CliSubject` stdio adapter graded against `@integraledger/lcp-conformance`.

## Conformance Scorecard

Graded directly via `CliSubject` (`python3 -m lcp_python.cli_subject`) against **`@integraledger/lcp-conformance@0.20.1`**:

- **Corpus Seal:** `sealed=true`, `authentic=true`
- **Sealed Corpus Root Digest:** `13e291690afa0129740c785c660b6f1477d4ca4bb6d1438ec0f0a3cbb30549ad`
- **Phase P1:** `103 passed`, `0 failed`, `0 unimplemented` (33 later-phase areas skipped)
- **Full Corpus (44 areas, 867 cases):** `400 passed`, `0 failed`, `467 unimplemented`, `0 areas skipped`

| Implemented Area | Phase | Result |
| :--- | :--- | :--- |
| `byteInput` | P1 | 13 / 13 passed |
| `atrhash.compute` | P1 | 3 / 3 passed |
| `atr.assemble` (ATR v0.3 deterministic assembler) | P1 | 25 / 25 passed |
| `terms.normalize` | P1 | 4 / 4 passed |
| All 13 JSON Schema areas (`atr`, `vocabulary.*`, `report`, `evidence.*`, `authority.*`, `binding.profiles`, `placement.manifestSchema`) | P1 / P3 / P8 | 185 / 185 passed |
| `carrier.*` (`stringParse`, `typeRegistry`, `roundTrip`) | P3 | 84 / 84 passed |
| `legalContext.documents` | P3 | 36 / 36 passed |
| `authority.attenuation` (`isWithin`) & `authority.linkAttenuates` | P3 | 39 / 39 passed |
| `report.serialization` (RFC 8785 JCS) | P3 | 11 / 11 passed |
| Out-of-scope payment-rail / chain-walk / placement areas | P3–P8 | 467 cleanly reported as `unimplemented-class:<class>` |

## Project Structure

```text
lcp_python/
├── .github/workflows/ci.yml        # GitHub Actions CI (unit tests + official Node 24 conformance grader)
├── LICENSE                         # Apache License 2.0
├── pyproject.toml                  # PEP 621 package metadata + lcp-python-subject entry point
├── README.md
├── simulate_lcp.py                 # End-to-end LCP L1–L4 + Binding AI Arbitrator simulation
├── lcp_python/
│   ├── __init__.py                 # Public package exports
│   ├── errors.py                   # Typed LCPErrorCode enum, ValidationIssue, LCPError
│   ├── crypto.py                   # atrHash (32-byte compare), clauseId, Ed25519 & Level 3 SignedAcceptanceReceipt
│   ├── atr.py                      # ATR v0.3 deterministic assembler (ECMA-262 key ordering & safe-integer rules)
│   ├── carrier.py                  # LCP §8.1/§8.2 carrier codec (string, JSON, 32-byte forms & type registry)
│   ├── authority.py                # ATA-2/ATA-3 bounds attenuation (isWithin) & delegation link checks
│   ├── schema.py                   # Canonical legal-context.json parser, TrustLevel (L1–L4) & validator
│   ├── discovery.py                # LCPDiscoveryClient (HTTPS, Cache-Control <= 24h), FixtureTransport & LocalMockLCPServer
│   ├── policy.py                   # Prompt-injection-safe LCPBuyerPolicyGate + advertising-only dispute clause check
│   ├── escrow.py                   # Level 3/4 EscrowService & signed hash-chained audit log
│   ├── arbitrator.py               # Level 4 Binding AI Arbitrator (Mock + Live LLM, injection defense, bias check)
│   └── cli_subject.py              # Official CliSubject stdio adapter (stdin/stdout JSON protocol)
├── scripts/
│   ├── run_conformance_offline.py  # Offline Python stdio conformance grader
│   └── grade_official.mjs          # Official Node (>= 24) @integraledger/lcp-conformance grader
└── tests/
    ├── __init__.py
    ├── test_lcp_conformance.py     # Discovery, schema, Cache-Control, mock HTTP server & Level 3 receipt tests
    ├── test_lcp_policy.py          # Buyer Policy Gate, signing threshold & advertising-only clause tests
    └── test_lcp_arbitration.py     # End-to-end L1–L4 Escrow & Binding AI Arbitrator tests
```

## Quick Start

Install in editable mode inside a virtual environment:

```bash
python3 -m venv ../.venv
source ../.venv/bin/activate
pip install -e .
```

### 1. Run All 17 Unit Tests

```bash
python3 -m unittest discover -s tests -v
```

### 2. Run the End-to-End L1–L4 + AI Arbitrator Simulation

```bash
python3 simulate_lcp.py
```

### 3. Run the Official Node 24 Conformance Grader

Unpack `@integraledger/lcp-conformance@0.20.1` into `../.tmp_conformance/` (excluded by `.gitignore`), then run:

```bash
# Phase P1
node scripts/grade_official.mjs --phase P1

# Full 867-case corpus
node scripts/grade_official.mjs
```

You can also run the offline Python stdio grader:

```bash
python3 scripts/run_conformance_offline.py --phase P8
```

## License

Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE) for details.
