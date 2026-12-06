# ScamShield Phase 9 — Dataset Quality & Contamination Report

**Source Manifest:** `scamshield-intelligence/quality/dataset_manifest.json`

## 1. Contamination Controls Implemented (`ml/phase9/build_intelligence_dataset.py`)
1. **URL Canonicalization & Malformed Scheme Repair:** Strips `#fragment`, normalizes scheme/port, repairs double schemes (e.g. `http://ftp://...`).
2. **IDN & Punycode Normalization:** Converts Unicode hostnames to ASCII Punycode (`idna`) before PSL extraction (`bücher.example.de` -> `xn--bcher-kva.de`, registrable domain `example.de`).
3. **Public Suffix List (PSL) Registrable-Domain Extraction:** Handles multi-part TLDs (`.gov.in`, `.co.in`, `.ac.in`, `.gov.uk`, `.ac.uk`, `.co.uk`, `.co.jp`, `.edu.au`, etc.).
4. **Shared-Hosting & URL-Shortener Quarantine:** Quarantined **24** records on multi-tenant/shortener domains (`000webhostapp.com`, `blogspot.com`, `github.io`, `bit.ly`, etc.) into `quality/unverified_domains.csv` with label `UNKNOWN`.
5. **Cross-Feed Conflict Detection:** Quarantined **41** domains appearing in both Tranco Top 1M and malicious feeds into `quality/conflicting_labels.csv` with label `CONFLICTING_EVIDENCE` (never silently labeled legitimate).
6. **Exact Deduplication:** Removed **6** exact duplicate URLs into `quality/duplicate_records.csv`.
7. **Domain-Level Leakage Prevention:** `GroupShuffleSplit` by `registrable_domain` achieved **0** domain overlap across `train` (`8,644`), `calibration_val` (`1,735`), and `independent_test` (`1,957`).
