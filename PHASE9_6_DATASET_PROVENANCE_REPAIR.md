# ScamShield Phase 9.6 — Dataset Provenance Repair

- **Original Labels Preserved:** `CONFIRMED_LEGITIMATE`, `LIKELY_LEGITIMATE` (Tranco candidates never upgraded), `CONFIRMED_MALICIOUS`, `UNKNOWN`, `CONFLICTING_EVIDENCE`.
- **Schema Columns (`SPLIT_COLUMNS`):** `url`, `hostname`, `registrable_domain`, `hosting_provider`, `tenant_identifier`, `evaluation_group_id`, `near_dup_key`, `label`, `evidence_source`, `retrieval_date`, `label_provenance`, `evidence_type`, `verification_status`, `duplicate_group`.
- **Uncertain/Conflicting Exclusion:** All `UNKNOWN` (`24` + `3` PaaS) and `CONFLICTING_EVIDENCE` (`41`) records remain quarantined outside supervised splits.
