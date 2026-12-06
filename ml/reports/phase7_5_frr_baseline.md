# Phase 7.5: FRR Baseline Audit

## Definition of FRR
`FRR = FPR = FP / (FP + TN)` where a legitimate sample is flagged at `risk_score >= 40` (`MEDIUM` / `HIGH` / `CRITICAL` rejection threshold).

## Pre-Fix Baseline by Modality (`tests/phase7_5_frr_dataset.json`)
| Modality | TP | FP | TN | FN | FPR / FRR | FNR | Precision | Recall | Specificity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Website / URL** (`n=23`) | 8 | 1 | 14 | 0 | 6.67% | 0.00% | 88.89% | 100.00% | 93.33% |
| **Email** (`n=10`) | 4 | 3 | 3 | 0 | 50.00% | 0.00% | 57.14% | 100.00% | 50.00% |
| **Message / SMS** (`n=11`) | 5 | 2 | 4 | 0 | 33.33% | 0.00% | 71.43% | 100.00% | 66.67% |
| **Payment / OCR** (`n=8`) | 3 | 0 | 4 | 1 | 0.00% | 25.00% | 100.00% | 75.00% | 100.00% |

## Baseline False Positives Identified
- **Website (`web-legit-07`):** `https://securegw.paytm.in/order/process` flagged `65` (`BRAND_IMPERSONATION`) because `paytm.in` was missing from Paytm's verified domains.
- **Email (`email-legit-01`, `03`, `06`):** Official `@hdfcbank.com`, `@irctc.co.in`, and `@github.com` security alerts flagged `65–84` (`URGENCY`, `OTP_REQUEST`) due to missing OTP negation in `analyzeEmail` and blanket `HIGH` urgency on official senders with clean links.
- **Message (`msg-legit-02`, `03`):** Legitimate Paytm checkout OTP prompt flagged `65` (`OTP_REQUEST`) on bare `"enter otp"` without suspicious links; legitimate India Post delivery notice (`"No extra fee is payable"`) flagged `65` (`COURIER_CUSTOMS`) due to missing courier fee negation.
