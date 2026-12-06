# ScamShield Phase 5.7 — Model Comparison Report

**Date:** 2026-11-26

---

## 1. Direct Comparison

| Dimension | `url-model-v1.0.0` | `website-content-model-v1.1.0` | `website-content-model-v1.2.0` | Deterministic Engine |
|---|---|---|---|---|
| **HTML/DOM Dependency** | None (URL-only) | 24 structured URL+DOM features | URL+Content TF-IDF + 24 structured | URL + HTML/DOM + contextual rules |
| **`splits_v5_1` FPR (@0.50)** | `0.383%` (`12/3134`) | `0.160%` (`5/3134`) | `0.191%` (`6/3134`) | N/A (requires HTML/context) |
| **32-Case Reg FPs (Legit `n=16`)** | **`10/16`** | **`6/16`** | **`5/16`** | **`0/9`** (on tested legit suite) |
| **32-Case Reg FNs (Mal `n=16`)** | `1/16` | `3/16` | `1/16` | **`0/4`** (on tested mal suite) |
| **Latency (`ms/sample`)** | `0.0395` | `0.0214` | `0.0847` | `< 1 ms` |

- **Conclusion:** Deterministic rules outperform all 3 ML candidates on realistic legitimate portals (`0` FPs on Amazon bestsellers, Spanish gov, Paytm OTP, Microsoft OAuth, F-Droid, Mozilla Support, Razorpay) while ML candidates require real crawled HTML+DOM training data before promotion.
