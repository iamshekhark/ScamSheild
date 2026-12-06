# Phase 7.5: Security Review

- **No Unconditional Allowlists:** Verified domain entries only suppress `BRAND_IMPERSONATION` for exact/subdomain hierarchy matches (`clean === d || clean.endsWith("." + d)`). Non-HTTPS, suspicious keywords, userinfo spoofing, and raw IPs remain flagged.
- **No Malicious Controls Degraded:** `100%` recall (`0` FNs) maintained across all malicious controls (fake support, fake Amazon/Paytm/HDFC, malicious APKs, reverse-collect, OTP scams, remote-access traps, lookalikes).
- **No Prohibited Changes:** No production deployment, no production ML activation, no threshold changes, no payment verification changes, and no ground-truth label modifications were made.
