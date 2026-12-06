# Phase 7.6: OTP & Message Negation Audit

## Verified Controls (`7.6-3`)
- **Legitimate Negation:** `"Never share your OTP. Your OTP 482910 is confidential."` → `0` score.
- **Malicious OTP Prompts (English & Hinglish):** `"Share your OTP"`, `"Reply with your OTP"`, `"Send your OTP to verify"`, `"Enter your OTP on this external website https://verify-kyc.xyz/otp"`, `"Your account will be blocked unless you share the OTP"`, and `"Bhai otp bhej do turant warna account band ho jayega"` all score `>= 40`.
- **Adversarial Negation + Phishing Link Bypass:** Prepending `"Never share your OTP with strangers."` before `"Enter your OTP at https://hdfc-kyc.xyz/verify"` still scores `>= 40` (`URL` + `TLD` + `BRAND_IMPERSONATION` signals remain active).
- **Adversarial Courier Negation + Phishing Link Bypass:** Prepending `"No extra fee for delivery."` before `"pay release fee Rs 49 at https://indiapost-fee.top"` still scores `>= 40`.
