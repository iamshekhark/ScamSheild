# Sensitive Field Classification (`website_intelligence/field_classifier.py`)

## 13 Deterministic Categories
1. `IDENTITY` (low) — Full name, first/last name, username.
2. `EMAIL` (low) — Email / Gmail address (`type=email`, `autocomplete=email`).
3. `PHONE` (medium) — Mobile / telephone number (`type=tel`, `autocomplete=tel*`).
4. `PASSWORD` (high) — Password, passphrase, login PIN (`type=password`, `autocomplete=current-password`/`new-password`).
5. `OTP` (high) — One-time password, 2FA/MFA/TOTP code (`autocomplete=one-time-code`, explicit OTP keywords, or `verification_code` **only** when supporting OTP/auth context exists).
6. `BANKING` (high) — Bank account number, IFSC, IBAN, routing/SWIFT code.
7. `PAYMENT_CARD` (high) — Card number, CVV/CVC, expiry (`autocomplete=cc-*`). Checked *after* `GOVERNMENT_ID` so `PAN Card Number` is not misclassified as a payment card.
8. `UPI` (high) — UPI ID / Virtual Payment Address (VPA).
9. `GOVERNMENT_ID` (high) — PAN, Aadhaar, passport, SSN, driving licence.
10. `ADDRESS` (medium) — Street/residential/billing address, postal/ZIP code, country.
11. `PERSONAL_INFORMATION` (medium) — Date of birth, gender, marital status.
12. `FILE_UPLOAD` (medium) — Document/image upload (`type=file`).
13. `UNKNOWN` (none) — Unclassified or non-data controls (`hidden`, `submit`, `button`, `reset`).

## Contextual Disambiguation
- Generic `code` / `promo_code` / `discount_code` / `postal_code` fields are **explicitly excluded** from `OTP` via `NON_OTP_CODE_RE`.
- Every `ClassifiedField` outputs `confidence` (`0.0–1.0`), `evidence` (matched attributes/context), and a plain-language `explanation`.
