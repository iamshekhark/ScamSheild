# Phase 7.5: Detection Rule Improvements

## Changes Applied
1. **Verified Brand Domains (`extension/rules.js`, `detectionEngine.ts`):** Added `paytm.in`, `irctc.co.in`, `indianrail.gov.in`, `razorpay.com`, `rzp.io`, `indiapost.gov.in`, `mozilla.org`, `support.mozilla.org`, `mit.edu`, `ocw.mit.edu`, and `f-droid.org` (no unconditional brand-wide allowlists; unrelated signals remain active).
2. **Email Context & Negation (`extension/rules.js` `analyzeEmail`):** Added `hasEmailOtpNegation` (`"never share your OTP"`) and skipped blanket `HIGH` `URGENCY` when `isOfficialSender` is true and embedded links are clean.
3. **Message OTP & Courier Context (`extension/rules.js`, `detectionEngine.ts`):** Required suspicious link/URL context before flagging bare `"enter/provide otp"`, while keeping `"share/send/tell/reveal/reply with otp"` and Hinglish OTP traps active; added `hasCourierNegation` (`"no extra fee"`, `"released from customs"`).
4. **Payment OTP Recall (`extension/rules.js` `analyzePaymentMessage`):** Included `otp` in reverse-collect/refund deceit patterns (`pay-mal-04` fixed from `FN` to `TP`).
5. **Evidence Deduplication (`extension/rules.js` `calculateRisk`):** Deduplicated identical `category::reason` entries before summing risk weights.
