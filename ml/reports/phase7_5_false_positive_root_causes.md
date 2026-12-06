# Phase 7.5: False Positive Root Causes

1. **Missing Official Domain Suffixes (`extension/rules.js`, `detectionEngine.ts`):**
   - `paytm.in` (Paytm checkout gateway `securegw.paytm.in`), `irctc.co.in`, `razorpay.com`, `rzp.io`, `support.mozilla.org`, `ocw.mit.edu`, and `f-droid.org` were absent from `BRANDS` / `TRUSTED_BRANDS`.
2. **Email OTP Negation & Official-Sender Urgency Blindness (`extension/rules.js` `analyzeEmail`):**
   - `analyzeEmail` lacked the OTP negation check (`"Never share your OTP"`) and triggered `HIGH` `URGENCY` even on verified official domains with zero suspicious links.
3. **Message OTP Context Gap (`extension/rules.js` `analyzeText`, `detectionEngine.ts`):**
   - Bare `"enter otp"` triggered `HIGH`/`CRITICAL` `OTP_REQUEST` on benign checkout/login prompts that contained no suspicious link and no request to share/send/reply with the OTP.
4. **Courier Fee Negation Gap (`extension/rules.js`, `detectionEngine.ts`):**
   - Delivery notifications containing `"no extra fee"` or `"released from customs"` matched `parcel` + `fee`/`release` and triggered `COURIER_CUSTOMS`.
5. **Un-deduplicated Extension Evidence (`extension/rules.js` `calculateRisk`):**
   - `calculateRisk` summed duplicate `category::reason` entries instead of deduplicating before scoring.
