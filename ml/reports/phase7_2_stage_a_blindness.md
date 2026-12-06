# Phase 7.2: Stage A Blindness Verification

## Verified Evidence Isolation (`7.2-2` & `phase7_1_shadow_ai_reviewer.test.js` Test 1)
Tested across all 6 synthetic Stage A fixtures:
1. Legitimate website (`p72-legit`)
2. Phishing website with external form & OTP/PIN (`p72-phish`)
3. Scam website (`p72-scam`)
4. Ambiguous / partial inspection (`p72-ambig`)
5. Failed / insufficient inspection (`p72-insuff`)
6. Prompt-injection attempt (`p72-inj`)

**Confirmed:** `buildStageAEvidencePayload` and `buildStageAPrompts` strictly omit `website_v1_2_output`, `website_v1_1_output`, `url_model_output`, `calibrated_probability`, and `disagreement_category` from every Stage A prompt.
