# Form Destination & Data-Flow Analysis (`website_intelligence/destination_analyzer.py`)

## PSL-Aware Registrable Domain Comparison
`get_registrable_domain(hostname)` extracts eTLD+1 using `tldextract` when installed or an embedded multi-part public suffix table (`.co.uk`, `.co.in`, `.com.au`, `.bank.in`, `.gov.in`, etc.) matching `ml/datasets/prepare_datasets.py`.

## 7 Destination Classifications
1. `SAME_ORIGIN` — Scheme, hostname, and port match the inspected page.
2. `SAME_ORGANIZATION_SUBDOMAIN` — Cross-origin host sharing the same registrable domain (e.g. `portal.example.co.in` → `auth.example.co.in`).
3. `VERIFIED_THIRD_PARTY_PROVIDER` — Recognized form/payment/auth platform (`Google Forms`, `Microsoft Forms`, `Typeform`, `Jotform`, `Formspree`, `Stripe`, `Razorpay`, `PayPal`, `Auth0`). **Not a trust whitelist**: sensitive credential/OTP collection on survey forms still triggers high-severity findings.
4. `CROSS_ORIGIN_UNKNOWN` — External domain with no recognized provider and no immediate lookalike/threat-intel hit.
5. `SUSPICIOUS_EXTERNAL_DESTINATION` — External domain exhibiting raw IP, Punycode (`xn--`), risky TLD (`.xyz`, `.top`, etc.), brand subdomain deception, 1-char edit-distance brand lookalike, or threat-intelligence match.
6. `INVALID_DESTINATION` — Malformed or executable (`javascript:`, `data:`, `vbscript:`) action URL.
7. `NOT_OBSERVABLE` — Submission destination not statically observable.
