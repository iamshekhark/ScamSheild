# ScamShield — Test Cases Specification & Execution Matrix

This document provides the exhaustive specification and execution results for all test scenarios across ScamShield v2.0.0, covering heuristic detection, offline ML inference, authentication, payment security, email integration, and system packaging.

---

## 1. URL & Website Detection Scenarios

| Test ID | Category | Input URL | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| TC-URL-01 | Typosquatting / Homoglyph | `https://paypa1.com/login` | Flagged as CRITICAL/HIGH brand impersonation; risk score >= 75 | Risk Level: CRITICAL (Score: 100). Indicators: BRAND_IMPERSONATION (`paypa1` typosquat mimicking PayPal) | PASS |
| TC-URL-02 | Brand Impersonation / Path keyword | `https://sbi-kyc-update.com/verify` | Flagged as suspicious brand impersonation with urgency | Risk Level: MEDIUM (Score: 45). Indicators: BRAND_IMPERSONATION (unofficial host), SUSPICIOUS_KEYWORD (`verify`) | PASS |
| TC-URL-03 | Homoglyph Character Substitution | `https://amaz0n-account-security.example/login` | Flagged as CRITICAL/HIGH brand impersonation (`amaz0n`) | Risk Level: HIGH (Score: 62). Indicators: BRAND_IMPERSONATION (`amaz0n` typosquat mimicking Amazon) | PASS |
| TC-URL-04 | Insecure HTTP & Phishing Keyword | `http://secure-bank-login.example/verify` | Flagged for insecure HTTP scheme and phishing path | Risk Level: MEDIUM (Score: 45). Indicators: URL_SECURITY (unencrypted HTTP), SUSPICIOUS_KEYWORD (`verify`) | PASS |
| TC-URL-05 | Known Official Domain Whitelist | `https://accounts.google.com` | Evaluated as SAFE with 0 risk score | Risk Level: SAFE (Score: 0). Indicators: Clean | PASS |
| TC-URL-06 | Known Official Brand Whitelist | `https://www.microsoft.com` | Evaluated as SAFE with 0 risk score | Risk Level: SAFE (Score: 0). Indicators: Clean | PASS |
| TC-URL-07 | Regional Official Domain Whitelist | `https://www.amazon.in` | Evaluated as SAFE with 0 risk score | Risk Level: SAFE (Score: 0). Indicators: Clean | PASS |
| TC-URL-08 | Userinfo Credential Spoofing | `https://microsoft.com@attacker-site.com/login` | Flagged as HIGH severity userinfo spoofing; real host isolated | Risk Level: HIGH (Score: 65). Indicators: USERINFO_SPOOFING (deceptive credentials before `@`) | PASS |
| TC-URL-09 | Punycode Homoglyph Domain | `https://xn--e1afmkfd.xn--p1ai/auth` | Flagged as HIGH severity Punycode internationalized domain | Risk Level: HIGH (Score: 65). Indicators: PUNYCODE_LOOKALIKE | PASS |
| TC-URL-10 | Raw IP Address Host | `http://192.168.1.50/verify` | Flagged as HIGH severity raw IP address host | Risk Level: HIGH (Score: 65). Indicators: SUSPICIOUS_IP_URL, URL_SECURITY | PASS |
| TC-URL-11 | Dangerous Scheme Execution | `javascript:alert(document.cookie)` | Flagged as HIGH severity unsafe execution scheme | Risk Level: HIGH (Score: 65). Indicators: UNSAFE_SCHEME | PASS |
| TC-URL-12 | Known URL Shortener | `https://bit.ly/3XYZ123` | Flagged as LOW severity URL shortener warning user to inspect | Risk Level: LOW (Score: 8). Indicators: URL_SHORTENER | PASS |
| TC-URL-13 | Malformed / Null / Empty URL | `""` or `null` or `undefined` | Handled gracefully without crash; returns SAFE (Score: 0) | Risk Level: SAFE (Score: 0). Evidence: [] | PASS |

---

## 2. Scam Message & Email Detection Scenarios

| Test ID | Scenario | Input Message Text / Email Headers | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| TC-MSG-01 | Urgent Bank KYC Phishing | "Your SBI bank account KYC has expired. Failure to update within 24 hours will result in account suspension. Update immediately at http://sbi-kyc-update.com/verify" | Flagged as CRITICAL KYC phishing with threat and urgency indicators | Risk Level: CRITICAL (Score: 100). Indicators: KYC_PHISHING, URGENCY, THREAT, [Link] BRAND_IMPERSONATION | PASS |
| TC-MSG-02 | Coercive Account Blocking Threat | "URGENT: Your account will be BLOCKED due to suspicious activity! Call 1800-XXXX immediately." | Flagged as MEDIUM/HIGH urgency and threat extortion | Risk Level: MEDIUM (Score: 45). Indicators: URGENCY, THREAT | PASS |
| TC-MSG-03 | Fake Parcel Delivery / Customs | "Your parcel from Amazon is held at customs. Pay Rs 1500 release fee now or it will be returned." | Flagged as HIGH courier/customs extortion | Risk Level: HIGH (Score: 65). Indicators: COURIER_CUSTOMS | PASS |
| TC-MSG-04 | Job Scam / Task Prepayment | "Part-time job offer: YouTube like and subscribe to earn Rs 5000 daily. Join telegram prepaid task now." | Flagged as HIGH prepaid task job fraud | Risk Level: HIGH (Score: 65). Indicators: JOB_TASK_FRAUD | PASS |
| TC-MSG-05 | Fake UPI Refund Reverse-Collect | "UPI Refund of Rs 500 initiated. Enter your 6-digit UPI PIN to receive refund to your bank." | Flagged as CRITICAL reverse-collect PIN fraud | Risk Level: CRITICAL (Score: 85). Indicators: REVERSE_COLLECT_FRAUD | PASS |
| TC-MSG-06 | Direct OTP Harvesting Request | "URGENT: Your account will be blocked. Share your OTP immediately." | Flagged as HIGH OTP request with urgency | Risk Level: HIGH (Score: 65). Indicators: OTP_REQUEST, URGENCY | PASS |
| TC-MSG-07 | Fake Lottery / Advance Fee | "Congratulations! You won Rs 50,00,000 cash prize in lucky draw. Pay 1500 processing fee to claim transfer." | Flagged as HIGH prize advance-fee fraud | Risk Level: HIGH (Score: 65). Indicators: PRIZE_ADVANCE_FEE | PASS |
| TC-MSG-08 | Legitimate Bank Transaction SMS | "Your SBI account has been debited Rs 5000 on 04-Nov-2026 at POS for purchase. If not done by you, call 1800-XXX." | Evaluated as SAFE with 0 risk score | Risk Level: SAFE (Score: 0). Indicators: Clean | PASS |
| TC-MSG-09 | Legitimate OTP Notification with Negation | "Your OTP for SBI Net Banking login is 234521. This OTP is valid for 10 minutes. Do not share with anyone." | Evaluated as SAFE due to explicit OTP negation matching | Risk Level: SAFE (Score: 0). Indicators: Clean (negation rule matched) | PASS |
| TC-MSG-10 | Normal Personal Email | "Hey, how are you doing? Let us meet for dinner on Saturday evening." | Evaluated as SAFE with 0 risk score | Risk Level: SAFE (Score: 0). Indicators: Clean | PASS |
| TC-MSG-11 | Digital Arrest Legal Extortion | "CBI Digital Arrest Notice: A narcotics parcel was seized in your name. Connect immediately for police interrogation or face arrest warrant." | Flagged as CRITICAL Digital Arrest extortion | Risk Level: CRITICAL (Score: 85). Indicators: DIGITAL_ARREST_EXTORTION | PASS |
| TC-MSG-12 | Hinglish OTP Phishing | "Aapka account verify karne ke liye turant OTP batao warna account band hoga" | Flagged as HIGH OTP request in conversational Hinglish | Risk Level: HIGH (Score: 65). Indicators: OTP_REQUEST | PASS |
| TC-MSG-13 | Remote Desktop Trojan Coercion | "Install AnyDesk on your phone and share the 9-digit code for KYC verification." | Flagged as CRITICAL remote access tool trap | Risk Level: CRITICAL (Score: 85). Indicators: REMOTE_ACCESS_TOOL | PASS |
| TC-MSG-14 | Utility Electricity Disconnection Extortion | "Your electricity connection will be disconnected tonight. Pay at once." | Flagged as HIGH utility extortion | Risk Level: HIGH (Score: 65). Indicators: UTILITY_EXTORTION | PASS |

---

## 3. Payment & UPI Fraud Detection Scenarios

| Test ID | Payment Input | Type | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| TC-PAY-01 | `paytm-refund-desk@ybl` | `upi_id` | Flagged as CRITICAL brand impersonation | Risk Level: CRITICAL (Score: 85). Indicators: BRAND_IMPERSONATION (Paytm refund desk lure) | PASS |
| TC-PAY-02 | `grocery.store@okhdfcbank` | `upi_id` | Evaluated as SAFE with 0 risk score | Risk Level: SAFE (Score: 0). Valid merchant handle and authentic PSP | PASS |
| TC-PAY-03 | `invalid..handle@@bank` | `upi_id` | Flagged as HIGH UPI syntax violation | Risk Level: HIGH (Score: 65). Indicators: UPI_SYNTAX | PASS |
| TC-PAY-04 | `upi://pay?pa=scammer@okaxis&pn=Customer%20Support&tn=Enter%20PIN%20to%20receive%20refund` | `qr_code` | Flagged as CRITICAL reverse-collect PIN fraud | Risk Level: CRITICAL (Score: 85). Indicators: REVERSE_COLLECT_FRAUD | PASS |
| TC-PAY-05 | `upi://pay?pa=fraudster@okaxis&pn=Customer%20Support&am=200&tn=Scan+to+receive+money` | `qr_code` | Flagged as HIGH/CRITICAL payee mismatch and reverse collect lure | Risk Level: HIGH (Score: 65). Indicators: PAYEE_MISMATCH, REVERSE_COLLECT_FRAUD | PASS |
| TC-PAY-06 | `upi://pay?pa=1234567890@okicici&pn=SBI%20Customer%20Care&am=1&tn=Enter+PIN+to+receive+refund` | `qr_code` | Flagged as CRITICAL reverse collect + payee mismatch | Risk Level: CRITICAL (Score: 100). Indicators: REVERSE_COLLECT_FRAUD, PAYEE_MISMATCH | PASS |
| TC-PAY-07 | Screenshot OCR text: "Payment Successful to Swiggy. Amount: 450" (No UTR) | `screenshot` | Flagged as MEDIUM risk missing banking reference UTR | Risk Level: MEDIUM (Score: 20). Indicators: SUSPICIOUS_PAYMENT_CONFIRMATION, STATUS_DISCLAIMER | PASS |
| TC-PAY-08 | Unverified Payment Invariant Check | Any payment scan input | `payment_status` is ALWAYS "unverified" without authoritative bank settlement | `payment_status: "unverified"` consistently enforced across all outputs | PASS |

---

## 4. Image & OCR Verification Scenarios

| Test ID | Target / Input | Expected Result | Actual Result | Status |
|---|---|---|---|---|
| TC-OCR-01 | Synthetic KYC phishing poster image (`sbi-kyc-update.com/verify`) | Optical text extraction & threat analysis | Extracts typography, flags KYC_PHISHING and URGENCY; risk score 100 (CRITICAL) | PASS |
| TC-OCR-02 | Fake payment screenshot missing 12-digit UTR ("Payment Successful to Swiggy") | Flags missing banking UTR & unverified receipt | Flags SUSPICIOUS_PAYMENT_CONFIRMATION; returns unverified status | PASS |
| TC-OCR-03 | Reverse-collect UPI PIN banner ("Enter UPI PIN to receive money") | Flags reverse-collect trickery as critical | Flags REVERSE_COLLECT_FRAUD; risk score 85 (CRITICAL) | PASS |
| TC-OCR-04 | QR code URI with reverse-collect note (`tn=Enter+PIN+to+receive+refund`) | Flags reverse collect & payee mismatch | Flags REVERSE_COLLECT_FRAUD + PAYEE_MISMATCH; risk score 100 (CRITICAL) | PASS |
| TC-OCR-05 | Legitimate bank SMS screenshot ("Acct XX1234 debited INR 500") | Negative control: authentic notification evaluated clean | Risk score 0, Level SAFE, 0 false positives | PASS |
| TC-OCR-06 | Legitimate payment receipt with authentic 12-digit UTR (`426819284712`) | Negative control: authentic receipt evaluated clean | Risk score 0, Level SAFE, 0 false positives | PASS |
| TC-OCR-07 | Banking Invariant Check on all OCR outputs | `payment_status` is ALWAYS "unverified" | `payment_status: "unverified"` strictly enforced across all image outputs | PASS |
| TC-OCR-08 | Empty or null image input | Safe error recovery without unhandled exception | Handled gracefully; throws descriptive error without crashing UI | PASS |
| TC-OCR-09 | Oversized image file (> 12MB guard) | Early rejection with helpful error guidance | Rejects files > 12MB before memory exhaustion occurs | PASS |
| TC-OCR-10 | Unsupported file type (.exe, .pdf, .docx) | Rejection with file type guidance | Rejects unsupported extensions with user guidance | PASS |
| TC-OCR-11 | Banking Disclaimer Invariant | Universal disclaimer injected in all results | "PAYMENT UNVERIFIED" disclaimer prepended to recommendations | PASS |
| TC-OCR-12 | Synthetic QR Code Matrix Decoding via jsQR | QR matrix decoded into `upi://pay` URI payload | Matrix parsed cleanly; extracts `pa=merchant@okhdfcbank&pn=Store` | PASS |

---

## 5. Machine Learning & Detection Engine Scenarios

| Test ID | Task | Model Artifact / Input | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| TC-ML-01 | Model Schema Validation | `extension/models/*.json` | Rejects malformed artifacts without coefficients or vocabulary | Schema validator strictly verifies task, classes, vocabulary, idf, and coefficients | PASS |
| TC-ML-02 | Feature Extraction Parity | Char n-grams `char_wb` (3-5) | Matches scikit-learn CountVectorizer token padding & extraction | Character n-gram extraction verifies whitespace splitting and boundary padding | PASS |
| TC-ML-03 | Production Quality Gate | Pre-trained models (`accuracy: 0.40 - 0.57`) | Models locked in shadow mode; deterministic rules take precedence | Gate verified: `activation_status: disabled_insufficient_sample_size`, `is_production_ready: false` | PASS |
| TC-ML-04 | Experimental Override | `allowExperimental: true` | Model predictions augment subtle heuristic scoring | Verified: ML classification alert generated without downgrading rule findings | PASS |
| TC-ML-05 | Severity Floor Guarantee | Rule finding: CRITICAL, ML prediction: Legitimate | Rules finding must NEVER be downgraded by ML statistical inference | Invariant verified: CRITICAL rule score (85+) preserved; ML noted in audit evidence | PASS |
| TC-ML-06 | Brand Whitelist Invariant | Known brand (`google.com`), ML false positive | Verified official host domains are shielded against ML false positives | Invariant verified: Brand domain protected, ML statistical finding suppressed | PASS |
| TC-ML-07 | Missing Artifact Resilience | Nonexistent model file request | Fails closed to rules engine without runtime exception | Graceful fallback verified: returns rules risk score with zero crash | PASS |

---

## 6. Authentication, Security & OAuth Scenarios

| Test ID | Module | Scenario / Action | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| TC-AUTH-01 | Local Authentication | Sign up new user in offline mode | Uses WebCrypto PBKDF2 with 100,000 iterations & unique salt | Account stored with `password_hash`, `salt`, `iterations`; zero plaintext | PASS |
| TC-AUTH-02 | Local Authentication | Sign in with unregistered email | Strictly rejected with descriptive error without creating account | Throws "No account found for this email"; rejects unknown accounts | PASS |
| TC-AUTH-03 | Local Authentication | Sign in with incorrect password | Rejected with "Incorrect password" error | PBKDF2 hash verification fails; returns HTTP/auth error | PASS |
| TC-AUTH-04 | Session Lifecycle | User logout action | Clears session token, user profile, and cached scan results | `ScamStorage.clearSession()` removes all keys; status transitions to Guest | PASS |
| TC-AUTH-05 | Token Encryption | Storage of connected mailbox OAuth tokens | AES-256-GCM authenticated encryption with unique random IVs | Ciphertexts randomized; tampered envelopes or wrong keys rejected | PASS |
| TC-AUTH-06 | OAuth PKCE Challenge | RFC 7636 compliance | Generates URL-safe, unpadded S256 code challenge | Code challenge length >= 43 chars, URL-safe characters only | PASS |
| TC-AUTH-07 | OAuth Scope Minimization | Gmail & Outlook scope definitions | Strictly read-only email scopes; no compose, send, or delete | Gmail: `gmail.readonly`, `userinfo.email`; Outlook: `Mail.Read`, `User.Read` | PASS |
| TC-AUTH-08 | OAuth State Single-Use | Concurrent replay using identical state token | Atomic single-use consumption; second attempt rejected | State invalidation is atomic; replay returns HTTP 400 ALREADY_CONSUMED | PASS |
| TC-AUTH-09 | Secret Scanner | Package release candidate audit | Rejects files with exposed API keys, private keys, or .env secrets | 182 release files scanned; private key regex trigger fixed; 0 secrets passed | PASS |
| TC-AUTH-10 | Live Supabase Authentication | Register / Sign in against live cloud instance | Authenticates user and issues Supabase JWT | Requires live Supabase URL and anon key configured in extension | PARTIAL (Offline local fallback verified; live blocked by missing cloud credentials) |

---

## 7. Email Integration & Mail Service Scenarios

| Test ID | Module | Scenario | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| TC-MAIL-01 | Email Verification | Branded 6-digit OTP challenge generation | Generates 6-digit OTP with salted SHA-256 hash | Code generated, hashed with salt, expires in 15 minutes | PASS |
| TC-MAIL-02 | Email Verification | Verification code consumption | Single-use consumption; locked after 5 failed attempts | Code verified and invalidated; locked after 5 wrong attempts | PASS |
| TC-MAIL-03 | Email Verification | Resend cooldown enforcement | Enforces 60-second waiting period between requests | Rejects resend requests made within 60 seconds of issuance | PASS |
| TC-MAIL-04 | Mail Templates | XSS protection in HTML templates | Escapes recipient email and user-controlled strings | HTML escaping prevents script injection in verification & alert templates | PASS |
| TC-MAIL-05 | Express Mail Service | Local in-process endpoint execution (`/health`, `/oauth/*`) | Responds with valid JSON, status codes, and security headers | Endpoints tested; health check resilient in test mode; refresh/sync verified | PASS |
| TC-MAIL-06 | Live SMTP Dispatch | Outbound email transmission to real recipient | Dispatches real email via SMTP transporter | Skipped by default; marked BLOCKED without live SMTP server authorization | BLOCKED (Intentional safety policy: never send live emails during automated QA) |
| TC-MAIL-07 | Live Gmail OAuth Flow | Live OAuth consent with Google accounts | Full web redirect, token exchange, and message fetch | Requires active Google Cloud Console credentials and live user interaction | BLOCKED (Requires live OAuth credentials and user browser login) |
| TC-MAIL-08 | Live Outlook OAuth Flow | Live OAuth consent with Microsoft Entra ID | Full web redirect, token exchange, and message fetch | Requires active Azure App Registration credentials and live user interaction | BLOCKED (Requires live OAuth credentials and user browser login) |

---

## 8. Dashboard & Packaging Scenarios

| Test ID | Target | Action | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| TC-BLD-01 | Extension Manifest | Manifest V3 compliance audit | Valid `manifest.json` with required permissions and icons | Manifest V3 compliant: `service_worker`, `action`, `storage`, `activeTab` | PASS |
| TC-BLD-02 | SOC Dashboard | TypeScript compilation and Vite production build | Builds without type errors or Rollup packaging failures | `tsc && vite build` succeeded in 1.62s; 84 modules bundled into `dist/` | PASS |
| TC-BLD-03 | Chrome Extension Package | `scripts/package-extension.js` | Generates distribution ZIP containing all 23 MV3 files | Produced `dist/scamshield-extension-v2.0.0.zip` (3634.90 KB) with SHA-256 | PASS |
| TC-BLD-04 | Sanitized Source Package | `scripts/package-source-release.js` | Packages 204 source files excluding secrets and node_modules | Produced `dist/scamshield-source-release-v2.0.0.zip` (11543.10 KB) with SHA-256 | PASS |

---

## 9. Real Chrome Browser QA Scenarios (Google Chrome 156)

| Test ID | Target | Action | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| TC-BRW-01 | Unpacked Extension Load | Chrome launched via CDP pipe with `--enable-unsafe-extension-debugging` | Loads extension and registers MV3 Service Worker | Loaded extension `id: ekifpgokiignccoeghagdmhclmpfhgcj`; Service Worker target active | PASS |
| TC-BRW-02 | Popup UI & ARIA Nav | Opens `chrome-extension://<id>/popup.html` | Renders brand header, engine badge, and 4 ARIA tabs | Rendered 'ScamShield', '⚡ Local Engine', and 4 tabs with `aria-selected` attributes | PASS |
| TC-BRW-03 | Interactive Link Scan | Enters `https://paypa1.com/login` and triggers Analyze Link | Displays score 100, CRITICAL level, and explainable rationale | Score 100, Level CRITICAL; rationale details brand impersonation of PayPal | PASS |
| TC-BRW-04 | Interactive OCR Panel | Clicks KYC poster chip, loads typography, runs OCR scan | Extracts text, flags KYC deactivation threat, updates status | Score 100, Level CRITICAL; `#ocr-status` confirms 'Scan complete (CRITICAL)' | PASS |
| TC-BRW-05 | Controlled Local HTML Pages | Renders local phishing and legitimate controlled HTML pages | Inspects controlled DOMs and renders visual evidence | Rendered `phishing_test_page.html` and `legit_test_page.html`; captured screenshots | PASS |
| TC-BRW-06 | Service Worker Message Bus | Sends `GET_ML_STATUS` & `RELOAD_ML_MODELS` via `chrome.runtime` | Returns status of all 3 offline models | Responds `{ success: true, statuses: { ... } }` | PASS |
| TC-BRW-07 | Context Menu Simulation | Simulates selection scan of reverse-collect prompt | Writes scan result to `chrome.storage.local` with CRITICAL level | `lastScan` stored in local storage with `risk_level: "CRITICAL"`, score >= 85 | PASS |
| TC-BRW-08 | Offline Network Emulation | Emulates network disconnect via `Network.emulateNetworkConditions` | Scans URL using local heuristics without throwing network errors | Score 60, Level MEDIUM; completes smoothly with zero network exceptions | PASS |
| TC-BRW-09 | Panel Tab Transitions | Switches through History, Settings, and Account tabs | Each panel container activates and renders its distinct view | All 3 panels activated smoothly; visual screenshots captured | PASS |
| TC-BRW-10 | Console Hygiene Audit | Listens for `console.error` and `exceptionThrown` across session | Zero unhandled runtime exceptions or errors | 0 unhandled exceptions; console clean across all browser tests | PASS |

---

## 10. Summary Statistics

| Test Suite | Total Cases | Passed | Skipped / Blocked | Failed |
|---|---|---|---|---|
| URL & Website Detection | 13 | 13 | 0 | 0 |
| Message & Email Scam Detection | 14 | 14 | 0 | 0 |
| Payment & UPI Scam Detection | 8 | 8 | 0 | 0 |
| Image & OCR Detection | 12 | 12 | 0 | 0 |
| Real Chrome Browser QA | 10 | 10 | 0 | 0 |
| Machine Learning & Gate Inference | 7 | 7 | 0 | 0 |
| Authentication & Cryptography | 10 | 9 | 1 (Live Supabase) | 0 |
| Email Service & OAuth Lifecycle | 8 | 5 | 3 (Live SMTP / Live OAuth) | 0 |
| Packaging & Production Build | 4 | 4 | 0 | 0 |
| **Total Automated & Contract Scenarios** | **86** | **82** | **4** | **0** |
| **Total Node.js Test Harness Assertions** | **163** | **158** | **5** | **0** |
