# Phase 8.1: Payment Detection Audit

- Inspected `extension/rules.js` (`analyzeUpi`, `analyzeQrCode`, `analyzePaymentMessage`, `analyzePaymentScreenshot`, `scanPayment`) and `dashboard/src/components/PaymentVerification.tsx`.
- Identified gaps: missing explicit UPI collect-approval-to-receive phrasing, personal 10-digit fake support numbers, malformed UTR checks (`UTR: 12345`), fake settlement claims, and standardized 6-state `payment_risk_status`.
