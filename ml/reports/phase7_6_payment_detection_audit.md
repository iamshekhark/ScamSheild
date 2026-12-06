# Phase 7.6: Payment & Courier Detection Audit

## Verified Controls (`7.6-4`, `7.6-5`)
- **Legitimate Payments (`300` independent UPI VPAs across `okhdfcbank`, `okaxis`, `oksbi`, `okicici`, `ybl`, `ibl`):** `0/300` FPs (`0.00%` FPR, 95% CI `[0%, 1.26%]`), `payment_status` strictly `"unverified"`.
- **Malicious Payment Controls:** Remote-access AnyDesk refund trap, reverse-collect UPI QR (`Enter PIN to receive money`), fake payment screenshot missing UTR, and fake settlement + `"Share OTP"` message all score `>= 40`.
