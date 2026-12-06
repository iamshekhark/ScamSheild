# ScamShield — Credential Rotation & Token Revocation Runbook

This document details security procedures for rotating service credentials, cryptographic keys, and revoking OAuth access tokens across the ScamShield platform.

---

## 1. Incident Response & Secret Compromise Policy
If any API key, database credential, or private key is suspected of being compromised:
1. **Immediately revoke the compromised credential** at the respective provider (Google Cloud, Microsoft Azure, Supabase, SMTP Provider).
2. **Deploy an updated secret** using environment variables (never in source code).
3. **Invalidate active sessions** and trigger token cache purging.
4. **Audit access logs** for anomalous queries or unauthorized data exports.

---

## 2. Supabase Cloud Credentials Rotation

### A. Rotating Anon & Service Role Keys
1. Navigate to **Supabase Dashboard** -> **Project Settings** -> **API**.
2. Under **Project API Keys**, click **Generate new JWT Secret** (or **Rotate API Key**).
3. Update environment variables in:
   - Dashboard hosting (Render / Vercel): `VITE_SUPABASE_ANON_KEY`
   - Edge Functions runtime: `SUPABASE_SERVICE_ROLE_KEY`
   - Local `.env` files for development: `SUPABASE_ANON_KEY`
4. Rebuild and deploy the dashboard:
   ```bash
   npm run build:dashboard
   ```

### B. Rotating Postgres Database Passwords
1. Navigate to **Project Settings** -> **Database** -> **Database Password**.
2. Select **Reset Database Password** and generate a high-entropy password (minimum 32 characters).
3. Update `DATABASE_URL` in backend microservices.

---

## 3. Outbound SMTP & Email Service Credentials

### A. Gmail / Google Workspace SMTP App Passwords
1. Go to **Google Account** -> **Security** -> **2-Step Verification** -> **App passwords**.
2. Delete the active app password associated with `ScamShield Security`.
3. Generate a new 16-character App Password.
4. Update `SMTP_PASS` in `mail-service` environment configuration.
5. Verify outbound dispatch via:
   ```bash
   npm run test:mail
   ```

---

## 4. OAuth 2.0 Client Secrets & Mailbox Token Revocation

### A. Google OAuth 2.0 (Gmail Integration)
1. Open [Google Cloud Console](https://console.cloud.google.com/) -> **APIs & Services** -> **Credentials**.
2. Select the Web Application OAuth 2.0 client ID.
3. Click **Add client secret**, copy the new secret, and delete the old secret.
4. Update `GOOGLE_CLIENT_SECRET` in `mail-service/.env` or hosting provider.
5. **Revoking Individual User Consent**:
   - Programmatically invoke the revocation endpoint:
     ```http
     POST https://oauth2.googleapis.com/revoke?token={refresh_token}
     Content-Type: application/x-www-form-urlencoded
     ```
   - In ScamShield SOC Dashboard, users can navigate to **Email Connections** and click **Disconnect Account**. This sets `connection_status: "revoked"` and deletes the encrypted token cache record immediately.

### B. Microsoft Entra ID (Outlook Integration)
1. Open [Azure Portal](https://portal.azure.com/) -> **Microsoft Entra ID** -> **App registrations** -> `ScamShield`.
2. Under **Certificates & secrets**, add a new client secret and record the value.
3. Delete the expired or compromised secret.
4. Update `MICROSOFT_CLIENT_SECRET` in backend settings.
5. User token revocation endpoint:
   ```http
   POST https://login.microsoftonline.com/common/oauth2/v2.0/token
   ```

---

## 5. Token Encryption Key (AES-256-GCM) Rotation

ScamShield encrypts stored refresh tokens at rest with AES-256-GCM using `TOKEN_ENCRYPTION_KEY`.

### Rotation Procedure:
1. Generate a new 32-byte cryptographically secure key:
   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
2. Set `TOKEN_ENCRYPTION_KEY_NEW` alongside `TOKEN_ENCRYPTION_KEY`.
3. Execute the key migration script to re-encrypt stored records:
   - Decrypt payload with old key.
   - Encrypt payload with new 96-bit IV and new key.
   - Verify GCM authentication tag before updating database.
4. Promote `TOKEN_ENCRYPTION_KEY_NEW` to `TOKEN_ENCRYPTION_KEY` and decommission the old key.

---

## 6. Pre-Release Security Checklist
Before publishing any release package:
- [ ] Run `npm run package:source` (verifies 0 `.env` files, 0 token caches, 0 active keys).
- [ ] Run `npm run package:extension` (verifies extension bundle integrity and clean manifest).
- [ ] Verify `.env.example` contains only non-functional placeholders.
- [ ] Ensure all local test tokens are cleared (`mail-service/.token_cache.json` deleted).
