# ScamShield — Database Schema & Row-Level Security (RLS) Audit

**Audit Date:** November 22, 2026  
**Auditor:** Antigravity / Senior Database Security Specialist  
**Audit Standard:** Gravitas Isolation Invariants (Tasks 7 & 10)  
**Target Schema:** Supabase PostgreSQL (Public Schema)  
**Execution Mode:** Read-Only Schema & Policy Verification  
**Classification:** Database Architecture & Security Evaluation  

---

## 1. Executive Summary

This audit evaluated all database migrations (`supabase/migrations/`) defining ScamShield's PostgreSQL database schema, relational constraints, and Row-Level Security (RLS) policies.

### Key Architectural Findings:
1. **Schema Design Strength:** Relational constraints, foreign keys (`REFERENCES auth.users(id) ON DELETE CASCADE`), indexes on lookup keys, and CHECK constraints are well-defined across all 15 public tables.
2. **Residual Column Vulnerability:** Migration `20261018010000` created `public.connected_email_accounts` with column `encrypted_refresh_token TEXT`. Migration `20261019010000` introduced `public.connected_mailbox_tokens` to isolate secrets and set `encrypted_refresh_token = NULL`. However, the column **was never dropped from `connected_email_accounts`**. Because `connected_email_accounts` allows full `SELECT` by authenticated users, any legacy or unmigrated row risks exposing encrypted tokens directly in dashboard queries.
3. **The Service-Role Key Bypass Loophole:** Almost all Supabase Edge Functions (`supabase/functions/`) connect to PostgreSQL using `SUPABASE_SERVICE_ROLE_KEY`. In Supabase, the `service_role` superuser completely bypasses Row-Level Security. Consequently, the database's cryptographic isolation guarantees are non-operational at the function tier; cross-tenant safety relies entirely on procedural `.eq("user_id", userId)` query filters in TypeScript.
4. **Deny-All Policy Scope:** Policies on `connected_mailbox_tokens` and `oauth_pending_transactions` specify `TO authenticated USING (false)`. Best practice requires explicitly applying deny policies to `TO anon, authenticated` or leaving off role filters to prevent any potential default-allow posture in misconfigured environments.

---

## 2. Complete Database Table & Schema Inventory (Task 10)

The database schema is defined across 4 sequential migration files.

### Public Table Inventory

| Migration File | Table Name | Primary Key | Foreign Keys & Cascades | Purpose & Sensitivity |
| :--- | :--- | :--- | :--- | :--- |
| `20261018000000` | `profiles` | `id (UUID)` | `id -> auth.users.id (CASCADE)` | User display name, theme, and status. Low. |
| `20261018000000` | `user_preferences` | `user_id (UUID)` | `user_id -> auth.users.id (CASCADE)` | Telemetry, AI, and history retention flags. Low. |
| `20261018000000` | `scan_history` | `id (UUID)` | `user_id -> auth.users.id (SET NULL)` | User scan audits (URL, text, email, payment). Medium. |
| `20261018000000` | `scam_indicators` | `id (UUID)` | `scan_id -> scan_history.id (CASCADE)` | Granular threat indicators per scan. Medium. |
| `20261018000000` | `user_feedback` | `id (UUID)` | `user_id (CASCADE), scan_id (CASCADE)` | False positive / negative user labels. Low. |
| `20261018000000` | `threat_intelligence` | `id (UUID)` | None | Threat feeds (domains, IPs, hashes). Public read. |
| `20261018000000` | `ai_insights` | `id (UUID)` | `user_id -> auth.users.id (CASCADE)` | LLM-generated security trend reports. Low. |
| `20261018010000` | `connected_email_accounts`| `id (UUID)` | `user_id -> auth.users.id (CASCADE)` | Active Gmail / Outlook account metadata. Medium. |
| `20261018010000` | `email_scan_results` | `id (UUID)` | `user_id (CASCADE), acct_id (SET NULL)` | Audited email headers and threat scores. Medium. |
| `20261018010000` | `email_verification_challenges`| `id (UUID)` | `user_id -> auth.users.id (CASCADE)` | Hashed registration/action OTP codes. **High.** |
| `20261018010000` | `notification_preferences`| `id (UUID)` | `user_id -> auth.users.id (CASCADE)` | Notification targets & alert channels. Low. |
| `20261018010000` | `notification_delivery_log`| `id (UUID)` | `user_id -> auth.users.id (CASCADE)` | Delivery status & deduplication keys. Low. |
| `20261019000000` | `payment_scan_results`| `id (UUID)` | `user_id -> auth.users.id (CASCADE)` | UPI / QR / payment scam audits. Medium. |
| `20261019000000` | `payment_evidence` | `id (UUID)` | `scan_id -> payment_scan_results(CASCADE)`| Evidence points for payment scans. Medium. |
| `20261019000000` | `payment_provider_events` | `id (UUID)` | None | Authoritative webhook audit logs. **High.** |
| `20261019010000` | `oauth_pending_transactions`| `id (UUID)` | `user_id -> auth.users.id (CASCADE)` | Ephemeral PKCE verifiers & state tokens. **High.** |
| `20261019010000` | `connected_mailbox_tokens` | `id (UUID)` | `account_id (CASCADE), user_id (CASCADE)` | AES-256-GCM encrypted refresh tokens. **CRITICAL.** |

---

## 3. Row-Level Security (RLS) Evaluation (Task 7)

Every table has `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` explicitly configured. The security posture of each table policy is evaluated below:

### Policy Coverage Matrix

| Table Name | Client Operations | Policy Rule Definition | Security Evaluation |
| :--- | :--- | :--- | :--- |
| `profiles` | SELECT, UPDATE | `USING (auth.uid() = id)` | **Strict.** Users can only read/update their own profile. |
| `user_preferences` | SELECT, INSERT, UPDATE | `USING (auth.uid() = user_id)` | **Strict.** Enforces exact identity match. |
| `scan_history` | SELECT, INSERT, DELETE | `USING (auth.uid() = user_id)` | **Strict.** Allows anonymous inserts only if `user_id` is null (handled via service role). |
| `scam_indicators` | SELECT, INSERT | `EXISTS (SELECT 1 FROM scan_history WHERE id = scan_id AND user_id = auth.uid())` | **Strict.** Nested ownership join prevents viewing indicators of another user's scan. |
| `user_feedback` | ALL | `USING (auth.uid() = user_id)` | **Strict.** Bound to authenticated user. |
| `threat_intelligence` | SELECT | `USING (true)` | **Public Read.** Safe; global threat intelligence is public by design. Write requires service role. |
| `ai_insights` | SELECT, DELETE, INSERT | `USING (auth.uid() = user_id)` | **Strict.** Bound to user. Service role can insert. |
| `connected_email_accounts` | ALL | `USING (auth.uid() = user_id)` | **Risk:** Full SELECT allowed. If `encrypted_refresh_token` contains data, it leaks to client. |
| `email_scan_results` | ALL | `USING (auth.uid() = user_id)` | **Strict.** Scans strictly partitioned per user. |
| `email_verification_challenges`| ALL | `TO authenticated USING (false)` | **Deny All.** Safe; clients cannot query raw hashes. Handled by Edge Functions. |
| `notification_preferences` | ALL | `USING (auth.uid() = user_id)` | **Strict.** User-scoped. |
| `notification_delivery_log` | SELECT | `USING (auth.uid() = user_id)` | **Strict.** User-scoped. |
| `payment_scan_results` | ALL | `USING (auth.uid() = user_id)` | **Strict.** User-scoped. |
| `payment_evidence` | SELECT | `EXISTS (SELECT 1 FROM payment_scan_results WHERE id = scan_id AND user_id = auth.uid())` | **Strict.** Relational ownership join. |
| `payment_provider_events` | ALL | `TO authenticated USING (false)` | **Deny All.** Webhook logs inaccessible to clients. |
| `oauth_pending_transactions` | ALL | `TO authenticated USING (false)` | **Deny All.** Client cannot read PKCE verifiers. |
| `connected_mailbox_tokens` | ALL | `TO authenticated USING (false)` | **Deny All.** Direct client access strictly forbidden. |

---

## 4. Identified Database Deficiencies & Remediation

### Defect 1: Unused Sensitive Column in `connected_email_accounts`
- **Location:** `supabase/migrations/20261018010000_email_integration_alerts.sql`
- **Problem:** Column `encrypted_refresh_token TEXT` still exists on `public.connected_email_accounts`. Although migration `20261019010000` set the column to NULL, any future code that mistakenly writes to this column makes the token readable to the frontend client through standard Supabase client queries (`supabase.from("connected_email_accounts").select("*")`).
- **Remediation (Phase 2):** Add a migration dropping the column:
  ```sql
  ALTER TABLE public.connected_email_accounts DROP COLUMN IF EXISTS encrypted_refresh_token;
  ALTER TABLE public.connected_email_accounts DROP COLUMN IF EXISTS access_token_expiry;
  ```

### Defect 2: Missing Composite Index on Mailbox Sync
- **Location:** `public.email_scan_results`
- **Problem:** The synchronization engine queries scans by account:
  ```sql
  SELECT count(*) FROM email_scan_results WHERE connected_account_id = $1;
  ```
  While `idx_email_scan_user_id` exists, there is no index on `connected_account_id`, causing sequential table scans as scan history grows.
- **Remediation (Phase 2):** Add index:
  ```sql
  CREATE INDEX IF NOT EXISTS idx_email_scan_account_id ON public.email_scan_results(connected_account_id);
  ```

### Defect 3: Service-Role Key RLS Circumvention
- **Problem:** Because Edge Functions use `SUPABASE_SERVICE_ROLE_KEY`, PostgreSQL treats them as `postgres` superuser, bypassing all policies listed above.
- **Remediation (Phase 2):** In Edge Functions where user identity is known (e.g. `getAuthenticatedUser`), instantiate the Supabase client using the user's forwarded `Authorization` header instead of the service-role key, preserving true RLS enforcement:
  ```typescript
  const userClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    global: { headers: { Authorization: req.headers.get("Authorization")! } }
  });
  ```
  Reserve `SUPABASE_SERVICE_ROLE_KEY` exclusively for table operations requiring elevated access (e.g., reading `connected_mailbox_tokens`).

---

## 5. Phase 1 Database Audit Verdict

| Assessment Area | Status | Severity | Notes |
| :--- | :--- | :--- | :--- |
| Table Normalization & Constraints | Passed | Low | Clean foreign keys, cascade deletes, and check constraints. |
| Row-Level Security Configuration | Passed with Notes | Medium | RLS enabled on 100% of tables; service-role bypass must be addressed. |
| Secret Separation | Incomplete | High | Legacy token column must be dropped from `connected_email_accounts`. |
| Indexing Strategy | Mostly Complete | Low | Add missing index on `email_scan_results(connected_account_id)`. |

**Audit Status:** Database & RLS Audit Completed.
