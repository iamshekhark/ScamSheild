const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

test("Batch scanning migration defines email_scan_batches with RLS and batch_id reference", () => {
  const sql = fs.readFileSync(
    path.join(ROOT, "supabase/migrations/20261125000000_email_batch_scanning.sql"),
    "utf8"
  );
  assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.email_scan_batches/);
  assert.match(sql, /ENABLE ROW LEVEL SECURITY/);
  assert.match(sql, /USING \(auth\.uid\(\) = user_id\)/);
  assert.match(sql, /ADD COLUMN IF NOT EXISTS batch_id UUID REFERENCES public\.email_scan_batches/);
  assert.match(sql, /'completed_with_errors'/);
});

test("sync-email-account supports pagination (pageToken), duplicate skip, and failedMessages", () => {
  const src = fs.readFileSync(
    path.join(ROOT, "supabase/functions/sync-email-account/index.ts"),
    "utf8"
  );
  assert.match(src, /pageToken\s*=\s*null,\s*rescan\s*=\s*false/);
  assert.match(src, /nextPageToken/);
  assert.match(src, /skippedDuplicates/);
  assert.match(src, /failedMessages/);
});

test("EmailProtection implements Gmail/Outlook tabs, provider isolation, batch scanning, and batch history", () => {
  const src = fs.readFileSync(
    path.join(ROOT, "dashboard/src/components/EmailProtection.tsx"),
    "utf8"
  );
  // Provider tabs & isolation
  assert.match(src, /role="tab"/);
  assert.match(src, /gmailAccount\s*\?\s*scans\.filter\(\(s\)\s*=>\s*s\.connected_account_id === gmailAccount\.id\)/);
  assert.match(src, /outlookAccount\s*\?\s*scans\.filter\(\(s\)\s*=>\s*s\.connected_account_id === outlookAccount\.id\)/);
  assert.match(src, /Connect \$\{activeProvider === "gmail" \? "Gmail" : "Outlook"\}/);

  // Batch scanning, concurrency lock, persistence, retry
  assert.match(src, /BATCH_SIZE_OPTIONS\s*=\s*\[5,\s*10,\s*20,\s*25,\s*50\]/);
  assert.match(src, /Scan All Unscanned Emails/);
  assert.match(src, /batchLockRef\.current/);
  assert.match(src, /cancelBatchRef\.current/);
  assert.match(src, /scamshield_email_batches_/);
  assert.match(src, /onClick=\{\(\)\s*=>\s*runBatchScan\(b\)\}/);
  assert.match(src, /Batch History/);
});

test("App.tsx preserves selectedEmailProvider and passes connectedAccounts to EmailProtection", () => {
  const appSrc = fs.readFileSync(path.join(ROOT, "dashboard/src/App.tsx"), "utf8");
  assert.match(appSrc, /selectedEmailProvider/);
  assert.match(appSrc, /connectedAccounts=\{connectedAccounts\}/);
  assert.match(appSrc, /selectedProvider=\{selectedEmailProvider\}/);
});
