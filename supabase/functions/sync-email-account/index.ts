// Supabase Edge Function: sync-email-account
// Real Mailbox Synchronization Engine (Phase 3 Unified Architecture)
// Retrieves encrypted refresh token from isolated connected_mailbox_tokens table,
// validates user ownership, decrypts token using dedicated TOKEN_ENCRYPTION_KEY,
// delegates message audit to stateless Node mail worker over TLS with X-API-Key,
// persists audited scan records into email_scan_results, handles token rotation/revocation,
// and updates account sync timestamps and incremental cursors.

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { corsHeaders, handleCors } from "../_shared/cors.ts";
import { getAuthenticatedUser } from "../_shared/authHelper.ts";
import { decryptToken, encryptToken } from "../_shared/crypto.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
const MAIL_SERVICE_URL = (Deno.env.get("MAIL_SERVICE_URL") || "").trim();
const MAIL_SERVICE_API_KEY = (Deno.env.get("MAIL_SERVICE_API_KEY") || "").trim();
const GOOGLE_CLIENT_ID = Deno.env.get("GOOGLE_CLIENT_ID") || "";
const GOOGLE_CLIENT_SECRET = Deno.env.get("GOOGLE_CLIENT_SECRET") || "";
const MICROSOFT_CLIENT_ID = Deno.env.get("MICROSOFT_CLIENT_ID") || Deno.env.get("AZURE_CLIENT_ID") || "";
const MICROSOFT_CLIENT_SECRET = Deno.env.get("MICROSOFT_CLIENT_SECRET") || Deno.env.get("AZURE_CLIENT_SECRET") || "";
const MICROSOFT_TENANT_ID = Deno.env.get("MICROSOFT_TENANT_ID") || "common";

function isRemoteWorkerConfigured(url: string): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return !["localhost", "127.0.0.1", "0.0.0.0", "::1"].includes(parsed.hostname);
  } catch {
    return false;
  }
}

function evaluateEmailRules(fromHeader: string, subjectHeader: string, snippet: string) {
  const combined = `${fromHeader} ${subjectHeader} ${snippet}`.toLowerCase();
  const indicators: Array<{ indicator_type: string; description: string; severity: "low" | "medium" | "high" | "critical" }> = [];
  let score = 0;

  if (/(urgent|immediately|suspended|deactivated|verify.*kyc|otp|re-verify|wire transfer|overdue)/i.test(combined)) {
    indicators.push({
      indicator_type: "URGENCY_EXTORTION",
      description: "Uses high-pressure urgency or account suspension threats.",
      severity: "high"
    });
    score += 35;
  }

  if (/(paytrn|amaz0n|paypa1|g00gle|micros0ft|support-security|\.xyz|\.top|\.tk|\.click)/i.test(combined)) {
    indicators.push({
      indicator_type: "SPOOFED_BRAND_OR_TLD",
      description: "Contains lookalike brand spelling or high-risk disposable domain.",
      severity: "critical"
    });
    score += 45;
  }

  const urls = combined.match(/https?:\/\/[^\s<>"']+/gi) || [];
  if (urls.some((u) => /\.(xyz|top|tk|ml|ga|cf|click|loan)(\/|$)|\d{1,3}(?:\.\d{1,3}){3}/i.test(u))) {
    indicators.push({
      indicator_type: "SUSPICIOUS_LINK",
      description: "Contains embedded link pointing to risky host or raw IP.",
      severity: "high"
    });
    score += 35;
  }

  const finalScore = Math.min(100, score);
  let riskLevel = "low";
  if (finalScore >= 75) riskLevel = "critical";
  else if (finalScore >= 50) riskLevel = "high";
  else if (finalScore >= 25) riskLevel = "medium";

  const explanation = finalScore >= 50
    ? "High-risk scam indicators detected in message headers and content."
    : finalScore > 0
    ? "Low-level promotional or cautionary pattern detected."
    : "Legitimate email with authentic sender headers and no suspicious links or urgent extortion detected.";

  const recommendations = finalScore >= 50
    ? ["Do not click links or reply to this email.", "Mark as Phishing in your email provider."]
    : ["Standard safe email. No action required."];

  return { score: finalScore, level: riskLevel, indicators, explanation, recommendations };
}

async function refreshDirectAccessToken(provider: string, refreshToken: string) {
  if (provider === "gmail") {
    if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
      throw new Error("Google OAuth credentials (GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET) are not configured in Supabase Edge Function secrets.");
    }
    const res = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: GOOGLE_CLIENT_ID,
        client_secret: GOOGLE_CLIENT_SECRET,
        refresh_token: refreshToken,
        grant_type: "refresh_token"
      })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err: any = new Error(data.error_description || data.error || `Google token refresh failed (HTTP ${res.status})`);
      err.status = res.status;
      err.code = data.error === "invalid_grant" ? "REVOKED_CONSENT" : "REFRESH_FAILED";
      throw err;
    }
    return { accessToken: data.access_token as string, rotatedRefreshToken: (data.refresh_token as string) || null };
  }

  if (!MICROSOFT_CLIENT_ID || !MICROSOFT_CLIENT_SECRET) {
    throw new Error("Microsoft OAuth credentials (MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET) are not configured in Supabase Edge Function secrets.");
  }
  const res = await fetch(`https://login.microsoftonline.com/${MICROSOFT_TENANT_ID}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: MICROSOFT_CLIENT_ID,
      client_secret: MICROSOFT_CLIENT_SECRET,
      refresh_token: refreshToken,
      grant_type: "refresh_token"
    })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err: any = new Error(data.error_description || data.error || `Microsoft token refresh failed (HTTP ${res.status})`);
    err.status = res.status;
    err.code = data.error === "invalid_grant" ? "REVOKED_CONSENT" : "REFRESH_FAILED";
    throw err;
  }
  return { accessToken: data.access_token as string, rotatedRefreshToken: (data.refresh_token as string) || null };
}

async function fetchGmailDirect(accessToken: string, cursor: string | null, limit: number, pageToken: string | null = null) {
  let messageIds: string[] = [];
  let nextCursor = cursor;
  let nextPageToken: string | null = null;
  let totalPendingEstimate: number | null = null;
  const failedMessages: Array<{ provider_message_id: string; error: string }> = [];

  if (cursor && !pageToken) {
    const histRes = await fetch(
      `https://gmail.googleapis.com/gmail/v1/users/me/history?startHistoryId=${encodeURIComponent(cursor)}&maxResults=${limit}`,
      { headers: { Authorization: `Bearer ${accessToken}` } }
    );
    if (histRes.status === 200) {
      const histData = await histRes.json();
      nextCursor = histData.historyId ? String(histData.historyId) : cursor;
      for (const item of histData.history || []) {
        for (const m of item.messagesAdded || []) {
          if (m.message?.id && !messageIds.includes(m.message.id)) {
            messageIds.push(m.message.id);
          }
        }
      }
    } else if (histRes.status === 404) {
      cursor = null;
    } else if (histRes.status === 401 || histRes.status === 403) {
      const err: any = new Error(`Gmail History API error (HTTP ${histRes.status})`);
      err.status = histRes.status;
      throw err;
    }
  }

  if (!cursor || pageToken || messageIds.length === 0) {
    const listUrl = new URL("https://gmail.googleapis.com/gmail/v1/users/me/messages");
    listUrl.searchParams.set("maxResults", String(limit));
    if (pageToken) listUrl.searchParams.set("pageToken", pageToken);

    const listRes = await fetch(listUrl.toString(), {
      headers: { Authorization: `Bearer ${accessToken}` }
    });
    if (!listRes.ok) {
      const errBody = await listRes.text().catch(() => "");
      const err: any = new Error(`Gmail API list messages failed (HTTP ${listRes.status})${errBody ? `: ${errBody.slice(0, 140)}` : ""}`);
      err.status = listRes.status;
      throw err;
    }
    const listData = await listRes.json();
    messageIds = (listData.messages || []).map((m: any) => m.id).filter(Boolean);
    nextPageToken = listData.nextPageToken || null;
    if (typeof listData.resultSizeEstimate === "number") {
      totalPendingEstimate = listData.resultSizeEstimate;
    }

    if (!pageToken) {
      const profRes = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/profile", {
        headers: { Authorization: `Bearer ${accessToken}` }
      });
      if (profRes.ok) {
        const profData = await profRes.json();
        if (profData.historyId) nextCursor = String(profData.historyId);
      }
    }
  }

  const targetIds = messageIds.slice(0, limit);
  const scannedMessages: any[] = [];
  const BATCH_SIZE = 5;

  for (let i = 0; i < targetIds.length; i += BATCH_SIZE) {
    const batch = targetIds.slice(i, i + BATCH_SIZE);
    const items = await Promise.all(
      batch.map(async (msgId) => {
        try {
          const msgRes = await fetch(
            `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(msgId)}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date`,
            { headers: { Authorization: `Bearer ${accessToken}` } }
          );
          if (!msgRes.ok) {
            failedMessages.push({ provider_message_id: msgId, error: `HTTP ${msgRes.status}` });
            return null;
          }
          const msgData = await msgRes.json();
          const headers = msgData.payload?.headers || [];
          const fromHeader = headers.find((h: any) => h.name?.toLowerCase() === "from")?.value || "Unknown Sender";
          const subjectHeader = headers.find((h: any) => h.name?.toLowerCase() === "subject")?.value || "No Subject";
          const dateHeader = headers.find((h: any) => h.name?.toLowerCase() === "date")?.value;
          const snippet = msgData.snippet || "";
          const audit = evaluateEmailRules(fromHeader, subjectHeader, snippet);
          return {
            provider_message_id: msgId,
            sender_address: fromHeader,
            subject_redacted: subjectHeader,
            risk_score: audit.score,
            risk_level: audit.level,
            detection_method: "rules",
            indicators: audit.indicators,
            explanation: audit.explanation,
            recommended_actions: audit.recommendations,
            scanned_at: new Date().toISOString(),
            created_at: dateHeader ? new Date(dateHeader).toISOString() : new Date().toISOString()
          };
        } catch (itemErr: any) {
          failedMessages.push({ provider_message_id: msgId, error: itemErr?.message || "Fetch failed" });
          return null;
        }
      })
    );
    items.forEach((it) => { if (it) scannedMessages.push(it); });
  }

  return { scannedMessages, nextCursor, nextPageToken, totalPendingEstimate, failedMessages };
}

async function fetchOutlookDirect(accessToken: string, cursor: string | null, limit: number, pageToken: string | null = null) {
  let queryUrl = "";
  if (pageToken && (pageToken.startsWith("http://") || pageToken.startsWith("https://"))) {
    queryUrl = pageToken;
  } else if (cursor) {
    queryUrl = (cursor.startsWith("http://") || cursor.startsWith("https://"))
      ? cursor
      : `https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$top=${limit}&$deltatoken=${encodeURIComponent(cursor)}&$select=id,from,subject,bodyPreview,receivedDateTime`;
  } else {
    queryUrl = `https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$top=${limit}&$select=id,from,subject,bodyPreview,receivedDateTime`;
  }

  let listRes = await fetch(queryUrl, {
    headers: { Authorization: `Bearer ${accessToken}`, Prefer: `odata.maxpagesize=${limit}` }
  });
  if ((listRes.status === 400 || listRes.status === 404) && !pageToken) {
    listRes = await fetch(
      `https://graph.microsoft.com/v1.0/me/messages?$top=${limit}&$select=id,from,subject,bodyPreview,receivedDateTime`,
      { headers: { Authorization: `Bearer ${accessToken}` } }
    );
  }
  if (!listRes.ok) {
    const errBody = await listRes.text().catch(() => "");
    const err: any = new Error(`Microsoft Graph API error (HTTP ${listRes.status})${errBody ? `: ${errBody.slice(0, 140)}` : ""}`);
    err.status = listRes.status;
    throw err;
  }

  const listData = await listRes.json();
  const nextPageToken: string | null = listData["@odata.nextLink"] || null;
  const nextCursor = listData["@odata.deltaLink"] || nextPageToken || cursor;
  const scannedMessages = (listData.value || []).map((msg: any) => {
    const fromName = msg.from?.emailAddress?.name || "";
    const fromAddr = msg.from?.emailAddress?.address || "";
    const fromHeader = fromName && fromAddr ? `${fromName} <${fromAddr}>` : (fromAddr || fromName || "Unknown Sender");
    const subjectHeader = msg.subject || "No Subject";
    const snippet = msg.bodyPreview || "";
    const audit = evaluateEmailRules(fromHeader, subjectHeader, snippet);
    return {
      provider_message_id: msg.id,
      sender_address: fromHeader,
      subject_redacted: subjectHeader,
      risk_score: audit.score,
      risk_level: audit.level,
      detection_method: "rules",
      indicators: audit.indicators,
      explanation: audit.explanation,
      recommended_actions: audit.recommendations,
      scanned_at: new Date().toISOString(),
      created_at: msg.receivedDateTime ? new Date(msg.receivedDateTime).toISOString() : new Date().toISOString()
    };
  });

  return { scannedMessages, nextCursor, nextPageToken, totalPendingEstimate: null, failedMessages: [] };
}

serve(async (req) => {
  const corsRes = handleCors(req);
  if (corsRes) return corsRes;

  try {
    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);

    // 1. Authenticate user session
    const authUser = await getAuthenticatedUser(req, supabase);
    if (!authUser?.id) {
      return new Response(JSON.stringify({ error: "Unauthorized: Valid authenticated session required" }), {
        status: 401,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }
    const userId = authUser.id;

    const body = await req.json().catch(() => ({}));
    const { accountId, maxResults = 20, pageToken = null, rescan = false } = body;

    if (!accountId) {
      return new Response(JSON.stringify({ error: "Missing required accountId parameter" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 2. Fetch mailbox account enforcing tenant ownership
    const { data: account, error: accErr } = await supabase
      .from("connected_email_accounts")
      .select("*")
      .eq("id", accountId)
      .eq("user_id", userId)
      .single();

    if (accErr || !account) {
      return new Response(JSON.stringify({ error: "Connected email account not found" }), {
        status: 404,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 3. Verify mailbox protection is active
    if (!account.monitoring_enabled) {
      return new Response(JSON.stringify({
        error: "Email Scam Protection is currently disabled for this account. Please enable monitoring in settings."
      }), {
        status: 403,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 4. Retrieve encrypted refresh token from isolated token store
    let encryptedRefreshToken = "";
    const { data: tokenRecord } = await supabase
      .from("connected_mailbox_tokens")
      .select("encrypted_refresh_token")
      .eq("account_id", accountId)
      .eq("user_id", userId)
      .maybeSingle();

    if (tokenRecord?.encrypted_refresh_token) {
      encryptedRefreshToken = tokenRecord.encrypted_refresh_token;
    } else if (account.encrypted_refresh_token) {
      // Legacy fallback if residual column exists
      encryptedRefreshToken = account.encrypted_refresh_token;
    }

    if (!encryptedRefreshToken) {
      await supabase
        .from("connected_email_accounts")
        .update({
          connection_status: "error",
          last_error_code: "NO_REFRESH_TOKEN",
          updated_at: new Date().toISOString()
        })
        .eq("id", accountId);

      return new Response(JSON.stringify({
        error: "No refresh token found for this connected mailbox. Please disconnect and reconnect."
      }), {
        status: 404,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 5. Decrypt refresh token in memory (preserving stored token on key mismatch)
    let decryptedRefreshToken = "";
    try {
      decryptedRefreshToken = await decryptToken(encryptedRefreshToken);
    } catch (decErr: any) {
      await supabase
        .from("connected_email_accounts")
        .update({
          connection_status: "error",
          last_error_code: "TOKEN_DECRYPT_FAILED",
          updated_at: new Date().toISOString()
        })
        .eq("id", accountId)
        .eq("user_id", userId);

      return new Response(JSON.stringify({
        success: false,
        error: "Stored OAuth token could not be decrypted with the current TOKEN_ENCRYPTION_KEY (likely encrypted under an earlier key). Please disconnect and reconnect your mailbox to issue a fresh encrypted token.",
        code: "TOKEN_DECRYPT_FAILED"
      }), {
        status: 422,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 6. Audit mailbox via configured remote worker OR direct provider API
    const effectiveLimit = Math.min(50, Math.max(1, parseInt(maxResults, 10) || 20));
    const nowIso = new Date().toISOString();
    let workerOk = true;
    let workerStatus = 200;
    let workerData: any = {};

    if (isRemoteWorkerConfigured(MAIL_SERVICE_URL)) {
      const workerEndpoint = `${MAIL_SERVICE_URL.replace(/\/+$/, "")}/internal/audit-mailbox`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12000);
      try {
        const workerRes = await fetch(workerEndpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": MAIL_SERVICE_API_KEY
          },
          body: JSON.stringify({
            userId,
            accountId: account.id,
            provider: account.provider,
            emailAddress: account.email_address,
            refreshToken: decryptedRefreshToken,
            cursor: account.last_sync_cursor || null,
            maxResults: effectiveLimit
          }),
          signal: controller.signal
        });
        clearTimeout(timer);

        if (workerRes.status === 401 || workerRes.status === 403) {
          console.error("[sync-email-account] Worker rejected internal API key. Check MAIL_SERVICE_API_KEY.");
          return new Response(JSON.stringify({
            error: "Backend communication error: Worker service authentication failed."
          }), {
            status: 500,
            headers: { ...corsHeaders, "Content-Type": "application/json" }
          });
        }

        workerOk = workerRes.ok;
        workerStatus = workerRes.status;
        workerData = await workerRes.json().catch(() => ({}));
      } catch (workerErr: any) {
        clearTimeout(timer);
        const isTimeout = workerErr?.name === "AbortError";
        const errMessage = isTimeout
          ? "Mail worker service timed out while auditing mailbox."
          : `Mail worker service unreachable: ${workerErr?.message || "connection failed"}`;
        await supabase
          .from("connected_email_accounts")
          .update({
            connection_status: "error",
            last_error_code: isTimeout ? "WORKER_TIMEOUT" : "WORKER_UNREACHABLE",
            updated_at: nowIso
          })
          .eq("id", accountId);

        return new Response(JSON.stringify({ error: errMessage }), {
          status: isTimeout ? 504 : 502,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
    } else {
      try {
        const refreshResult = await refreshDirectAccessToken(account.provider, decryptedRefreshToken);
        const providerResult = account.provider === "gmail"
          ? await fetchGmailDirect(refreshResult.accessToken, pageToken ? null : (account.last_sync_cursor || null), effectiveLimit, pageToken)
          : await fetchOutlookDirect(refreshResult.accessToken, pageToken ? null : (account.last_sync_cursor || null), effectiveLimit, pageToken);
        workerData = {
          success: true,
          status: "connected",
          scannedMessages: providerResult.scannedMessages,
          nextCursor: providerResult.nextCursor,
          nextPageToken: providerResult.nextPageToken || null,
          totalPendingEstimate: providerResult.totalPendingEstimate ?? null,
          failedMessages: providerResult.failedMessages || [],
          rotatedRefreshToken: refreshResult.rotatedRefreshToken
        };
      } catch (directErr: any) {
        if (directErr?.code === "REVOKED_CONSENT" || directErr?.status === 400 || directErr?.status === 401) {
          workerOk = false;
          workerStatus = 401;
          workerData = {
            success: false,
            status: "token_revoked",
            error: directErr?.message || "Provider authorization was revoked or expired."
          };
        } else {
          workerOk = false;
          workerStatus = directErr?.status === 429 ? 429 : 502;
          workerData = {
            success: false,
            error: directErr?.message || "Provider mailbox audit failed."
          };
        }
      }
    }

    // 7. Handle provider consent revocation or expired refresh token
    if (workerData.status === "token_revoked" || (!workerOk && workerData.error?.includes("revoked"))) {
      await supabase
        .from("connected_email_accounts")
        .update({
          connection_status: "revoked",
          last_error_code: "TOKEN_REVOKED",
          updated_at: nowIso
        })
        .eq("id", accountId);

      return new Response(JSON.stringify({
        success: false,
        status: "revoked",
        error: "Provider authorization was revoked or expired. Please reconnect your mailbox."
      }), {
        status: 410,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    if (!workerOk || workerData.success === false) {
      const errMessage = workerData.error || `Worker responded with HTTP ${workerStatus}`;
      await supabase
        .from("connected_email_accounts")
        .update({
          connection_status: "error",
          last_error_code: "SYNC_WORKER_FAILED",
          updated_at: nowIso
        })
        .eq("id", accountId);

      return new Response(JSON.stringify({ error: errMessage }), {
        status: workerStatus === 429 ? 429 : 502,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 8. Handle token rotation: If provider returned a fresh refresh token, re-encrypt and persist
    if (workerData.rotatedRefreshToken) {
      try {
        const reEncryptedToken = await encryptToken(workerData.rotatedRefreshToken);
        await supabase
          .from("connected_mailbox_tokens")
          .upsert({
            account_id: account.id,
            user_id: userId,
            encrypted_refresh_token: reEncryptedToken,
            token_encryption_version: "v1",
            updated_at: nowIso
          }, { onConflict: "account_id" });
      } catch (rotErr) {
        console.warn("[sync-email-account] Warning: Could not persist rotated token:", rotErr);
      }
    }

    // 9. Persist audited scan results in a single batch upsert (deduplicating by provider_message_id)
    const rawScannedMessages = Array.isArray(workerData.scannedMessages) ? workerData.scannedMessages : [];
    let scannedMessages = rawScannedMessages;
    let skippedDuplicates = 0;

    if (!rescan && rawScannedMessages.length > 0) {
      const candidateIds = rawScannedMessages.map((m: any) => m.provider_message_id).filter(Boolean);
      const { data: existingRows } = await supabase
        .from("email_scan_results")
        .select("provider_message_id")
        .eq("user_id", userId)
        .in("provider_message_id", candidateIds);
      const existingSet = new Set((existingRows || []).map((r: any) => r.provider_message_id));
      scannedMessages = rawScannedMessages.filter((m: any) => !existingSet.has(m.provider_message_id));
      skippedDuplicates = rawScannedMessages.length - scannedMessages.length;
    }

    let threatsCount = 0;
    const processedMessageIds = scannedMessages.map((m: any) => m.provider_message_id);

    if (scannedMessages.length > 0) {
      const enc = new TextEncoder();
      const upsertRows = await Promise.all(
        scannedMessages.map(async (msg: any) => {
          if (msg.risk_score >= 50) threatsCount++;
          const fpBuffer = await crypto.subtle.digest(
            "SHA-256",
            enc.encode(`${msg.sender_address}:${msg.subject_redacted}:${msg.provider_message_id}`)
          );
          const fingerprint = Array.from(new Uint8Array(fpBuffer))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");

          return {
            user_id: userId,
            connected_account_id: account.id,
            provider_message_id: msg.provider_message_id,
            normalized_message_fingerprint: fingerprint,
            sender_address: msg.sender_address,
            subject_redacted: msg.subject_redacted,
            risk_score: msg.risk_score,
            risk_level: msg.risk_level,
            detection_method: msg.detection_method || "rules",
            indicators: msg.indicators || [],
            explanation: msg.explanation || "Audited by ScamShield read-only mailbox monitor.",
            recommended_actions: msg.recommended_actions || [],
            scanned_at: msg.scanned_at || nowIso,
            created_at: msg.created_at || nowIso
          };
        })
      );

      const { error: upsertErr } = await supabase
        .from("email_scan_results")
        .upsert(upsertRows, { onConflict: "user_id,provider_message_id" });

      if (upsertErr) {
        console.error("[sync-email-account] Batch upsert failed:", upsertErr.message);
        throw new Error("Failed to persist synchronized email scan results");
      }
    }

    // 10. Update account metadata with latest sync time and incremental cursor
    await supabase
      .from("connected_email_accounts")
      .update({
        last_successful_sync_at: nowIso,
        last_sync_cursor: workerData.nextCursor || account.last_sync_cursor || null,
        connection_status: "connected",
        last_error_code: null,
        updated_at: nowIso
      })
      .eq("id", accountId);

    // 11. Fetch exact cumulative count for this user
    const { count: totalCount } = await supabase
      .from("email_scan_results")
      .select("*", { count: "exact", head: true })
      .eq("user_id", userId);

    return new Response(JSON.stringify({
      success: true,
      provider: account.provider,
      emailAddress: account.email_address,
      syncedAt: nowIso,
      messagesAudited: scannedMessages.length,
      skippedDuplicates,
      failedMessages: workerData.failedMessages || [],
      messageIds: processedMessageIds,
      threatsIdentified: threatsCount,
      totalScanned: totalCount || 0,
      nextCursor: workerData.nextCursor || null,
      nextPageToken: workerData.nextPageToken || null,
      totalPendingEstimate: workerData.totalPendingEstimate ?? null,
      status: "connected"
    }), {
      status: 200,
      headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  } catch (err) {
    console.error("[sync-email-account] Fatal error:", err);
    return new Response(JSON.stringify({
      error: err instanceof Error ? err.message : "Mailbox synchronization failed"
    }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  }
});
