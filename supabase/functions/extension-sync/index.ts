// Supabase Edge Function: extension-sync
// Handles opt-in extension pairing, scoped device-token visit ingestion, device revocation, and privacy controls.
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { corsFor, handleCors } from "../_shared/cors.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";

const ALLOWED_SCAN_STATUSES = new Set([
  "completed",
  "incomplete",
  "failed",
  "unavailable",
  "not_yet_scanned"
]);

const ALLOWED_RETENTION_DAYS = new Set([7, 30, 90, 365]);

function jsonResponse(req: Request, body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsFor(req), "Content-Type": "application/json" }
  });
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function generatePairingCode(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const rand = new Uint8Array(8);
  crypto.getRandomValues(rand);
  let raw = "";
  for (let i = 0; i < 8; i++) {
    raw += alphabet[rand[i] % alphabet.length];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

function normalizePairingCode(code: string): string {
  return String(code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
}

function generateDeviceToken(): string {
  const rand = new Uint8Array(32);
  crypto.getRandomValues(rand);
  const hex = Array.from(rand).map((b) => b.toString(16).padStart(2, "0")).join("");
  return `ss_dev_${hex}`;
}

function sanitizeNormalizedUrl(rawUrl: unknown): string | null {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return `${parsed.origin}${parsed.pathname}`.slice(0, 500);
  } catch {
    return null;
  }
}

function sanitizeEvent(raw: Record<string, unknown>, userId: string, deviceId: string, fullUrlSync: boolean) {
  const eventId = typeof raw.event_id === "string" ? raw.event_id.trim().slice(0, 128) : "";
  const domain = typeof raw.domain === "string" ? raw.domain.trim().toLowerCase().slice(0, 253) : "";
  if (!eventId || !domain || /\s/.test(domain)) return null;

  const rawScore = raw.risk_score;
  const riskScore =
    typeof rawScore === "number" && Number.isFinite(rawScore)
      ? Math.max(0, Math.min(100, Math.round(rawScore)))
      : null;

  const scanStatus = ALLOWED_SCAN_STATUSES.has(String(raw.scan_status || ""))
    ? String(raw.scan_status)
    : "completed";

  const reasons = Array.isArray(raw.detection_reasons)
    ? raw.detection_reasons.slice(0, 10).map((r: unknown) => {
        const item = (r && typeof r === "object" ? r : {}) as Record<string, unknown>;
        return {
          code: String(item.code || "SIGNAL").slice(0, 64),
          title: String(item.title || "Indicator").slice(0, 140),
          severity: String(item.severity || "LOW").toUpperCase().slice(0, 16)
        };
      })
    : [];

  return {
    user_id: userId,
    device_id: deviceId,
    event_id: eventId,
    domain,
    normalized_url: fullUrlSync ? sanitizeNormalizedUrl(raw.normalized_url) : null,
    page_title: fullUrlSync && typeof raw.page_title === "string" ? raw.page_title.trim().slice(0, 140) : null,
    visited_at: typeof raw.visited_at === "string" ? raw.visited_at : new Date().toISOString(),
    risk_score: riskScore,
    risk_category: String(raw.risk_category || "UNKNOWN").toUpperCase().slice(0, 32),
    detection_reasons: reasons,
    scan_status: scanStatus,
    engine_version: String(raw.engine_version || "8.3").slice(0, 24)
  };
}

async function authenticateUser(req: Request, supabase: ReturnType<typeof createClient>) {
  const authHeader = req.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) return null;
  const token = authHeader.slice(7).trim();
  if (!token) return null;
  const { data, error } = await supabase.auth.getUser(token);
  if (error || !data?.user) return null;
  return data.user;
}

serve(async (req) => {
  const cors = handleCors(req);
  if (cors) return cors;

  if (req.method !== "POST") {
    return jsonResponse(req, { ok: false, error: "Method not allowed" }, 405);
  }

  try {
    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);
    const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
    const action = String(body.action || "");

    // 1. Exchange short-lived single-use pairing code (called by extension)
    if (action === "exchange_pairing_code") {
      const normalized = normalizePairingCode(String(body.pairing_code || ""));
      if (normalized.length < 6) {
        return jsonResponse(req, { ok: false, error_code: "INVALID_CODE", error: "Invalid pairing code format" }, 400);
      }

      const codeHash = await sha256Hex(normalized);
      const nowIso = new Date().toISOString();

      const { data: codeRow, error: lookupErr } = await supabase
        .from("extension_pairing_codes")
        .select("id, user_id, expires_at, used_at")
        .eq("code_hash", codeHash)
        .is("used_at", null)
        .gt("expires_at", nowIso)
        .maybeSingle();

      if (lookupErr || !codeRow) {
        return jsonResponse(req, { ok: false, error_code: "INVALID_OR_EXPIRED_CODE", error: "Pairing code is invalid or expired" }, 401);
      }

      const { data: consumedRow, error: consumeErr } = await supabase
        .from("extension_pairing_codes")
        .update({ used_at: nowIso })
        .eq("id", codeRow.id)
        .is("used_at", null)
        .select("id")
        .maybeSingle();

      if (consumeErr || !consumedRow) {
        return jsonResponse(req, { ok: false, error_code: "CODE_ALREADY_USED", error: "Pairing code has already been used" }, 409);
      }

      const deviceToken = generateDeviceToken();
      const tokenHash = await sha256Hex(deviceToken);
      const deviceName = String(body.device_name || "Chrome Browser").trim().slice(0, 80) || "Chrome Browser";

      const { data: deviceRow, error: devErr } = await supabase
        .from("extension_devices")
        .insert({
          user_id: codeRow.user_id,
          device_name: deviceName,
          token_hash: tokenHash,
          token_prefix: deviceToken.slice(0, 12),
          status: "active",
          last_seen_at: nowIso
        })
        .select("id, device_name")
        .single();

      if (devErr || !deviceRow) {
        return jsonResponse(req, { ok: false, error: "Failed to register extension device" }, 500);
      }

      await supabase
        .from("user_privacy_settings")
        .upsert({ user_id: codeRow.user_id }, { onConflict: "user_id", ignoreDuplicates: true });

      const { data: userLookup } = await supabase.auth.admin.getUserById(codeRow.user_id);

      return jsonResponse(req, {
        ok: true,
        device_id: deviceRow.id,
        device_name: deviceRow.device_name,
        device_token: deviceToken,
        user_email: userLookup?.user?.email || null
      });
    }

    // 2. Ingest website visit events (called by extension with X-Extension-Device-Token)
    if (action === "ingest_events") {
      const rawToken = req.headers.get("X-Extension-Device-Token") || "";
      if (!rawToken.startsWith("ss_dev_")) {
        return jsonResponse(req, { ok: false, error_code: "EXTENSION_NOT_PAIRED", error: "Missing or invalid device token" }, 401);
      }

      const tokenHash = await sha256Hex(rawToken);
      const { data: device, error: devErr } = await supabase
        .from("extension_devices")
        .select("id, user_id, status")
        .eq("token_hash", tokenHash)
        .maybeSingle();

      if (devErr || !device) {
        return jsonResponse(req, { ok: false, error_code: "EXTENSION_NOT_PAIRED", error: "Extension device not recognized" }, 401);
      }
      if (device.status !== "active") {
        return jsonResponse(req, { ok: false, error_code: "EXTENSION_REVOKED", error: "Extension device has been revoked" }, 401);
      }

      const { data: privacy } = await supabase
        .from("user_privacy_settings")
        .select("website_history_sync_enabled, full_url_sync_enabled")
        .eq("user_id", device.user_id)
        .maybeSingle();

      if (!privacy?.website_history_sync_enabled) {
        return jsonResponse(req, { ok: true, inserted: 0, sync_paused: true, error_code: "SYNC_DISABLED" });
      }

      const incoming = Array.isArray(body.events) ? body.events.slice(0, 50) : [];
      const sanitized = incoming
        .map((e) => sanitizeEvent((e && typeof e === "object" ? e : {}) as Record<string, unknown>, device.user_id, device.id, Boolean(privacy.full_url_sync_enabled)))
        .filter((row): row is NonNullable<typeof row> => row !== null);

      if (sanitized.length > 0) {
        const { error: upsertErr } = await supabase
          .from("website_visit_events")
          .upsert(sanitized, { onConflict: "user_id,event_id", ignoreDuplicates: true });

        if (upsertErr) {
          return jsonResponse(req, { ok: false, error: upsertErr.message }, 500);
        }
      }

      await supabase
        .from("extension_devices")
        .update({ last_seen_at: new Date().toISOString() })
        .eq("id", device.id);

      return jsonResponse(req, { ok: true, inserted: sanitized.length });
    }

    // All remaining actions require a valid Supabase User JWT
    const user = await authenticateUser(req, supabase);
    if (!user) {
      return jsonResponse(req, { ok: false, error_code: "AUTH_REQUIRED", error: "Valid user session required" }, 401);
    }

    if (action === "create_pairing_code") {
      const tenMinutesAgo = new Date(Date.now() - 10 * 60_000).toISOString();
      const { count } = await supabase
        .from("extension_pairing_codes")
        .select("id", { count: "exact", head: true })
        .eq("user_id", user.id)
        .gte("created_at", tenMinutesAgo);

      if ((count || 0) >= 5) {
        return jsonResponse(req, { ok: false, error_code: "RATE_LIMITED", error: "Too many pairing codes generated recently. Try again shortly." }, 429);
      }

      const pairingCode = generatePairingCode();
      const codeHash = await sha256Hex(normalizePairingCode(pairingCode));
      const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();

      const { error: insErr } = await supabase
        .from("extension_pairing_codes")
        .insert({
          user_id: user.id,
          code_hash: codeHash,
          expires_at: expiresAt
        });

      if (insErr) {
        return jsonResponse(req, { ok: false, error: insErr.message }, 500);
      }

      return jsonResponse(req, { ok: true, pairing_code: pairingCode, expires_at: expiresAt });
    }

    if (action === "revoke_device") {
      const deviceId = String(body.device_id || "").trim();
      if (!deviceId) {
        return jsonResponse(req, { ok: false, error: "device_id is required" }, 400);
      }
      const { error: revErr } = await supabase
        .from("extension_devices")
        .update({ status: "revoked", revoked_at: new Date().toISOString() })
        .eq("id", deviceId)
        .eq("user_id", user.id);

      if (revErr) {
        return jsonResponse(req, { ok: false, error: revErr.message }, 500);
      }
      return jsonResponse(req, { ok: true, device_id: deviceId });
    }

    if (action === "delete_history") {
      let query = supabase
        .from("website_visit_events")
        .delete()
        .eq("user_id", user.id);

      if (typeof body.domain === "string" && body.domain.trim()) {
        query = query.eq("domain", body.domain.trim().toLowerCase());
      }

      const { error: delErr } = await query;
      if (delErr) {
        return jsonResponse(req, { ok: false, error: delErr.message }, 500);
      }
      return jsonResponse(req, { ok: true });
    }

    if (action === "update_privacy_settings") {
      const patch: Record<string, unknown> = {
        user_id: user.id,
        updated_at: new Date().toISOString()
      };
      if (typeof body.website_history_sync_enabled === "boolean") {
        patch.website_history_sync_enabled = body.website_history_sync_enabled;
      }
      if (typeof body.full_url_sync_enabled === "boolean") {
        patch.full_url_sync_enabled = body.full_url_sync_enabled;
      }
      if (typeof body.retention_days === "number" && ALLOWED_RETENTION_DAYS.has(body.retention_days)) {
        patch.retention_days = body.retention_days;
      }

      const { data: updated, error: setErr } = await supabase
        .from("user_privacy_settings")
        .upsert(patch, { onConflict: "user_id" })
        .select("*")
        .single();

      if (setErr) {
        return jsonResponse(req, { ok: false, error: setErr.message }, 500);
      }
      return jsonResponse(req, { ok: true, settings: updated });
    }

    if (action === "get_sync_overview") {
      const [{ data: settings }, { data: devices }, { count: totalEvents }] = await Promise.all([
        supabase.from("user_privacy_settings").select("*").eq("user_id", user.id).maybeSingle(),
        supabase
          .from("extension_devices")
          .select("id, device_name, token_prefix, status, last_seen_at, revoked_at, created_at")
          .eq("user_id", user.id)
          .order("created_at", { ascending: false }),
        supabase
          .from("website_visit_events")
          .select("id", { count: "exact", head: true })
          .eq("user_id", user.id)
      ]);

      return jsonResponse(req, {
        ok: true,
        settings: settings || {
          user_id: user.id,
          website_history_sync_enabled: false,
          full_url_sync_enabled: false,
          retention_days: 30
        },
        devices: devices || [],
        total_events: totalEvents || 0
      });
    }

    return jsonResponse(req, { ok: false, error: `Unknown action: ${action}` }, 400);
  } catch (err) {
    return jsonResponse(req, { ok: false, error: err instanceof Error ? err.message : "Internal server error" }, 500);
  }
});
