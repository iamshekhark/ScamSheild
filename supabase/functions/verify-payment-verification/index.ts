// Supabase Edge Function: verify-payment-verification
// Phase 6.0 / 6.1 / 6.2: Dual UPI Beneficiary & Transaction/Settlement Verification + Webhook Security
// Keeps all provider credentials strictly server-side and returns structured safe error categories.

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { corsHeaders, handleCors } from "../_shared/cors.ts";
import { getAuthenticatedUser } from "../_shared/authHelper.ts";
import {
  PayUVerificationProvider,
  selectConfiguredPaymentProvider,
  validateUpiFormat,
  type ProviderRuntimeEnv,
} from "../_shared/paymentVerificationProviders.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";

export type StructuredErrorCode =
  | "FUNCTION_NOT_FOUND"
  | "AUTH_REQUIRED"
  | "INVALID_REQUEST"
  | "RATE_LIMITED"
  | "PROVIDER_NOT_CONFIGURED"
  | "PROVIDER_TIMEOUT"
  | "PROVIDER_UNAVAILABLE"
  | "DATABASE_ERROR"
  | "INTERNAL_ERROR";

function jsonError(status: number, error_code: StructuredErrorCode, message: string): Response {
  return new Response(
    JSON.stringify({
      error: message,
      error_code,
      verification_state: "VERIFICATION_UNAVAILABLE",
    }),
    { status, headers: { ...corsHeaders, "Content-Type": "application/json" } }
  );
}

function getProviderEnv(): ProviderRuntimeEnv {
  return {
    PAYMENT_VERIFICATION_PROVIDER: Deno.env.get("PAYMENT_VERIFICATION_PROVIDER") || "",
    PAYU_MERCHANT_KEY: Deno.env.get("PAYU_MERCHANT_KEY") || "",
    PAYU_MERCHANT_SALT: Deno.env.get("PAYU_MERCHANT_SALT") || "",
    PAYU_ENV: Deno.env.get("PAYU_ENV") || "test",
  };
}

const rateMap = new Map<string, number[]>();
function checkRateLimit(userId: string, limit = 20, windowMs = 60_000): boolean {
  const now = Date.now();
  const prev = (rateMap.get(userId) || []).filter((t) => now - t < windowMs);
  if (prev.length >= limit) return false;
  prev.push(now);
  rateMap.set(userId, prev);
  return true;
}

serve(async (req) => {
  const corsRes = handleCors(req);
  if (corsRes) return corsRes;

  if (req.method !== "POST") {
    return jsonError(405, "INVALID_REQUEST", "Only POST requests are supported.");
  }

  try {
    const env = getProviderEnv();
    const url = new URL(req.url);
    const isWebhook = url.searchParams.get("action") === "webhook";

    const supabase = SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY
      ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
      : null;

    if (isWebhook) {
      const rawBody = await req.text();
      const headersObj: Record<string, string | undefined> = {};
      req.headers.forEach((v, k) => {
        headersObj[k.toLowerCase()] = v;
      });

      const provider = new PayUVerificationProvider(env);

      const verified = await provider.verifyWebhookSignature(rawBody, headersObj);
      if (!verified.valid || !verified.event_id) {
        return new Response(
          JSON.stringify({
            accepted: false,
            error_code: "INVALID_REQUEST",
            reason: verified.reason || "INVALID_WEBHOOK",
          }),
          { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }

      if (supabase) {
        const { error: insertErr } = await supabase
          .from("payment_provider_events")
          .upsert(
            {
              provider: verified.provider,
              provider_event_id: verified.event_id,
              transaction_ref: verified.transaction_ref,
              verified_event_status: verified.verified_event_status || "verified",
              event_payload: {
                event_type: verified.event_type,
                transaction_ref: verified.transaction_ref,
              },
              event_timestamp: new Date().toISOString(),
            },
            { onConflict: "provider,provider_event_id", ignoreDuplicates: true }
          );
        if (insertErr) {
          return jsonError(500, "DATABASE_ERROR", "Failed to persist verified webhook event.");
        }
      }

      return new Response(
        JSON.stringify({
          accepted: true,
          provider: verified.provider,
          event_id: verified.event_id,
          verified_event_status: verified.verified_event_status,
        }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    if (!supabase) {
      return jsonError(500, "INTERNAL_ERROR", "Server Supabase configuration is unavailable.");
    }

    // Authenticated user actions (getAuthenticatedUser expects (req, supabase) and returns { id, email } | null)
    const authUser = await getAuthenticatedUser(req, supabase);
    if (!authUser?.id) {
      return jsonError(401, "AUTH_REQUIRED", "Authentication required or session expired.");
    }

    if (!checkRateLimit(authUser.id)) {
      return jsonError(429, "RATE_LIMITED", "Rate limit exceeded. Please wait before retrying.");
    }

    let body: Record<string, unknown>;
    try {
      body = await req.json();
    } catch {
      return jsonError(400, "INVALID_REQUEST", "Request body must be valid JSON.");
    }

    if (!body || typeof body !== "object") {
      return jsonError(400, "INVALID_REQUEST", "Request body must be a JSON object.");
    }

    const action = String(body.action || "");
    const provider = selectConfiguredPaymentProvider(env);
    const nowIso = new Date().toISOString();

    if (action === "verify_beneficiary") {
      const upiId = String(body.upi_id || "").trim();
      if (!upiId) {
        return jsonError(400, "INVALID_REQUEST", "Field 'upi_id' is required for beneficiary verification.");
      }

      const { valid, normalized } = validateUpiFormat(upiId);
      const consentObtained = body.consent_obtained === true;

      if (!provider || !provider.isConfigured()) {
        return new Response(
          JSON.stringify({
            upi_id: normalized,
            identifier_format_status: valid ? "VALID" : "INVALID",
            beneficiary_verification_status: "UNVERIFIED",
            verified_beneficiary_name: null,
            provider: provider ? provider.providerName : "none",
            environment: "unconfigured",
            provider_configured: false,
            provider_reference: null,
            verification_timestamp: nowIso,
            response_time_ms: null,
            consent_record: {
              obtained: consentObtained,
              reference: body.consent_reference || null,
              timestamp: body.consent_timestamp || null,
              purpose: body.consent_purpose || null,
            },
            provider_response_status: "NOT_CONFIGURED",
            error_code: "PROVIDER_NOT_CONFIGURED",
          }),
          { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }

      const result = await provider.verifyBeneficiary({
        upi_id: upiId,
        expected_name: typeof body.expected_name === "string" ? body.expected_name.trim() : undefined,
        consent_obtained: consentObtained,
        consent_reference: typeof body.consent_reference === "string" ? body.consent_reference.trim() : undefined,
        consent_timestamp: typeof body.consent_timestamp === "string" ? body.consent_timestamp : nowIso,
        consent_purpose: typeof body.consent_purpose === "string" ? body.consent_purpose.trim() : undefined,
      });

      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    if (action === "verify_transaction") {
      const hasAnyId = Boolean(
        (typeof body.provider_order_id === "string" && body.provider_order_id.trim()) ||
          (typeof body.provider_payment_id === "string" && body.provider_payment_id.trim()) ||
          (typeof body.utr_rrn === "string" && body.utr_rrn.trim())
      );
      if (!hasAnyId) {
        return jsonError(400, "INVALID_REQUEST", "Provide at least one identifier (provider_order_id, provider_payment_id, or utr_rrn).");
      }

      if (!provider || !provider.isConfigured()) {
        return new Response(
          JSON.stringify({
            provider: provider ? provider.providerName : "none",
            environment: "unconfigured",
            provider_configured: false,
            transaction_status: "UNKNOWN",
            settlement_status: "UNVERIFIED",
            provider_reference: body.provider_order_id || body.provider_payment_id || null,
            amount: null,
            currency: null,
            last_verification_timestamp: nowIso,
            response_time_ms: null,
            provider_response_status: "NOT_CONFIGURED",
            error_code: "PROVIDER_NOT_CONFIGURED",
          }),
          { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }

      const result = await provider.verifyTransaction({
        provider_name: typeof body.provider_name === "string" ? body.provider_name.trim() : undefined,
        provider_order_id: typeof body.provider_order_id === "string" ? body.provider_order_id.trim() : undefined,
        provider_payment_id: typeof body.provider_payment_id === "string" ? body.provider_payment_id.trim() : undefined,
        utr_rrn: typeof body.utr_rrn === "string" ? body.utr_rrn.trim() : undefined,
        amount: typeof body.amount === "number" ? body.amount : undefined,
        currency: typeof body.currency === "string" ? body.currency.trim() : undefined,
        transaction_timestamp: typeof body.transaction_timestamp === "string" ? body.transaction_timestamp : undefined,
      });

      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    return jsonError(400, "INVALID_REQUEST", "Unsupported verification action. Expected 'verify_beneficiary' or 'verify_transaction'.");
  } catch {
    return jsonError(500, "INTERNAL_ERROR", "Unexpected server error during payment verification.");
  }
});
