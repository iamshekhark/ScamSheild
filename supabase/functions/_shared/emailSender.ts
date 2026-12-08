// Transactional Email Dispatcher with Deduplication, Rate Limiting & Bounded Backoff Retries
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const MAIL_SERVICE_URL = Deno.env.get("MAIL_SERVICE_URL") || "";
const MAIL_SERVICE_API_KEY = Deno.env.get("MAIL_SERVICE_API_KEY") || "";
const RESEND_API_KEY = Deno.env.get("RESEND_API_KEY") || "";
const FROM_EMAIL = Deno.env.get("FROM_EMAIL") || "";
const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";

export interface SendEmailOptions {
  userId: string;
  to: string;
  subject: string;
  html: string;
  text?: string;
  notificationType: string;
  deduplicationKey: string;
  providerMessageId?: string;
}

export type EmailDispatchErrorCode =
  | "MAIL_CONFIGURATION_MISSING"
  | "MAIL_AUTHENTICATION_FAILED"
  | "MAIL_SENDER_NOT_VERIFIED"
  | "MAIL_PROVIDER_REJECTED"
  | "MAIL_PROVIDER_UNAVAILABLE"
  | "MAIL_PROVIDER_TIMEOUT"
  | "MAIL_REQUEST_TIMEOUT"
  | "MAIL_RATE_LIMITED"
  | "MAIL_INVALID_RECIPIENT"
  | "MAIL_DELIVERY_UNKNOWN"
  | "INTERNAL_ERROR";

export interface SendEmailResult {
  success: boolean;
  messageId?: string;
  deliveryStatus: "pending" | "delivered" | "failed" | "suppressed";
  attempts: number;
  attemptCount: number;
  providerAccepted: boolean;
  deliveryConfirmed: boolean;
  providerHttpStatus?: number;
  providerErrorCode?: string;
  error?: string;
  errorCode?: EmailDispatchErrorCode;
}

const PROVIDER_TIMEOUT_MS = 8000;
const EMAIL_ADDRESS_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function extractEmailAddress(value: string): string {
  const trimmed = String(value || "").trim();
  const angleMatch = trimmed.match(/<([^<>]+)>$/);
  return (angleMatch ? angleMatch[1] : trimmed).trim();
}

function isValidSenderAddress(value: string): boolean {
  const addr = extractEmailAddress(value);
  return Boolean(addr && EMAIL_ADDRESS_RE.test(addr));
}

function sanitizeDiagnosticMessage(raw: string): string {
  let msg = String(raw || "").trim();
  if (RESEND_API_KEY) {
    msg = msg.split(RESEND_API_KEY).join("[REDACTED]");
  }
  if (MAIL_SERVICE_API_KEY) {
    msg = msg.split(MAIL_SERVICE_API_KEY).join("[REDACTED]");
  }
  msg = msg.replace(/\b(re_[A-Za-z0-9_]{8,}|Bearer\s+[A-Za-z0-9._-]{8,})\b/gi, "[REDACTED]");
  return msg.slice(0, 300);
}

async function fetchWithProviderTimeout(url: string, init: RequestInit): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PROVIDER_TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function mapResendError(
  status: number,
  errData: Record<string, unknown>
): { code: EmailDispatchErrorCode; message: string; providerErrorCode?: string; retryable: boolean } {
  const rawMessage = String(errData?.message || errData?.error || "");
  const rawName = String(errData?.name || errData?.code || "").trim();
  const lowerMsg = rawMessage.toLowerCase();
  const lowerName = rawName.toLowerCase();
  const safeProviderCode = rawName ? rawName.slice(0, 64) : undefined;

  if (status === 429 || lowerName === "rate_limit_exceeded") {
    return {
      code: "MAIL_RATE_LIMITED",
      message: "Email provider rate limit reached.",
      providerErrorCode: safeProviderCode,
      retryable: false
    };
  }

  if (lowerName === "domain_not_verified" || /domain.*not.*verified|not verified|unverified domain|verify.*domain/.test(lowerMsg)) {
    return {
      code: "MAIL_SENDER_NOT_VERIFIED",
      message: "Sender domain or address is not verified with Resend.",
      providerErrorCode: safeProviderCode,
      retryable: false
    };
  }

  if (status === 401 || status === 403) {
    return {
      code: "MAIL_AUTHENTICATION_FAILED",
      message: "Email provider authentication or permission check failed.",
      providerErrorCode: safeProviderCode,
      retryable: false
    };
  }

  if (status === 400 || status === 422 || status === 409) {
    if (/recipient|to.*invalid|invalid.*to/.test(lowerMsg)) {
      return {
        code: "MAIL_INVALID_RECIPIENT",
        message: "Recipient email address was rejected by the email provider.",
        providerErrorCode: safeProviderCode,
        retryable: false
      };
    }
    return {
      code: "MAIL_PROVIDER_REJECTED",
      message: sanitizeDiagnosticMessage(rawMessage || `Email request rejected by provider (HTTP ${status}).`),
      providerErrorCode: safeProviderCode,
      retryable: false
    };
  }

  if (status >= 500) {
    return {
      code: "MAIL_PROVIDER_UNAVAILABLE",
      message: sanitizeDiagnosticMessage(rawMessage || `Email provider server error (HTTP ${status}).`),
      providerErrorCode: safeProviderCode,
      retryable: true
    };
  }

  return {
    code: "MAIL_DELIVERY_UNKNOWN",
    message: sanitizeDiagnosticMessage(rawMessage || `Unexpected provider response (HTTP ${status}).`),
    providerErrorCode: safeProviderCode,
    retryable: false
  };
}

export async function sendTransactionalEmail(opts: SendEmailOptions): Promise<SendEmailResult> {
  const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);

  // 1. Check deduplication in database
  const { data: existingLog } = await supabase
    .from("notification_delivery_log")
    .select("id, delivery_status, attempt_count, provider_message_id")
    .eq("user_id", opts.userId)
    .eq("deduplication_key", opts.deduplicationKey)
    .maybeSingle();

  const priorAttempts = typeof existingLog?.attempt_count === "number" ? existingLog.attempt_count : 0;

  if (existingLog && (existingLog.delivery_status === "delivered" || existingLog.delivery_status === "pending")) {
    return {
      success: true,
      messageId: existingLog.provider_message_id || undefined,
      deliveryStatus: "suppressed",
      attempts: 0,
      attemptCount: priorAttempts,
      providerAccepted: false,
      deliveryConfirmed: existingLog.delivery_status === "delivered",
      error: "Duplicate alert suppressed by deduplication key"
    };
  }

  // 2. Validate configuration, sender, recipient, and required content before making any HTTP request
  const cleanTo = String(opts.to || "").trim();
  const cleanFrom = String(FROM_EMAIL || "").trim();
  const cleanSubject = String(opts.subject || "").trim();
  const cleanHtml = String(opts.html || "").trim();
  const cleanText = typeof opts.text === "string" ? opts.text.trim() : "";

  const hasResendKey = Boolean(RESEND_API_KEY);
  const hasMailService = Boolean(MAIL_SERVICE_URL && MAIL_SERVICE_API_KEY);

  let lastError = "";
  let lastErrorCode: EmailDispatchErrorCode | undefined;
  let lastHttpStatus: number | undefined;
  let lastProviderErrorCode: string | undefined;
  let messageId = "";
  let success = false;
  let attemptsMade = 0;

  if (!hasResendKey && !hasMailService) {
    lastErrorCode = "MAIL_CONFIGURATION_MISSING";
    lastError = "RESEND_API_KEY is not configured on the server. Transactional email dispatch blocked.";
    console.warn(`[EmailSender] ${lastError}`);
  } else if (!cleanFrom) {
    lastErrorCode = "MAIL_CONFIGURATION_MISSING";
    lastError = "FROM_EMAIL is not configured on the server. Transactional email dispatch blocked.";
    console.warn(`[EmailSender] ${lastError}`);
  } else if (!isValidSenderAddress(cleanFrom)) {
    lastErrorCode = "MAIL_CONFIGURATION_MISSING";
    lastError = "Configured FROM_EMAIL sender address has invalid email syntax.";
    console.warn(`[EmailSender] ${lastError}`);
  } else if (!cleanTo || !EMAIL_ADDRESS_RE.test(cleanTo)) {
    lastErrorCode = "MAIL_INVALID_RECIPIENT";
    lastError = "Recipient email address is invalid.";
  } else if (!cleanSubject || (!cleanHtml && !cleanText)) {
    lastErrorCode = "MAIL_PROVIDER_REJECTED";
    lastError = "Email subject and body content (html or text) are required.";
  } else if (hasResendKey) {
    // 3. Primary provider: Resend REST API with bounded exponential backoff retry
    const idempotencyKey = String(opts.deduplicationKey || "").trim().slice(0, 256);

    for (let attempt = 1; attempt <= 3; attempt++) {
      attemptsMade += 1;
      try {
        const res = await fetchWithProviderTimeout("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${RESEND_API_KEY}`,
            "Content-Type": "application/json",
            "User-Agent": "ScamShield-Edge/1.0",
            ...(idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {})
          },
          body: JSON.stringify({
            from: cleanFrom,
            to: [cleanTo],
            subject: cleanSubject,
            ...(cleanHtml ? { html: cleanHtml } : {}),
            ...(cleanText ? { text: cleanText } : {})
          })
        });

        lastHttpStatus = res.status;

        if (!res.ok) {
          const errData = (await res.json().catch(() => ({}))) as Record<string, unknown>;
          const mapped = mapResendError(res.status, errData);
          lastErrorCode = mapped.code;
          lastError = mapped.message;
          lastProviderErrorCode = mapped.providerErrorCode;

          if (!mapped.retryable) {
            break;
          }
          throw new Error(mapped.message);
        }

        const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
        if (!data || typeof data.id !== "string" || !data.id.trim()) {
          lastErrorCode = "MAIL_DELIVERY_UNKNOWN";
          lastError = "Email provider returned an invalid or empty response payload.";
          break;
        }

        messageId = data.id.trim();
        success = true;
        break;
      } catch (err) {
        const isTimeout = err instanceof Error && err.name === "AbortError";
        if (isTimeout) {
          lastErrorCode = "MAIL_PROVIDER_TIMEOUT";
          lastError = "Email provider request timed out.";
        } else if (!lastErrorCode) {
          lastErrorCode = "MAIL_PROVIDER_UNAVAILABLE";
          lastError = sanitizeDiagnosticMessage(err instanceof Error ? err.message : String(err)) || "Email provider network request failed.";
        }
        console.warn(`[EmailSender] Attempt ${attempt} failed (${lastErrorCode}): ${lastError}`);
        if (attempt < 3) {
          // Exponential backoff: 300ms, 600ms
          await new Promise((resolve) => setTimeout(resolve, attempt * 300));
        }
      }
    }
  } else if (hasMailService) {
    // Optional dormant fallback: ScamShield Nodemailer SMTP microservice (only if MAIL_SERVICE_URL is explicitly set)
    for (let attempt = 1; attempt <= 3; attempt++) {
      attemptsMade += 1;
      try {
        const cleanBaseUrl = MAIL_SERVICE_URL.replace(/\/+$/, "");
        const res = await fetchWithProviderTimeout(`${cleanBaseUrl}/send`, {
          method: "POST",
          headers: {
            "X-API-Key": MAIL_SERVICE_API_KEY,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            to: cleanTo,
            subject: cleanSubject,
            html: cleanHtml,
            ...(cleanText ? { text: cleanText } : {}),
            notificationType: opts.notificationType,
            deduplicationKey: opts.deduplicationKey,
            providerMessageId: opts.providerMessageId
          })
        });

        lastHttpStatus = res.status;

        if (!res.ok) {
          const errData = (await res.json().catch(() => ({}))) as Record<string, unknown>;
          const mapped = mapResendError(res.status, errData);
          lastErrorCode = mapped.code;
          lastError = mapped.message;
          lastProviderErrorCode = mapped.providerErrorCode;
          if (!mapped.retryable) break;
          throw new Error(mapped.message);
        }

        const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
        messageId = (data && typeof data.messageId === "string" && data.messageId.trim()) ? data.messageId.trim() : `msg_${Date.now()}`;
        success = true;
        break;
      } catch (err) {
        const isTimeout = err instanceof Error && err.name === "AbortError";
        if (isTimeout) {
          lastErrorCode = "MAIL_PROVIDER_TIMEOUT";
          lastError = "Email provider request timed out.";
        } else if (!lastErrorCode) {
          lastErrorCode = "MAIL_PROVIDER_UNAVAILABLE";
          lastError = sanitizeDiagnosticMessage(err instanceof Error ? err.message : String(err)) || "Mail service network request failed.";
        }
        console.warn(`[EmailSender] Attempt ${attempt} failed (${lastErrorCode}): ${lastError}`);
        if (attempt < 3) {
          await new Promise((resolve) => setTimeout(resolve, attempt * 300));
        }
      }
    }
  }

  // 4. Record provider acceptance ('pending') or failure ('failed') in notification_delivery_log
  // A 200 response from Resend confirms provider acceptance, not confirmed inbox delivery.
  const deliveryStatus: SendEmailResult["deliveryStatus"] = success ? "pending" : "failed";
  const totalAttemptCount = priorAttempts + attemptsMade;
  const resolvedErrorCode: EmailDispatchErrorCode | undefined = success
    ? undefined
    : (lastErrorCode || "MAIL_DELIVERY_UNKNOWN");

  await supabase.from("notification_delivery_log").upsert({
    user_id: opts.userId,
    notification_type: opts.notificationType,
    deduplication_key: opts.deduplicationKey,
    provider_message_id: success ? (opts.providerMessageId || messageId || null) : (opts.providerMessageId || null),
    delivery_status: deliveryStatus,
    attempt_count: totalAttemptCount,
    last_error_code: resolvedErrorCode || null,
    sent_at: null
  }, { onConflict: "user_id,deduplication_key" });

  return {
    success,
    messageId: success ? messageId : undefined,
    deliveryStatus,
    attempts: attemptsMade,
    attemptCount: totalAttemptCount,
    providerAccepted: success,
    deliveryConfirmed: false,
    providerHttpStatus: lastHttpStatus,
    providerErrorCode: success ? undefined : lastProviderErrorCode,
    error: success ? undefined : lastError,
    errorCode: resolvedErrorCode
  };
}
