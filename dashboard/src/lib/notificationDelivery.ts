import type { NotificationDeliveryLog } from "./supabase";

export interface DeliveryErrorDescription {
  code: string;
  label: string;
  explanation: string;
  isConfigurationError: boolean;
}

const ERROR_DESCRIPTIONS: Record<string, Omit<DeliveryErrorDescription, "code">> = {
  MAIL_CONFIGURATION_MISSING: {
    label: "Provider not configured",
    explanation:
      "Outbound mail provider secrets (RESEND_API_KEY + FROM_EMAIL, or MAIL_SERVICE_URL + MAIL_SERVICE_API_KEY) are not configured on the server. No provider request was attempted.",
    isConfigurationError: true
  },
  MAIL_PROVIDER_UNAVAILABLE: {
    label: "Provider unavailable",
    explanation: "The mail provider returned a server error (5xx) or was temporarily unreachable.",
    isConfigurationError: false
  },
  MAIL_PROVIDER_REJECTED: {
    label: "Provider rejected message",
    explanation: "The mail provider rejected the sender identity, payload, or recipient.",
    isConfigurationError: false
  },
  MAIL_REQUEST_TIMEOUT: {
    label: "Provider request timed out",
    explanation: "The outbound mail request exceeded the provider timeout window.",
    isConfigurationError: false
  },
  MAIL_PROVIDER_TIMEOUT: {
    label: "Provider request timed out",
    explanation: "The outbound mail request exceeded the provider timeout window.",
    isConfigurationError: false
  },
  MAIL_INVALID_RECIPIENT: {
    label: "Invalid recipient address",
    explanation: "The recipient email address failed validation or was rejected by the provider.",
    isConfigurationError: false
  },
  MAIL_AUTHENTICATION_FAILED: {
    label: "Provider authentication failed",
    explanation: "The configured mail provider API key or credentials were rejected.",
    isConfigurationError: true
  },
  MAIL_SENDER_NOT_VERIFIED: {
    label: "Sender domain not verified",
    explanation: "The configured FROM_EMAIL sender address or domain is not verified with the mail provider.",
    isConfigurationError: true
  },
  MAIL_RATE_LIMITED: {
    label: "Provider rate limited",
    explanation: "The mail provider rejected the request due to rate limiting (HTTP 429).",
    isConfigurationError: false
  },
  MAIL_DELIVERY_UNKNOWN: {
    label: "Unknown delivery failure",
    explanation: "Delivery failed due to an unexpected transport or runtime error.",
    isConfigurationError: false
  },
  INTERNAL_ERROR: {
    label: "Internal delivery error",
    explanation: "An unexpected internal error occurred while preparing or sending the email.",
    isConfigurationError: false
  }
};

/**
 * Maps a stored `last_error_code` (or legacy prose string) to a structured, user-readable explanation.
 */
export function describeDeliveryErrorCode(rawCode?: string | null): DeliveryErrorDescription {
  const trimmed = String(rawCode || "").trim();
  if (!trimmed) {
    return {
      code: "MAIL_DELIVERY_UNKNOWN",
      label: "No error code recorded",
      explanation: "No structured failure reason was recorded for this legacy entry.",
      isConfigurationError: false
    };
  }

  if (ERROR_DESCRIPTIONS[trimmed]) {
    return { code: trimmed, ...ERROR_DESCRIPTIONS[trimmed] };
  }

  const lower = trimmed.toLowerCase();
  if (lower.includes("neither mail_service_url nor resend_api_key") || lower.includes("not configured")) {
    return { code: "MAIL_CONFIGURATION_MISSING", ...ERROR_DESCRIPTIONS.MAIL_CONFIGURATION_MISSING };
  }
  if (lower.includes("timed out") || lower.includes("timeout")) {
    return { code: "MAIL_REQUEST_TIMEOUT", ...ERROR_DESCRIPTIONS.MAIL_REQUEST_TIMEOUT };
  }
  if (lower.includes("verify") || lower.includes("unverified") || lower.includes("domain")) {
    return { code: "MAIL_SENDER_NOT_VERIFIED", ...ERROR_DESCRIPTIONS.MAIL_SENDER_NOT_VERIFIED };
  }
  if (lower.includes("auth") || lower.includes("credential")) {
    return { code: "MAIL_AUTHENTICATION_FAILED", ...ERROR_DESCRIPTIONS.MAIL_AUTHENTICATION_FAILED };
  }
  if (lower.includes("recipient")) {
    return { code: "MAIL_INVALID_RECIPIENT", ...ERROR_DESCRIPTIONS.MAIL_INVALID_RECIPIENT };
  }
  if (lower.includes("rejected")) {
    return { code: "MAIL_PROVIDER_REJECTED", ...ERROR_DESCRIPTIONS.MAIL_PROVIDER_REJECTED };
  }
  if (lower.includes("rate limit")) {
    return { code: "MAIL_RATE_LIMITED", ...ERROR_DESCRIPTIONS.MAIL_RATE_LIMITED };
  }

  return {
    code: trimmed,
    label: trimmed,
    explanation: "Outbound delivery did not complete for this notification.",
    isConfigurationError: false
  };
}

export function formatDeliveryTimestamp(log: Pick<NotificationDeliveryLog, "sent_at" | "created_at">): {
  label: "Delivered At" | "Logged At";
  iso: string;
  formatted: string;
} {
  const iso = log.sent_at || log.created_at;
  const label = log.sent_at ? "Delivered At" : "Logged At";
  const parsed = new Date(iso);
  return {
    label,
    iso,
    formatted: Number.isNaN(parsed.getTime()) ? String(iso) : parsed.toLocaleString()
  };
}

export function summarizeDeliveryFailures(logs: NotificationDeliveryLog[]): {
  failedCount: number;
  configErrorCount: number;
  headline: string;
  detail: string;
} {
  const failedLogs = logs.filter((l) => l.delivery_status === "failed");
  const configErrors = failedLogs.filter((l) => describeDeliveryErrorCode(l.last_error_code).isConfigurationError);

  if (failedLogs.length === 0) {
    return { failedCount: 0, configErrorCount: 0, headline: "", detail: "" };
  }

  if (configErrors.length === failedLogs.length) {
    return {
      failedCount: failedLogs.length,
      configErrorCount: configErrors.length,
      headline: "Mail provider not configured on server:",
      detail:
        "Notification events were logged in Supabase, but outbound delivery was blocked before any provider request (0 attempts) because RESEND_API_KEY + FROM_EMAIL or MAIL_SERVICE_URL is not configured in Edge Function secrets."
    };
  }

  if (configErrors.length > 0) {
    return {
      failedCount: failedLogs.length,
      configErrorCount: configErrors.length,
      headline: "Delivery blocked or failed:",
      detail: `${configErrors.length} of ${failedLogs.length} failed entries were blocked by missing/unverified provider configuration; click any row below to inspect its failure code, attempt count, and timestamp.`
    };
  }

  return {
    failedCount: failedLogs.length,
    configErrorCount: 0,
    headline: "Why deliveries show FAILED:",
    detail:
      "Outbound provider delivery failed or timed out. Click any row below to inspect its structured failure code, attempt count, and provider message ID."
  };
}
