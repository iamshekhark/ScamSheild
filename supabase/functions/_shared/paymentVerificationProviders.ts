// ScamShield Phase 6.x — PayU Payment Verification Provider Adapter
// Uses official PayU postservice (info.payu.in) with server-side SHA-512 hashing.
// Never fabricates verification or settlement status and never exposes Merchant Key/Salt to clients.

export type ProviderId = "payu";

export type BeneficiaryVerificationStatus =
  | "VERIFIED"
  | "NOT_VERIFIED"
  | "PENDING"
  | "UNSUPPORTED"
  | "UNAVAILABLE"
  | "UNVERIFIED";

export type TransactionStatus =
  | "SUCCESS"
  | "FAILED"
  | "PENDING"
  | "NOT_FOUND"
  | "UNKNOWN"
  | "UNAVAILABLE";

export type SettlementStatus =
  | "SETTLED"
  | "PENDING"
  | "ON_HOLD"
  | "NOT_SETTLED"
  | "REVERSED"
  | "NOT_APPLICABLE"
  | "UNVERIFIED";

export interface BeneficiaryVerificationRequest {
  upi_id: string;
  expected_name?: string;
  consent_obtained: boolean;
  consent_reference?: string;
  consent_timestamp?: string;
  consent_purpose?: string;
}

export interface BeneficiaryVerificationResult {
  upi_id: string;
  identifier_format_status: "VALID" | "INVALID";
  beneficiary_verification_status: BeneficiaryVerificationStatus;
  verified_beneficiary_name: string | null;
  name_match_result?: string | null;
  provider: ProviderId | "none";
  environment: "production" | "unconfigured";
  provider_configured: boolean;
  provider_reference: string | null;
  verification_timestamp: string;
  response_time_ms: number | null;
  consent_record: {
    obtained: boolean;
    reference: string | null;
    timestamp: string | null;
    purpose: string | null;
  };
  provider_response_status: string;
  error_code: string | null;
}

export interface TransactionVerificationRequest {
  provider_name?: string;
  provider_order_id?: string;
  provider_payment_id?: string;
  utr_rrn?: string;
  amount?: number;
  currency?: string;
  transaction_timestamp?: string;
}

export interface TransactionVerificationResult {
  provider: ProviderId | "none";
  environment: "production" | "unconfigured";
  provider_configured: boolean;
  transaction_status: TransactionStatus;
  settlement_status: SettlementStatus;
  provider_reference: string | null;
  amount: number | null;
  currency: string | null;
  last_verification_timestamp: string;
  response_time_ms: number | null;
  provider_response_status: string;
  error_code: string | null;
  insufficient_information?: boolean;
}

export interface WebhookVerificationResult {
  valid: boolean;
  provider: ProviderId;
  event_id: string | null;
  event_type: string | null;
  transaction_ref: string | null;
  verified_event_status: string | null;
  reason?: string;
}

export interface PaymentVerificationProvider {
  readonly providerName: ProviderId;
  isConfigured(): boolean;
  verifyBeneficiary(req: BeneficiaryVerificationRequest): Promise<BeneficiaryVerificationResult>;
  verifyTransaction(req: TransactionVerificationRequest): Promise<TransactionVerificationResult>;
  verifyWebhookSignature(
    rawBody: string,
    headers: Record<string, string | undefined>,
    nowMs?: number
  ): Promise<WebhookVerificationResult>;
}

export interface ProviderRuntimeEnv {
  PAYMENT_VERIFICATION_PROVIDER?: string;
  PAYU_MERCHANT_KEY?: string;
  PAYU_MERCHANT_SALT?: string;
  PAYU_ENV?: string;
}

export function validateUpiFormat(rawUpi: string): { valid: boolean; normalized: string } {
  const normalized = (rawUpi || "").trim().toLowerCase();
  const valid = /^[a-z0-9.\-_]{2,256}@[a-z0-9]{2,64}$/i.test(normalized) && !normalized.includes("..");
  return { valid, normalized };
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function sha512Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-512", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const DEFAULT_TIMEOUT_MS = 6000;

export class PayUVerificationProvider implements PaymentVerificationProvider {
  readonly providerName: ProviderId = "payu";
  private readonly merchantKey: string;
  private readonly merchantSalt: string;
  private readonly fetchImpl: typeof fetch;

  constructor(env: ProviderRuntimeEnv, fetchImpl: typeof fetch = fetch) {
    this.merchantKey = (env.PAYU_MERCHANT_KEY || "").trim();
    this.merchantSalt = (env.PAYU_MERCHANT_SALT || "").trim();
    this.fetchImpl = fetchImpl;
  }

  private get environmentLabel(): "production" {
    return "production";
  }

  private get postServiceUrl(): string {
    return "https://info.payu.in/merchant/postservice?form=2";
  }

  isConfigured(): boolean {
    return Boolean(this.merchantKey && this.merchantSalt);
  }

  async verifyBeneficiary(req: BeneficiaryVerificationRequest): Promise<BeneficiaryVerificationResult> {
    const nowIso = new Date().toISOString();
    const envLabel = this.isConfigured() ? this.environmentLabel : "unconfigured";
    const { valid, normalized } = validateUpiFormat(req.upi_id);
    const consentRecord = {
      obtained: Boolean(req.consent_obtained),
      reference: req.consent_reference || null,
      timestamp: req.consent_timestamp || null,
      purpose: req.consent_purpose || null,
    };

    if (!valid) {
      return {
        upi_id: normalized,
        identifier_format_status: "INVALID",
        beneficiary_verification_status: "UNVERIFIED",
        verified_beneficiary_name: null,
        name_match_result: null,
        provider: this.providerName,
        environment: envLabel,
        provider_configured: this.isConfigured(),
        provider_reference: null,
        verification_timestamp: nowIso,
        response_time_ms: null,
        consent_record: consentRecord,
        provider_response_status: "INVALID_FORMAT",
        error_code: "INVALID_UPI_SYNTAX",
      };
    }

    if (!req.consent_obtained) {
      return {
        upi_id: normalized,
        identifier_format_status: "VALID",
        beneficiary_verification_status: "UNVERIFIED",
        verified_beneficiary_name: null,
        name_match_result: null,
        provider: this.providerName,
        environment: envLabel,
        provider_configured: this.isConfigured(),
        provider_reference: null,
        verification_timestamp: nowIso,
        response_time_ms: null,
        consent_record: consentRecord,
        provider_response_status: "CONSENT_REQUIRED",
        error_code: "MISSING_USER_CONSENT",
      };
    }

    if (!this.isConfigured()) {
      return {
        upi_id: normalized,
        identifier_format_status: "VALID",
        beneficiary_verification_status: "UNVERIFIED",
        verified_beneficiary_name: null,
        name_match_result: null,
        provider: this.providerName,
        environment: "unconfigured",
        provider_configured: false,
        provider_reference: null,
        verification_timestamp: nowIso,
        response_time_ms: null,
        consent_record: consentRecord,
        provider_response_status: "NOT_CONFIGURED",
        error_code: "PROVIDER_NOT_CONFIGURED",
      };
    }

    const startedAt = Date.now();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), DEFAULT_TIMEOUT_MS);
    try {
      const command = "validateVPA";
      const hash = await sha512Hex(`${this.merchantKey}|${command}|${normalized}|${this.merchantSalt}`);
      const formBody = new URLSearchParams({
        key: this.merchantKey,
        command,
        var1: normalized,
        hash,
      });

      const res = await this.fetchImpl(this.postServiceUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: formBody.toString(),
        signal: ctrl.signal,
      });

      const elapsedMs = Date.now() - startedAt;
      if (!res.ok) {
        return {
          upi_id: normalized,
          identifier_format_status: "VALID",
          beneficiary_verification_status: res.status === 400 || res.status === 404 ? "NOT_VERIFIED" : "UNAVAILABLE",
          verified_beneficiary_name: null,
          name_match_result: null,
          provider: this.providerName,
          environment: this.environmentLabel,
          provider_configured: true,
          provider_reference: null,
          verification_timestamp: nowIso,
          response_time_ms: elapsedMs,
          consent_record: consentRecord,
          provider_response_status: `HTTP_${res.status}`,
          error_code: `PAYU_HTTP_${res.status}`,
        };
      }

      const data = await res.json();
      const nested = data && typeof data === "object" && data.result && typeof data.result === "object" ? data.result : null;
      const vpaFlag =
        data?.isVPAValid ??
        data?.isValidVpa ??
        nested?.isVPAValid ??
        nested?.isValidVpa;

      if (!data || typeof data !== "object" || (vpaFlag === undefined && typeof data.status !== "string" && typeof data.status !== "number")) {
        return {
          upi_id: normalized,
          identifier_format_status: "VALID",
          beneficiary_verification_status: "UNAVAILABLE",
          verified_beneficiary_name: null,
          name_match_result: null,
          provider: this.providerName,
          environment: this.environmentLabel,
          provider_configured: true,
          provider_reference: null,
          verification_timestamp: nowIso,
          response_time_ms: elapsedMs,
          consent_record: consentRecord,
          provider_response_status: "INVALID_PROVIDER_RESPONSE",
          error_code: "INVALID_PROVIDER_RESPONSE",
        };
      }

      const apiMsg = String(data.message || data.msg || "").trim();
      const hasExplicitBoolFlag = vpaFlag !== undefined && vpaFlag !== null;
      if (!hasExplicitBoolFlag && (data.status === 0 || String(data.status).toUpperCase() === "FAILURE")) {
        const isInvalidVpaMsg = apiMsg.toLowerCase().includes("invalid vpa");
        return {
          upi_id: normalized,
          identifier_format_status: "VALID",
          beneficiary_verification_status: isInvalidVpaMsg ? "NOT_VERIFIED" : "UNAVAILABLE",
          verified_beneficiary_name: null,
          name_match_result: null,
          provider: this.providerName,
          environment: this.environmentLabel,
          provider_configured: true,
          provider_reference: null,
          verification_timestamp: nowIso,
          response_time_ms: elapsedMs,
          consent_record: consentRecord,
          provider_response_status: apiMsg || "PAYU_ERROR",
          error_code: isInvalidVpaMsg ? null : "PAYU_API_ERROR",
        };
      }

      const isValidVpa =
        vpaFlag === 1 ||
        vpaFlag === "1" ||
        vpaFlag === true ||
        String(vpaFlag || "").toLowerCase() === "true" ||
        (!hasExplicitBoolFlag && (data.status === 1 || String(data.status || "").toUpperCase() === "SUCCESS"));
      const status: BeneficiaryVerificationStatus = isValidVpa ? "VERIFIED" : "NOT_VERIFIED";
      const rawName =
        typeof data.payerAccountName === "string"
          ? data.payerAccountName
          : typeof nested?.payerAccountName === "string"
          ? nested.payerAccountName
          : typeof data.name_at_bank === "string"
          ? data.name_at_bank
          : typeof nested?.name_at_bank === "string"
          ? nested.name_at_bank
          : "";
      const verifiedName = status === "VERIFIED" && rawName.trim() ? rawName.trim() : null;

      let nameMatchResult: string | null = null;
      if (verifiedName && req.expected_name?.trim()) {
        nameMatchResult = verifiedName.toLowerCase() === req.expected_name.trim().toLowerCase()
          ? "EXACT_MATCH"
          : "NO_MATCH";
      }

      return {
        upi_id: normalized,
        identifier_format_status: "VALID",
        beneficiary_verification_status: status,
        verified_beneficiary_name: verifiedName,
        name_match_result: nameMatchResult,
        provider: this.providerName,
        environment: this.environmentLabel,
        provider_configured: true,
        provider_reference: data.vpa ? String(data.vpa) : nested?.vpa ? String(nested.vpa) : normalized,
        verification_timestamp: nowIso,
        response_time_ms: elapsedMs,
        consent_record: consentRecord,
        provider_response_status: isValidVpa ? "VALID" : (apiMsg || "INVALID"),
        error_code: null,
      };
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === "AbortError";
      return {
        upi_id: normalized,
        identifier_format_status: "VALID",
        beneficiary_verification_status: "UNAVAILABLE",
        verified_beneficiary_name: null,
        name_match_result: null,
        provider: this.providerName,
        environment: this.environmentLabel,
        provider_configured: true,
        provider_reference: null,
        verification_timestamp: nowIso,
        response_time_ms: Date.now() - startedAt,
        consent_record: consentRecord,
        provider_response_status: isTimeout ? "PROVIDER_TIMEOUT" : "PROVIDER_ERROR",
        error_code: isTimeout ? "PROVIDER_TIMEOUT" : "PROVIDER_UNREACHABLE",
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async verifyTransaction(req: TransactionVerificationRequest): Promise<TransactionVerificationResult> {
    const nowIso = new Date().toISOString();
    if (!this.isConfigured()) {
      return {
        provider: this.providerName,
        environment: "unconfigured",
        provider_configured: false,
        transaction_status: "UNKNOWN",
        settlement_status: "UNVERIFIED",
        provider_reference: req.provider_order_id || req.provider_payment_id || null,
        amount: null,
        currency: null,
        last_verification_timestamp: nowIso,
        response_time_ms: null,
        provider_response_status: "NOT_CONFIGURED",
        error_code: "PROVIDER_NOT_CONFIGURED",
      };
    }

    const txnId = (req.provider_order_id || req.provider_payment_id || "").trim();
    if (!txnId) {
      return {
        provider: this.providerName,
        environment: this.environmentLabel,
        provider_configured: true,
        transaction_status: "UNKNOWN",
        settlement_status: "UNVERIFIED",
        provider_reference: req.utr_rrn || null,
        amount: null,
        currency: null,
        last_verification_timestamp: nowIso,
        response_time_ms: null,
        provider_response_status: "INSUFFICIENT_INFORMATION",
        error_code: "MISSING_TXN_ID",
        insufficient_information: true,
      };
    }

    const startedAt = Date.now();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), DEFAULT_TIMEOUT_MS);
    try {
      const command = "verify_payment";
      const hash = await sha512Hex(`${this.merchantKey}|${command}|${txnId}|${this.merchantSalt}`);
      const formBody = new URLSearchParams({
        key: this.merchantKey,
        command,
        var1: txnId,
        hash,
      });

      const res = await this.fetchImpl(this.postServiceUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: formBody.toString(),
        signal: ctrl.signal,
      });

      const elapsedMs = Date.now() - startedAt;
      if (!res.ok) {
        return {
          provider: this.providerName,
          environment: this.environmentLabel,
          provider_configured: true,
          transaction_status: "UNAVAILABLE",
          settlement_status: "UNVERIFIED",
          provider_reference: txnId,
          amount: null,
          currency: null,
          last_verification_timestamp: nowIso,
          response_time_ms: elapsedMs,
          provider_response_status: `HTTP_${res.status}`,
          error_code: `PAYU_HTTP_${res.status}`,
        };
      }

      const data = await res.json();
      const detailsMap = data?.transaction_details;
      const txDetail = detailsMap && typeof detailsMap === "object" ? detailsMap[txnId] : null;
      if (data?.status === 0 || !txDetail) {
        return {
          provider: this.providerName,
          environment: this.environmentLabel,
          provider_configured: true,
          transaction_status: "NOT_FOUND",
          settlement_status: "NOT_APPLICABLE",
          provider_reference: txnId,
          amount: null,
          currency: null,
          last_verification_timestamp: nowIso,
          response_time_ms: elapsedMs,
          provider_response_status: String(data?.msg || "TRANSACTION_NOT_FOUND"),
          error_code: "TRANSACTION_NOT_FOUND",
        };
      }

      const rawStatus = String(txDetail.status || "").toLowerCase();
      let txStatus: TransactionStatus = "UNKNOWN";
      if (rawStatus === "success") txStatus = "SUCCESS";
      else if (rawStatus === "failure" || rawStatus === "failed" || rawStatus === "bounced" || rawStatus === "dropped") txStatus = "FAILED";
      else if (rawStatus === "pending" || rawStatus === "in progress" || rawStatus === "queued") txStatus = "PENDING";
      else if (rawStatus === "not found") txStatus = "NOT_FOUND";

      // Settlement must NEVER be inferred solely from payment status === success.
      let settlementStatus: SettlementStatus = "UNVERIFIED";
      if (rawStatus === "refunded" || rawStatus === "reversed") {
        settlementStatus = "REVERSED";
      } else if (txStatus === "FAILED" || txStatus === "NOT_FOUND") {
        settlementStatus = "NOT_APPLICABLE";
      } else if (txStatus === "PENDING") {
        settlementStatus = "PENDING";
      } else if (txStatus === "SUCCESS") {
        const rawSetl = String(txDetail.settlement_status || "").toLowerCase();
        if (txDetail.settled === "1" || txDetail.settled === true || rawSetl === "settled") {
          settlementStatus = "SETTLED";
        } else if (rawSetl === "on_hold") {
          settlementStatus = "ON_HOLD";
        } else if (rawSetl === "reversed") {
          settlementStatus = "REVERSED";
        } else {
          settlementStatus = "PENDING";
        }
      }

      const parsedAmt = txDetail.amt !== undefined ? Number(txDetail.amt) : NaN;
      return {
        provider: this.providerName,
        environment: this.environmentLabel,
        provider_configured: true,
        transaction_status: txStatus,
        settlement_status: settlementStatus,
        provider_reference: String(txDetail.mihpayid || txDetail.txnid || txnId),
        amount: Number.isFinite(parsedAmt) ? parsedAmt : null,
        currency: typeof txDetail.currency === "string" ? txDetail.currency : "INR",
        last_verification_timestamp: nowIso,
        response_time_ms: elapsedMs,
        provider_response_status: rawStatus.toUpperCase() || "OK",
        error_code: null,
      };
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === "AbortError";
      return {
        provider: this.providerName,
        environment: this.environmentLabel,
        provider_configured: true,
        transaction_status: "UNAVAILABLE",
        settlement_status: "UNVERIFIED",
        provider_reference: txnId,
        amount: null,
        currency: null,
        last_verification_timestamp: nowIso,
        response_time_ms: Date.now() - startedAt,
        provider_response_status: isTimeout ? "PROVIDER_TIMEOUT" : "PROVIDER_ERROR",
        error_code: isTimeout ? "PROVIDER_TIMEOUT" : "PROVIDER_UNREACHABLE",
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async verifyWebhookSignature(
    rawBody: string,
    _headers: Record<string, string | undefined>,
    nowMs: number = Date.now()
  ): Promise<WebhookVerificationResult> {
    if (!this.merchantSalt || !this.merchantKey) {
      return { valid: false, provider: "payu", event_id: null, event_type: null, transaction_ref: null, verified_event_status: null, reason: "WEBHOOK_SECRET_NOT_CONFIGURED" };
    }

    let payload: Record<string, string>;
    try {
      if (rawBody.trim().startsWith("{")) {
        payload = JSON.parse(rawBody);
      } else {
        payload = Object.fromEntries(new URLSearchParams(rawBody).entries());
      }
    } catch {
      return { valid: false, provider: "payu", event_id: null, event_type: null, transaction_ref: null, verified_event_status: null, reason: "INVALID_PAYLOAD" };
    }

    const receivedHash = String(payload.hash || "").toLowerCase();
    const status = String(payload.status || "");
    const txnid = String(payload.txnid || "");
    if (!receivedHash || !status || !txnid) {
      return { valid: false, provider: "payu", event_id: null, event_type: null, transaction_ref: null, verified_event_status: null, reason: "MISSING_HASH_OR_FIELDS" };
    }

    if (payload.addedon) {
      const addedMs = Date.parse(payload.addedon);
      if (Number.isFinite(addedMs) && Math.abs(nowMs - addedMs) > 300_000) {
        return { valid: false, provider: "payu", event_id: null, event_type: null, transaction_ref: txnid, verified_event_status: null, reason: "STALE_OR_INVALID_TIMESTAMP" };
      }
    }

    // PayU Reverse Hash: sha512(SALT|status||||||udf5|udf4|udf3|udf2|udf1|email|firstname|productinfo|amount|txnid|key)
    const coreSeq = [
      this.merchantSalt,
      status,
      "", "", "", "", "",
      payload.udf5 || "",
      payload.udf4 || "",
      payload.udf3 || "",
      payload.udf2 || "",
      payload.udf1 || "",
      payload.email || "",
      payload.firstname || "",
      payload.productinfo || "",
      payload.amount || "",
      txnid,
      payload.key || this.merchantKey,
    ].join("|");

    const hashInput = payload.additionalCharges ? `${payload.additionalCharges}|${coreSeq}` : coreSeq;
    const expectedHash = (await sha512Hex(hashInput)).toLowerCase();

    if (!constantTimeEqual(receivedHash, expectedHash)) {
      return { valid: false, provider: "payu", event_id: null, event_type: null, transaction_ref: txnid, verified_event_status: null, reason: "INVALID_SIGNATURE" };
    }

    const eventId = String(payload.mihpayid || `${txnid}:${status}`);
    return {
      valid: true,
      provider: "payu",
      event_id: eventId,
      event_type: `payu.${status.toLowerCase()}`,
      transaction_ref: txnid,
      verified_event_status: status.toLowerCase(),
    };
  }
}

export function selectConfiguredPaymentProvider(
  env: ProviderRuntimeEnv,
  fetchImpl: typeof fetch = fetch
): PaymentVerificationProvider | null {
  const explicit = (env.PAYMENT_VERIFICATION_PROVIDER || "").trim().toLowerCase();
  if (explicit === "payu") {
    return new PayUVerificationProvider(env, fetchImpl);
  }
  return null;
}
