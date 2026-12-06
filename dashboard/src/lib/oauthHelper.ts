import { withTimeout, getVerifiedCloudSession, EDGE_FUNCTION_TIMEOUT_MS } from "./supabase";

export type OAuthProvider = "gmail" | "outlook";

export type OAuthFailureCategory =
  | "NETWORK_OR_UNAVAILABLE"
  | "UNAUTHORIZED"
  | "SESSION_MODE_MISMATCH"
  | "PROVIDER_NOT_CONFIGURED"
  | "INVALID_REQUEST"
  | "RUNTIME_ERROR"
  | "INVALID_RESPONSE";

export class OAuthInitiationError extends Error {
  public readonly category: OAuthFailureCategory;
  public readonly status?: number;

  constructor(category: OAuthFailureCategory, message: string, status?: number) {
    super(message);
    this.name = "OAuthInitiationError";
    this.category = category;
    this.status = status;
  }
}

export function sanitizeOAuthDiagnostic(raw: unknown): string {
  const str = raw instanceof Error ? raw.message : String(raw || "Unknown error");
  return str
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED]")
    .replace(/eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*/g, "[REDACTED_JWT]")
    .slice(0, 300);
}

export async function extractEdgeFunctionError(err: any): Promise<{
  status?: number;
  serverError?: string;
  configured?: boolean;
  isNetworkFailure: boolean;
}> {
  const msg = String(err?.message || "");
  const name = String(err?.name || "");
  const isNetworkFailure =
    name === "FunctionsFetchError" ||
    msg.includes("Failed to send a request to the Edge Function") ||
    msg.includes("Failed to fetch") ||
    msg.includes("NetworkError") ||
    msg.includes("timed out") ||
    msg.includes("AbortError");

  let status: number | undefined = typeof err?.status === "number" ? err.status : undefined;
  let serverError: string | undefined;
  let configured: boolean | undefined;

  const ctx = err?.context;
  if (ctx) {
    if (typeof ctx.status === "number" && ctx.status > 0) {
      status = ctx.status;
    }
    if (typeof ctx.json === "function") {
      try {
        const body = await ctx.json();
        if (body && typeof body === "object") {
          if (typeof body.error === "string") serverError = body.error;
          else if (typeof body.message === "string") serverError = body.message;
          if (typeof body.configured === "boolean") configured = body.configured;
        }
      } catch {
        // ignore non-JSON error body
      }
    }
  }

  return { status, serverError, configured, isNetworkFailure };
}

export function validateAuthorizationUrl(provider: OAuthProvider, authUrl: unknown): string {
  if (typeof authUrl !== "string" || !authUrl) {
    throw new OAuthInitiationError(
      "INVALID_RESPONSE",
      "Invalid Edge Function response: Missing authorization URL."
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(authUrl);
  } catch {
    throw new OAuthInitiationError(
      "INVALID_RESPONSE",
      "Invalid Edge Function response: Malformed authorization URL."
    );
  }
  if (parsed.protocol !== "https:") {
    throw new OAuthInitiationError(
      "INVALID_RESPONSE",
      "Invalid Edge Function response: Authorization URL must use HTTPS."
    );
  }
  const expectedHost = provider === "gmail" ? "accounts.google.com" : "login.microsoftonline.com";
  if (parsed.hostname !== expectedHost) {
    throw new OAuthInitiationError(
      "INVALID_RESPONSE",
      `Invalid Edge Function response: Unexpected OAuth host '${parsed.hostname}'.`
    );
  }
  return authUrl;
}

export interface InitiateOAuthParams {
  provider: OAuthProvider;
  redirectUri: string;
  supabaseClient: any;
  localClient: any;
  isLiveConfigured: boolean;
  timeoutMs?: number;
}

export interface InitiateOAuthResult {
  configured: boolean;
  authUrl?: string;
  state?: string;
  codeVerifier?: string;
  provider: OAuthProvider;
  error?: string;
}

export async function initiateEmailOAuth({
  provider,
  redirectUri,
  supabaseClient,
  localClient,
  isLiveConfigured,
  timeoutMs = EDGE_FUNCTION_TIMEOUT_MS
}: InitiateOAuthParams): Promise<InitiateOAuthResult> {
  if (provider !== "gmail" && provider !== "outlook") {
    throw new OAuthInitiationError("INVALID_REQUEST", "Unsupported OAuth provider.", 400);
  }

  if (!isLiveConfigured) {
    const localRes = await localClient.functions.invoke("start-email-oauth", {
      body: { provider, redirectUri }
    });
    if (localRes?.error) {
      throw new OAuthInitiationError("RUNTIME_ERROR", sanitizeOAuthDiagnostic(localRes.error));
    }
    if (localRes?.data?.configured === false) {
      return { configured: false, provider, error: localRes.data.error };
    }
    const validUrl = validateAuthorizationUrl(provider, localRes?.data?.authUrl);
    if (!localRes?.data?.state) {
      throw new OAuthInitiationError("INVALID_RESPONSE", "Missing OAuth state parameter.");
    }
    return {
      configured: true,
      provider,
      authUrl: validUrl,
      state: localRes.data.state,
      codeVerifier: localRes.data.codeVerifier
    };
  }

  // 1. Verify active live Supabase JWT session (single-flight, refreshes near-expiry tokens, never bypasses JWT auth)
  const { session, error: sessionErr } = await getVerifiedCloudSession(supabaseClient);
  if (sessionErr) {
    const isTimeoutOrNet = /timed out|fetch|network/i.test(sessionErr.message);
    throw new OAuthInitiationError(
      isTimeoutOrNet ? "NETWORK_OR_UNAVAILABLE" : "UNAUTHORIZED",
      isTimeoutOrNet
        ? `Session check failed: ${sanitizeOAuthDiagnostic(sessionErr)}`
        : sanitizeOAuthDiagnostic(sessionErr),
      isTimeoutOrNet ? undefined : 401
    );
  }

  const accessToken = session?.access_token;
  if (!accessToken) {
    throw new OAuthInitiationError(
      "UNAUTHORIZED",
      "Active Supabase Cloud session required. Please sign in with your cloud account before connecting a mailbox.",
      401
    );
  }

  // 2. Invoke start-email-oauth Edge Function with explicit Bearer JWT
  let res: any;
  try {
    res = await withTimeout<any>(
      supabaseClient.functions.invoke("start-email-oauth", {
        body: { provider, redirectUri },
        headers: { Authorization: `Bearer ${accessToken}` }
      }),
      timeoutMs,
      `Edge Function 'start-email-oauth' timed out after ${Math.round(timeoutMs / 1000)}s.`
    );
  } catch (invokeErr) {
    const details = await extractEdgeFunctionError(invokeErr);
    throw new OAuthInitiationError(
      "NETWORK_OR_UNAVAILABLE",
      `Edge Function unavailable (Network / CORS preflight failure): ${sanitizeOAuthDiagnostic(details.serverError || invokeErr)}. Ensure 'start-email-oauth' is deployed and reachable.`,
      details.status
    );
  }

  if (res?.error) {
    const details = await extractEdgeFunctionError(res.error);
    const cleanMsg = sanitizeOAuthDiagnostic(details.serverError || res.error.message);

    if (details.isNetworkFailure) {
      throw new OAuthInitiationError(
        "NETWORK_OR_UNAVAILABLE",
        `Edge Function unavailable (Network / CORS preflight failure): Unable to reach 'start-email-oauth'. Verify Edge Function deployment and network connectivity.`,
        details.status
      );
    }
    if (details.status === 401) {
      throw new OAuthInitiationError(
        "UNAUTHORIZED",
        `Unauthorized (HTTP 401): ${cleanMsg}`,
        401
      );
    }
    if (details.status === 503 || details.configured === false) {
      return {
        configured: false,
        provider,
        error: cleanMsg || `OAuth credentials for ${provider.toUpperCase()} are not configured on the server.`
      };
    }
    if (details.status === 400) {
      throw new OAuthInitiationError(
        "INVALID_REQUEST",
        `Invalid OAuth request (HTTP 400): ${cleanMsg}`,
        400
      );
    }
    throw new OAuthInitiationError(
      "RUNTIME_ERROR",
      `Edge Function error${details.status ? ` (HTTP ${details.status})` : ""}: ${cleanMsg}`,
      details.status
    );
  }

  if (res?.data?.configured === false) {
    return {
      configured: false,
      provider,
      error: sanitizeOAuthDiagnostic(res.data.error || `OAuth credentials for ${provider.toUpperCase()} are not configured.`)
    };
  }

  const validUrl = validateAuthorizationUrl(provider, res?.data?.authUrl);
  if (!res?.data?.state || typeof res.data.state !== "string") {
    throw new OAuthInitiationError(
      "INVALID_RESPONSE",
      "Invalid Edge Function response: Missing OAuth state token."
    );
  }

  return {
    configured: true,
    provider,
    authUrl: validUrl,
    state: res.data.state,
    codeVerifier: res.data.codeVerifier
  };
}

export interface CompleteOAuthParams {
  provider: string;
  code: string;
  state: string;
  codeVerifier?: string;
  redirectUri: string;
  userId: string;
  supabaseClient: any;
  isLiveConfigured: boolean;
  timeoutMs?: number;
}

export async function completeEmailOAuth({
  provider,
  code,
  state,
  codeVerifier = "",
  redirectUri,
  userId,
  supabaseClient,
  isLiveConfigured,
  timeoutMs = EDGE_FUNCTION_TIMEOUT_MS
}: CompleteOAuthParams): Promise<any> {
  if (!isLiveConfigured) {
    const res = await supabaseClient.functions.invoke("complete-email-oauth", {
      body: { provider, code, state, codeVerifier, redirectUri, userId }
    });
    if (res?.error) throw res.error;
    return res?.data;
  }

  const { session, error: sessionErr } = await getVerifiedCloudSession(supabaseClient);
  if (sessionErr || !session?.access_token) {
    throw new OAuthInitiationError(
      "UNAUTHORIZED",
      sanitizeOAuthDiagnostic(sessionErr || "Active cloud session required to complete OAuth connection."),
      401
    );
  }

  const res = await withTimeout<any>(
    supabaseClient.functions.invoke("complete-email-oauth", {
      body: { provider, code, state, codeVerifier, redirectUri, userId },
      headers: { Authorization: `Bearer ${session.access_token}` }
    }),
    timeoutMs,
    "OAuth completion timed out. Please try reconnecting."
  );

  if (res?.error) {
    const details = await extractEdgeFunctionError(res.error);
    throw new OAuthInitiationError(
      details.isNetworkFailure ? "NETWORK_OR_UNAVAILABLE" : details.status === 401 ? "UNAUTHORIZED" : "RUNTIME_ERROR",
      sanitizeOAuthDiagnostic(details.serverError || res.error.message),
      details.status
    );
  }
  if (res?.data?.error) {
    throw new OAuthInitiationError("RUNTIME_ERROR", sanitizeOAuthDiagnostic(res.data.error));
  }
  return res?.data;
}
