import React, { useEffect, useState } from "react";
import { supabase, isLiveSupabaseConfigured, withTimeout, EDGE_FUNCTION_TIMEOUT_MS } from "../lib/supabase";

export type AiInsightsModule = "website" | "message" | "email" | "ocr" | "payment";

export interface KeyIndicatorItem {
  indicator: string;
  explanation: string;
  severity: "low" | "medium" | "high";
}

export interface AiInsightsData {
  summary: string;
  risk_explanation: string;
  key_indicators: KeyIndicatorItem[];
  social_engineering_tactics: string[];
  recommended_actions: string[];
  things_to_avoid: string[];
  limitations: string[];
  confidence_note: string;
}

export interface AiInsightsApiResponse {
  ok: boolean;
  cached?: boolean;
  deduplicated?: boolean;
  model?: string;
  provider?: string;
  insights?: AiInsightsData;
  fallback_used?: boolean;
  redaction_applied?: boolean;
  redacted_fields?: string[];
  error_code?: string;
  error_message?: string;
  retry_after_seconds?: number;
}

interface AiInsightsPanelProps {
  module: AiInsightsModule;
  verdict?: string;
  riskScore?: number;
  evidence: Record<string, unknown>;
  contextLabel?: string;
  defaultExpanded?: boolean;
}

const REGENERATE_COOLDOWN_SEC = 10;

export const AiInsightsPanel: React.FC<AiInsightsPanelProps> = ({
  module,
  verdict,
  riskScore,
  evidence,
  contextLabel,
  defaultExpanded = false,
}) => {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AiInsightsApiResponse | null>(null);
  const [networkError, setNetworkError] = useState<string>("");
  const [cooldownSec, setCooldownSec] = useState<number>(0);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const timer = setTimeout(() => setCooldownSec((prev) => Math.max(0, prev - 1)), 1000);
    return () => clearTimeout(timer);
  }, [cooldownSec]);

  // Reset displayed insights when inspected target changes so stale explanations are never shown
  useEffect(() => {
    setResult(null);
    setNetworkError("");
  }, [module, verdict, riskScore, contextLabel]);

  const handleGenerate = async () => {
    if (loading || cooldownSec > 0) return;
    setExpanded(true);
    setLoading(true);
    setNetworkError("");

    try {
      if (!isLiveSupabaseConfigured) {
        setResult({
          ok: false,
          fallback_used: true,
          error_code: "AI_NOT_CONFIGURED",
          error_message: "Supabase backend is not configured in this environment. Gemini API key must remain server-side.",
        });
        return;
      }

      const { data, error } = await withTimeout<{ data: unknown; error: { message?: string } | null }>(
        supabase.functions.invoke("generate-insights", {
          body: {
            action: "explain_detection",
            module,
            verdict,
            risk_score: riskScore,
            evidence,
          },
        }),
        EDGE_FUNCTION_TIMEOUT_MS,
        "Timed out waiting for Gemini AI Insights.",
      );

      if (error) {
        const msg = error.message || "Failed to reach AI Insights service.";
        if (msg.toLowerCase().includes("fetch") || msg.toLowerCase().includes("network") || msg.toLowerCase().includes("timed out")) {
          setNetworkError(msg);
        } else {
          setResult({
            ok: false,
            fallback_used: true,
            error_code: "PROVIDER_ERROR",
            error_message: msg,
          });
        }
        return;
      }

      const parsed = data as AiInsightsApiResponse;
      setResult(parsed);
      setCooldownSec(
        typeof parsed?.retry_after_seconds === "number" && parsed.retry_after_seconds > 0
          ? parsed.retry_after_seconds
          : REGENERATE_COOLDOWN_SEC,
      );
    } catch (err: unknown) {
      setNetworkError(err instanceof Error ? err.message : "Network error while requesting AI Insights.");
    } finally {
      setLoading(false);
    }
  };

  const renderErrorBanner = () => {
    if (networkError) {
      return (
        <div
          role="alert"
          style={{
            padding: "10px 12px",
            borderRadius: 8,
            background: "rgba(239, 68, 68, 0.1)",
            border: "1px solid rgba(239, 68, 68, 0.35)",
            color: "var(--risk-critical-text, #fca5a5)",
            fontSize: 12.5,
            marginBottom: 12,
          }}
        >
          <strong>Network Failure:</strong> {networkError}
        </div>
      );
    }

    if (!result || result.ok) return null;

    let title = "AI Service Unavailable";
    if (result.error_code === "QUOTA_EXHAUSTED") title = "Gemini Free-Tier Quota Exhausted";
    else if (result.error_code === "RATE_LIMITED") title = "Rate Limit Reached";
    else if (result.error_code === "INVALID_OUTPUT") title = "Invalid Model Output Rejected";
    else if (result.error_code === "AI_NOT_CONFIGURED") title = "Gemini API Not Configured";
    else if (result.error_code === "MODEL_UNAVAILABLE") title = "Configured Gemini Model Unavailable";
    else if (result.error_code === "TIMEOUT") title = "Gemini Request Timed Out";

    return (
      <div
        role="alert"
        style={{
          padding: "10px 12px",
          borderRadius: 8,
          background: "rgba(245, 158, 11, 0.12)",
          border: "1px solid rgba(245, 158, 11, 0.35)",
          color: "var(--risk-medium-text, #fcd34d)",
          fontSize: 12.5,
          marginBottom: 12,
        }}
      >
        <strong>{title}:</strong> {result.error_message || "Showing deterministic safety guidance."}
      </div>
    );
  };

  const insights = result?.insights;

  return (
    <section
      aria-label="AI Insights"
      style={{
        marginTop: 14,
        borderRadius: 10,
        border: "1px solid rgba(99, 102, 241, 0.28)",
        background: "rgba(15, 23, 42, 0.55)",
        padding: "12px 14px",
      }}
    >
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 10,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <button
            type="button"
            aria-expanded={expanded}
            onClick={() => setExpanded((prev) => !prev)}
            style={{
              background: "transparent",
              border: "none",
              color: "var(--text-main, #f8fafc)",
              fontWeight: 800,
              fontSize: 14,
              cursor: "pointer",
              padding: 0,
              display: "flex",
              alignItems: "center",
              gap: 6,
            }}
          >
            <span>{expanded ? "▾" : "▸"}</span>
            <span>AI Insights</span>
          </button>
          <span
            style={{
              fontSize: 10.5,
              fontWeight: 700,
              padding: "2px 8px",
              borderRadius: 999,
              background: "rgba(99, 102, 241, 0.18)",
              color: "#a5b4fc",
              border: "1px solid rgba(99, 102, 241, 0.35)",
            }}
          >
            Gemini-powered (Free Tier)
          </span>
          {result?.cached && (
            <span style={{ fontSize: 10.5, color: "var(--text-dim, #94a3b8)" }}>Cached</span>
          )}
          {result?.redaction_applied && (
            <span style={{ fontSize: 10.5, color: "#86efac" }}>PII/Secrets Redacted</span>
          )}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          {!result ? (
            <button
              type="button"
              className="btn btn-primary"
              style={{ fontSize: 12, padding: "6px 12px" }}
              onClick={handleGenerate}
              disabled={loading}
            >
              {loading ? "Generating Insights..." : "Generate Insights"}
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: "6px 10px" }}
              onClick={handleGenerate}
              disabled={loading || cooldownSec > 0}
            >
              {loading
                ? "Regenerating..."
                : cooldownSec > 0
                ? `Regenerate (${cooldownSec}s)`
                : "Regenerate"}
            </button>
          )}
        </div>
      </div>

      <p
        style={{
          fontSize: 11.5,
          color: "var(--text-dim, #94a3b8)",
          margin: "8px 0 0",
          lineHeight: 1.45,
        }}
      >
        Privacy notice: AI Insights uses Google Gemini (free tier may be subject to Google data-use terms). Sensitive OTPs,
        PINs, passwords, tokens, and unnecessary identifiers are redacted before submission. AI explanations never replace
        ScamShield deterministic verdicts or payment provider verification.
      </p>

      {expanded && (
        <div aria-live="polite" style={{ marginTop: 12 }}>
          {loading && (
            <div style={{ fontSize: 12.5, color: "#a5b4fc", padding: "8px 0" }}>
              Analyzing redacted detection evidence with Gemini...
            </div>
          )}

          {renderErrorBanner()}

          {insights && (
            <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13, lineHeight: 1.5 }}>
              <div>
                <div style={{ fontSize: 11, fontWeight: 700, textTransform: "uppercase", color: "var(--text-dim, #94a3b8)" }}>
                  Summary
                </div>
                <p style={{ margin: "3px 0 0", color: "var(--text-main, #f8fafc)" }}>{insights.summary}</p>
                <p style={{ margin: "4px 0 0", color: "var(--text-sub, #cbd5e1)", fontSize: 12.5 }}>
                  {insights.risk_explanation}
                </p>
              </div>

              {insights.key_indicators.length > 0 && (
                <div>
                  <div style={{ fontSize: 11, fontWeight: 700, textTransform: "uppercase", color: "var(--text-dim, #94a3b8)", marginBottom: 4 }}>
                    Key Indicators
                  </div>
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {insights.key_indicators.map((ind, idx) => (
                      <li key={idx} style={{ marginBottom: 4 }}>
                        <strong>[{ind.severity.toUpperCase()}] {ind.indicator}:</strong> {ind.explanation}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {insights.social_engineering_tactics.length > 0 && (
                <div>
                  <div style={{ fontSize: 11, fontWeight: 700, textTransform: "uppercase", color: "var(--text-dim, #94a3b8)", marginBottom: 4 }}>
                    Social Engineering Tactics
                  </div>
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {insights.social_engineering_tactics.map((tactic, idx) => (
                      <li key={idx}>{tactic}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10 }}>
                {insights.recommended_actions.length > 0 && (
                  <div style={{ padding: 10, borderRadius: 8, background: "rgba(16, 185, 129, 0.08)" }}>
                    <div style={{ fontSize: 11, fontWeight: 700, textTransform: "uppercase", color: "#6ee7b7", marginBottom: 4 }}>
                      Recommended Actions
                    </div>
                    <ul style={{ margin: 0, paddingLeft: 16, fontSize: 12.5 }}>
                      {insights.recommended_actions.map((act, idx) => (
                        <li key={idx}>{act}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {insights.things_to_avoid.length > 0 && (
                  <div style={{ padding: 10, borderRadius: 8, background: "rgba(239, 68, 68, 0.08)" }}>
                    <div style={{ fontSize: 11, fontWeight: 700, textTransform: "uppercase", color: "#fca5a5", marginBottom: 4 }}>
                      Things To Avoid
                    </div>
                    <ul style={{ margin: 0, paddingLeft: 16, fontSize: 12.5 }}>
                      {insights.things_to_avoid.map((avoid, idx) => (
                        <li key={idx}>{avoid}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>

              {insights.limitations.length > 0 && (
                <div style={{ padding: "8px 10px", borderRadius: 8, background: "rgba(148, 163, 184, 0.08)", fontSize: 12 }}>
                  <div style={{ fontSize: 11, fontWeight: 700, textTransform: "uppercase", color: "var(--text-dim, #94a3b8)", marginBottom: 3 }}>
                    Limitations & Uncertainty
                  </div>
                  <ul style={{ margin: 0, paddingLeft: 16 }}>
                    {insights.limitations.map((lim, idx) => (
                      <li key={idx}>{lim}</li>
                    ))}
                  </ul>
                  <div style={{ marginTop: 6, fontStyle: "italic", color: "var(--text-dim, #94a3b8)" }}>
                    {insights.confidence_note}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
};
