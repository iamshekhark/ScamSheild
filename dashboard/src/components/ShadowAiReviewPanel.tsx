import React, { useEffect, useState } from "react";
import { isLiveSupabaseConfigured, supabase, withTimeout } from "../lib/supabase";
import type { ShadowObservationRow, ShadowReviewRow } from "./ShadowEvaluation";

const TWO_STAGE_REVIEW_TIMEOUT_MS = 45000;

export interface ShadowAiReviewResultUi {
  ok: boolean;
  review_status?: "completed" | "partial" | "failed";
  stage_a_ok?: boolean;
  stage_b_ok?: boolean;
  stage_b_status?: "COMPLETED" | "RETRYABLE_FAILURE" | "PERMANENT_FAILURE" | "NOT_ATTEMPTED";
  observation_id: string;
  gemini_model: string;
  provider: string;
  reviewed_at: string;
  cached?: boolean;
  deduplicated?: boolean;
  fallback_used: boolean;
  redaction_applied?: boolean;
  db_saved?: boolean;
  db_error_code?: string;
  error_code?: string;
  error_message?: string;
  retry_after_seconds?: number;
  diagnostics?: {
    duration_ms?: number;
    stage_a_status?: string;
    stage_b_status?: string;
  };
  review: {
    review_version: string;
    independent_assessment: {
      category: string;
      summary: string;
      supporting_evidence: string[];
      contradicting_evidence: string[];
      missing_evidence: string[];
      limitations: string[];
      certainty: string;
    };
    model_comparison: {
      outcome: string;
      explanation: string;
      potential_error_type: string;
      possible_model_weaknesses: string[];
      recommended_follow_up: string[];
    } | null;
    reviewer_note: string;
  } | null;
}

interface ShadowAiReviewPanelProps {
  observation: ShadowObservationRow;
  existingHumanReview?: ShadowReviewRow;
  savedAiReview?: ShadowAiReviewResultUi | null;
  onUseAsReference: (referenceNote: string) => void;
  onReviewSaved?: (result: ShadowAiReviewResultUi) => void;
}

const RETRY_COOLDOWN_SEC = 15;

export const ShadowAiReviewPanel: React.FC<ShadowAiReviewPanelProps> = ({
  observation,
  existingHumanReview,
  savedAiReview = null,
  onUseAsReference,
  onReviewSaved,
}) => {
  const [loading, setLoading] = useState(false);
  const [loadingStep, setLoadingStep] = useState("");
  const [result, setResult] = useState<ShadowAiReviewResultUi | null>(savedAiReview);
  const [errorBanner, setErrorBanner] = useState<{ code: string; message: string } | null>(null);
  const [cooldownSec, setCooldownSec] = useState(0);

  useEffect(() => {
    setResult(savedAiReview);
    setErrorBanner(null);
  }, [observation.observation_id, savedAiReview]);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const t = setTimeout(() => setCooldownSec((c) => Math.max(0, c - 1)), 1000);
    return () => clearTimeout(t);
  }, [cooldownSec]);

  const handleRunReview = async (stageBOnly = false) => {
    if (loading || (!stageBOnly && cooldownSec > 0)) return;
    setLoading(true);
    setLoadingStep(
      stageBOnly
        ? "Retrying Stage B: Comparing preserved Stage A assessment against shadow model…"
        : "Stage A: Blind independent evidence assessment…",
    );
    setErrorBanner(null);

    const stepTimer = stageBOnly
      ? null
      : setTimeout(() => {
          setLoadingStep("Stage B: Comparing Stage A assessment against shadow model…");
        }, 3500);

    try {
      if (!isLiveSupabaseConfigured) {
        setErrorBanner({ code: "SUPABASE_NOT_CONFIGURED", message: "Supabase is not configured in this environment." });
        return;
      }

      const { data, error } = await withTimeout<{
        data: unknown;
        error: { message?: string; context?: { json?: () => Promise<Record<string, unknown>> } } | null;
      }>(
        supabase.functions.invoke("generate-insights", {
          body: {
            action: "review_shadow_observation",
            observation_id: observation.observation_id,
            ...(stageBOnly && result?.review?.independent_assessment
              ? { stage_b_only: true, existing_stage_a: result.review.independent_assessment }
              : {}),
          },
        }),
        TWO_STAGE_REVIEW_TIMEOUT_MS,
        "Timed out waiting for Gemini Shadow AI Review.",
      );

      if (error) {
        let parsedBody: Record<string, unknown> | null = null;
        try {
          if (error.context && typeof error.context.json === "function") {
            parsedBody = await error.context.json();
          }
        } catch {
          parsedBody = null;
        }
        const errCode = String(parsedBody?.error_code || "EDGE_FUNCTION_ERROR");
        const errMsg = String(parsedBody?.error_message || parsedBody?.error || error.message || "Failed to reach Gemini Shadow AI Reviewer.");
        if (typeof parsedBody?.retry_after_seconds === "number" && parsedBody.retry_after_seconds > 0) {
          setCooldownSec(parsedBody.retry_after_seconds);
        }
        setErrorBanner({ code: errCode, message: errMsg });
        return;
      }

      const parsed = data as ShadowAiReviewResultUi;
      if (!parsed?.ok) {
        setErrorBanner({
          code: parsed?.error_code || "REVIEW_FAILED",
          message: parsed?.error_message || "Gemini Shadow AI Review failed.",
        });
        // Preserve previous complete review if Stage A failed completely; show partial if Stage A succeeded
        if (parsed?.stage_a_ok && parsed?.review) {
          setResult(parsed);
        }
      } else {
        setResult(parsed);
        onReviewSaved?.(parsed);
      }

      setCooldownSec(
        typeof parsed?.retry_after_seconds === "number" && parsed.retry_after_seconds > 0
          ? parsed.retry_after_seconds
          : RETRY_COOLDOWN_SEC,
      );
    } catch (err: unknown) {
      setErrorBanner({
        code: "GEMINI_TIMEOUT_OR_NETWORK",
        message: err instanceof Error ? err.message : "Network failure during Gemini AI review.",
      });
    } finally {
      if (stepTimer) clearTimeout(stepTimer);
      setLoading(false);
      setLoadingStep("");
    }
  };

  const handlePopulateReference = () => {
    if (!result?.review?.independent_assessment) return;
    const { independent_assessment: stageA, model_comparison: stageB } = result.review;
    const draft = [
      `[AI Advisory Reference (${result.gemini_model}) - NOT ground truth]`,
      `Stage A Category: ${stageA.category} (Certainty: ${stageA.certainty})`,
      `Stage A Summary: ${stageA.summary}`,
      stageB ? `Stage B Comparison: ${stageB.outcome} (Potential Error: ${stageB.potential_error_type})` : "Stage B Comparison: Unavailable",
      stageB ? `Comparison Notes: ${stageB.explanation}` : "",
      `Human Verification:`,
    ]
      .filter(Boolean)
      .join(" | ");
    onUseAsReference(draft);
  };

  const stageA = result?.review?.independent_assessment;
  const stageB = result?.review?.model_comparison;
  const statusLabel =
    result?.review_status === "partial"
      ? "Partial (Stage A Only)"
      : result?.ok
      ? "Completed"
      : null;

  return (
    <div
      style={{
        marginTop: "14px",
        padding: "14px",
        borderRadius: "8px",
        border: "1px solid rgba(168, 85, 247, 0.35)",
        background: "rgba(15, 23, 42, 0.85)",
        display: "flex",
        flexDirection: "column",
        gap: "10px",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          <span style={{ fontSize: "13px", fontWeight: 700, color: "#e9d5ff" }}>
            Gemini AI Independent Reviewer (Advisory Only)
          </span>
          <span
            style={{
              fontSize: "10.5px",
              fontWeight: 700,
              padding: "2px 8px",
              borderRadius: "999px",
              background: "rgba(168, 85, 247, 0.18)",
              border: "1px solid rgba(168, 85, 247, 0.4)",
              color: "#d8b4fe",
            }}
          >
            AI-Generated Advisory Label · Not Ground Truth
          </span>
          {statusLabel && (
            <span style={{ fontSize: "10.5px", color: result?.review_status === "partial" ? "#fcd34d" : "#6ee7b7", fontWeight: 600 }}>
              {statusLabel}
            </span>
          )}
        </div>

        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          {result?.review_status === "partial" && stageA && (
            <button
              type="button"
              onClick={() => handleRunReview(true)}
              disabled={loading}
              style={{
                padding: "6px 12px",
                borderRadius: "6px",
                border: "1px solid #f59e0b",
                background: loading ? "#1e293b" : "rgba(245, 158, 11, 0.18)",
                color: "#fde68a",
                fontSize: "12px",
                fontWeight: 600,
                cursor: loading ? "not-allowed" : "pointer",
              }}
            >
              {loading ? "Retrying Stage B…" : "Retry Stage B Only"}
            </button>
          )}
          <button
            type="button"
            onClick={() => handleRunReview(false)}
            disabled={loading || cooldownSec > 0}
          style={{
            padding: "6px 12px",
            borderRadius: "6px",
            border: "1px solid #7e22ce",
            background: loading || cooldownSec > 0 ? "#1e293b" : "#6b21a8",
            color: "#f8fafc",
            fontSize: "12px",
            fontWeight: 600,
            cursor: loading || cooldownSec > 0 ? "not-allowed" : "pointer",
          }}
        >
          {loading
            ? "Running 2-Stage Gemini Review…"
            : result
            ? cooldownSec > 0
              ? `Retry (${cooldownSec}s)`
              : "Retry Gemini Review"
            : "Review with Gemini AI"}
        </button>
        </div>
      </div>

      {loading && loadingStep && (
        <div style={{ fontSize: "12px", color: "#d8b4fe", padding: "6px 10px", borderRadius: "6px", background: "rgba(168, 85, 247, 0.1)" }}>
          {loadingStep}
        </div>
      )}

      {/* Explicit visual separation of the 4 perspectives */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
          gap: "8px",
          fontSize: "11.5px",
        }}
      >
        <div style={{ padding: "8px", borderRadius: "6px", background: "#1e293b", borderLeft: "3px solid #38bdf8" }}>
          <div style={{ color: "#94a3b8" }}>Deterministic Engine</div>
          <div style={{ color: "#f8fafc", fontWeight: 700 }}>{observation.production_verdict} ({observation.production_score})</div>
        </div>
        <div style={{ padding: "8px", borderRadius: "6px", background: "#1e293b", borderLeft: "3px solid #f59e0b" }}>
          <div style={{ color: "#94a3b8" }}>Shadow Model (v1.2.0)</div>
          <div style={{ color: "#f8fafc", fontWeight: 700 }}>
            {observation.website_v1_2_output?.predicted_label || observation.website_v1_2_output?.status}
          </div>
        </div>
        <div style={{ padding: "8px", borderRadius: "6px", background: "#1e293b", borderLeft: "3px solid #a855f7" }}>
          <div style={{ color: "#94a3b8" }}>Gemini AI (Advisory)</div>
          <div style={{ color: "#e9d5ff", fontWeight: 700 }}>
            {stageA ? `${stageA.category} (${stageA.certainty})` : "Not reviewed"}
          </div>
        </div>
        <div style={{ padding: "8px", borderRadius: "6px", background: "#1e293b", borderLeft: "3px solid #10b981" }}>
          <div style={{ color: "#94a3b8" }}>Human Ground Truth</div>
          <div style={{ color: "#6ee7b7", fontWeight: 700 }}>
            {existingHumanReview ? existingHumanReview.review_status : "Unreviewed"}
          </div>
        </div>
      </div>

      <div style={{ fontSize: "11px", color: "#fbbf24" }}>
        Warning: Gemini AI assessments are advisory only and are NEVER counted as human ground truth or model accuracy.
      </div>

      {errorBanner && (
        <div role="alert" style={{ padding: "8px 10px", borderRadius: "6px", background: "rgba(239, 68, 68, 0.14)", border: "1px solid rgba(239, 68, 68, 0.35)", color: "#fca5a5", fontSize: "12px" }}>
          <strong>{errorBanner.code}:</strong> {errorBanner.message}
        </div>
      )}

      {stageA && (
        <div style={{ display: "grid", gap: "10px", fontSize: "12px", color: "#cbd5e1" }}>
          <div style={{ padding: "10px", borderRadius: "6px", background: "#0b1120", border: "1px solid #1e293b" }}>
            <div style={{ fontWeight: 700, color: "#d8b4fe", marginBottom: "4px" }}>
              Stage A — Blind Independent Evidence Assessment ({stageA.category} · Certainty: {stageA.certainty})
            </div>
            <p style={{ margin: "0 0 6px 0", color: "#f8fafc" }}>{stageA.summary}</p>
            {stageA.supporting_evidence.length > 0 && (
              <div><strong>Supporting Evidence:</strong> {stageA.supporting_evidence.join("; ")}</div>
            )}
            {stageA.contradicting_evidence.length > 0 && (
              <div><strong>Contradicting Evidence:</strong> {stageA.contradicting_evidence.join("; ")}</div>
            )}
            {stageA.missing_evidence.length > 0 && (
              <div><strong>Missing Evidence:</strong> {stageA.missing_evidence.join("; ")}</div>
            )}
            {stageA.limitations.length > 0 && (
              <div><strong>Limitations:</strong> {stageA.limitations.join("; ")}</div>
            )}
          </div>

          {stageB && (
            <div style={{ padding: "10px", borderRadius: "6px", background: "#0b1120", border: "1px solid #1e293b" }}>
              <div style={{ fontWeight: 700, color: "#7dd3fc", marginBottom: "4px" }}>
                Stage B — Shadow Model Comparison ({stageB.outcome} · Potential Error: {stageB.potential_error_type})
              </div>
              <p style={{ margin: "0 0 6px 0", color: "#f8fafc" }}>{stageB.explanation}</p>
              {stageB.possible_model_weaknesses.length > 0 && (
                <div><strong>Possible Model Weaknesses:</strong> {stageB.possible_model_weaknesses.join("; ")}</div>
              )}
              {stageB.recommended_follow_up.length > 0 && (
                <div><strong>Recommended Follow-up:</strong> {stageB.recommended_follow_up.join("; ")}</div>
              )}
            </div>
          )}

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px", fontSize: "11px", color: "#94a3b8" }}>
            <span>
              Model: <code>{result?.gemini_model}</code> · Reviewed: {result?.reviewed_at ? new Date(result.reviewed_at).toLocaleString() : "N/A"}
              {typeof result?.diagnostics?.duration_ms === "number" ? ` · ${result.diagnostics.duration_ms} ms` : ""}
            </span>
            <button
              type="button"
              onClick={handlePopulateReference}
              style={{
                padding: "5px 10px",
                borderRadius: "6px",
                border: "1px solid #38bdf8",
                background: "rgba(56, 189, 248, 0.12)",
                color: "#7dd3fc",
                fontSize: "11.5px",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              Use AI assessment as review reference
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
