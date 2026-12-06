import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getVerifiedCloudSession, isLiveSupabaseConfigured, supabase } from "../lib/supabase";
import { ShadowAiReviewPanel, type ShadowAiReviewResultUi } from "./ShadowAiReviewPanel";

export interface ShadowModelOutput {
  model_version?: string;
  model_name?: string;
  status: string;
  production_active?: boolean;
  predicted_label?: string;
  raw_probability?: number;
  calibrated_probability?: number;
  candidate_risk_score?: number;
  candidate_verdict?: string;
  latency_ms?: number;
  reason?: string;
  error?: string;
}

export interface ShadowObservationRow {
  observation_id: string;
  inspection_id: string;
  privacy_safe_url: string;
  registrable_domain: string;
  production_verdict: string;
  production_score: number;
  deterministic_rule_ids: string[];
  url_model_output: ShadowModelOutput;
  website_v1_1_output: ShadowModelOutput;
  website_v1_2_output: ShadowModelOutput;
  disagreement_category: string;
  inspection_completeness: "complete" | "partial" | "failed";
  page_extraction_status: string;
  html_dom_extraction_status: string;
  redirect_count: number;
  model_latency_ms: number;
  inspection_latency_ms: number;
  evidence_provenance?: {
    source?: string;
    campaign_source?: string;
    environment?: string;
    bridge_status?: string;
    feature_contract_version?: string;
  };
  created_at: string;
}

export interface ShadowReviewRow {
  observation_id: string;
  reviewer_id: string;
  review_status:
    | "confirmed_legitimate"
    | "confirmed_malicious"
    | "suspicious_unconfirmed"
    | "inconclusive"
    | "insufficient_evidence"
    | "duplicate_case";
  evidence_notes: string;
  review_provenance: string;
  reviewed_at: string;
}

export type ShadowLoadState =
  | "loading"
  | "ready"
  | "empty"
  | "supabase_unconfigured"
  | "staging_unconfigured"
  | "auth_required"
  | "rls_denied"
  | "schema_missing"
  | "error";

export type OperationalDbState =
  | "LOADING"
  | "CONNECTED — DATA AVAILABLE"
  | "CONNECTED — NO OBSERVATIONS"
  | "SUPABASE NOT CONFIGURED"
  | "AUTHENTICATION REQUIRED"
  | "PERMISSION DENIED"
  | "DATABASE ERROR";

export type OperationalBridgeState =
  | "BRIDGE CONNECTED"
  | "BRIDGE NOT CONFIGURED"
  | "BRIDGE UNAVAILABLE"
  | "MODEL EXECUTION UNAVAILABLE";

export const SHADOW_PAGE_SIZE = 50;

const SHADOW_INFO_DEFINITIONS: Record<string, { title: string; body: string }> = {
  shadow_mode: {
    title: "What is Shadow Mode Model Evaluation?",
    body: "Candidate ML models (URL, Website v1.1, Website v1.2) run passively alongside deterministic security rules (`production_active: false`). Their predictions are logged for accuracy and disagreement analysis only and never affect user verdicts or blocking.",
  },
  environment: {
    title: "Environment",
    body: "Indicates which Supabase project environment is feeding telemetry into this dashboard (Production or Staging).",
  },
  supabase_connection: {
    title: "Supabase Connection",
    body: "Shows whether the dashboard can query `shadow_observations` and `shadow_analyst_reviews` from Supabase. `CONNECTED — DATA AVAILABLE` means recorded observations are loaded.",
  },
  last_refresh: {
    title: "Last Successful Refresh",
    body: "Timestamp of the most recent successful telemetry query from Supabase in this browser session.",
  },
  last_observation: {
    title: "Last Observation Timestamp",
    body: "Timestamp of the newest `shadow_observations` record stored in the database.",
  },
  bridge_health: {
    title: "What does Bridge Health / BRIDGE UNAVAILABLE mean?",
    body: "The optional local/external ML model bridge executes candidate models during website inspections. When `BRIDGE UNAVAILABLE` is shown, candidate ML execution is offline or unreachable, while Supabase telemetry and deterministic production security rules continue operating normally.",
  },
  observation_count: {
    title: "Observation Count",
    body: "Total number of shadow observations stored in Supabase and the count loaded on the current page (up to 50 per page).",
  },
};

export function computeShadowMetrics(observations: ShadowObservationRow[], reviews: ShadowReviewRow[]) {
  const reviewMap = new Map<string, ShadowReviewRow>();
  for (const r of reviews) {
    if (!reviewMap.has(r.observation_id)) reviewMap.set(r.observation_id, r);
  }

  const total = observations.length;
  const executedV11 = observations.filter((o) => o.website_v1_1_output?.status === "executed").length;
  const executedV12 = observations.filter((o) => o.website_v1_2_output?.status === "executed").length;
  const executedUrl = observations.filter((o) => o.url_model_output?.status === "executed").length;
  const anyModelExecutedCount = observations.filter(
    (o) =>
      o.url_model_output?.status === "executed" ||
      o.website_v1_1_output?.status === "executed" ||
      o.website_v1_2_output?.status === "executed"
  ).length;
  const disagreements = observations.filter((o) => o.disagreement_category !== "agreement").length;
  const failedInspections = observations.filter((o) => o.inspection_completeness === "failed").length;
  const partialInspections = observations.filter((o) => o.inspection_completeness === "partial").length;

  const reviewedObs = observations.filter((o) => reviewMap.has(o.observation_id));
  const confirmedLegit = reviewedObs.filter((o) => reviewMap.get(o.observation_id)?.review_status === "confirmed_legitimate");
  const confirmedMal = reviewedObs.filter((o) => reviewMap.get(o.observation_id)?.review_status === "confirmed_malicious");
  const inconclusive = reviewedObs.filter((o) => {
    const s = reviewMap.get(o.observation_id)?.review_status;
    return s === "inconclusive" || s === "insufficient_evidence" || s === "suspicious_unconfirmed";
  });

  // FPR and FNR must use only eligible analyst-confirmed ground-truth labels where v1.2 executed
  const eligibleLegitV12 = confirmedLegit.filter((o) => o.website_v1_2_output?.status === "executed");
  const eligibleMalV12 = confirmedMal.filter((o) => o.website_v1_2_output?.status === "executed");
  const fpV12 = eligibleLegitV12.filter((o) => o.website_v1_2_output?.predicted_label !== "legitimate").length;
  const fnV12 = eligibleMalV12.filter((o) => o.website_v1_2_output?.predicted_label === "legitimate").length;

  // Never count missing/non-executed observations as zero latency or zero probability
  const executedLatencies = observations
    .filter(
      (o) =>
        o.url_model_output?.status === "executed" ||
        o.website_v1_1_output?.status === "executed" ||
        o.website_v1_2_output?.status === "executed"
    )
    .map((o) => Number(o.model_latency_ms))
    .filter((n) => Number.isFinite(n) && n >= 0)
    .sort((a, b) => a - b);

  const avgLatency =
    executedLatencies.length > 0
      ? (executedLatencies.reduce((acc, n) => acc + n, 0) / executedLatencies.length).toFixed(2)
      : "N/A";
  const p50Latency =
    executedLatencies.length > 0
      ? executedLatencies[Math.floor((executedLatencies.length - 1) * 0.5)].toFixed(2)
      : "N/A";
  const p95Latency =
    executedLatencies.length > 0
      ? executedLatencies[Math.floor((executedLatencies.length - 1) * 0.95)].toFixed(2)
      : "N/A";

  const provStaging = observations.filter((o) => o.evidence_provenance?.campaign_source === "controlled_staging").length;
  const provPublic = observations.filter(
    (o) => o.evidence_provenance?.campaign_source === "authorized_public" || o.evidence_provenance?.campaign_source === "real_world"
  ).length;
  const provSynthetic = observations.filter((o) => o.evidence_provenance?.campaign_source === "synthetic_fixture").length;
  const provHistorical = observations.filter(
    (o) => o.evidence_provenance?.campaign_source === "historical" || o.evidence_provenance?.campaign_source === "retrospective"
  ).length;

  const htmlDomCount = observations.filter((o) => o.html_dom_extraction_status === "ok").length;
  const urlOnlyCount = observations.filter((o) => o.html_dom_extraction_status === "url_only").length;
  const unreviewedCount = Math.max(0, total - reviewedObs.length);

  // Only count confidence buckets for observations where v1.2 actually executed with a valid probability
  const v12WithProb = observations.filter(
    (o) => o.website_v1_2_output?.status === "executed" && typeof o.website_v1_2_output?.calibrated_probability === "number"
  );
  const highConf = v12WithProb.filter((o) => (o.website_v1_2_output.calibrated_probability as number) >= 0.8).length;
  const midConf = v12WithProb.filter((o) => {
    const p = o.website_v1_2_output.calibrated_probability as number;
    return p >= 0.4 && p < 0.8;
  }).length;
  const lowConf = v12WithProb.filter((o) => (o.website_v1_2_output.calibrated_probability as number) < 0.4).length;

  const uniqueDomains = new Set(observations.map((o) => o.registrable_domain).filter(Boolean)).size;
  const bridgeOk = observations.filter((o) => o.evidence_provenance?.bridge_status === "ok").length;
  const bridgeTimeouts = observations.filter((o) => o.evidence_provenance?.bridge_status === "timeout").length;
  const bridgeNotConfigured = observations.filter(
    (o) =>
      o.evidence_provenance?.bridge_status === "not_configured" ||
      (o.evidence_provenance?.bridge_status === "unavailable" && o.website_v1_2_output?.reason === "bridge_not_configured")
  ).length;
  const bridgeInferenceErrors = observations.filter(
    (o) =>
      o.evidence_provenance?.bridge_status === "invalid_response" ||
      o.evidence_provenance?.bridge_status === "model_version_mismatch" ||
      (o.evidence_provenance?.bridge_status === "ok" &&
        o.url_model_output?.status !== "executed" &&
        o.website_v1_1_output?.status !== "executed" &&
        o.website_v1_2_output?.status !== "executed")
  ).length;
  const bridgeFailed = observations.filter((o) => {
    const s = o.evidence_provenance?.bridge_status;
    return Boolean(s && s !== "ok" && s !== "timeout");
  }).length;

  const lastObservationAt =
    observations.length > 0
      ? observations
          .map((o) => o.created_at)
          .filter(Boolean)
          .sort()
          .reverse()[0] || null
      : null;

  const inferenceAttempted = observations.filter((o) => {
    const bs = o.evidence_provenance?.bridge_status;
    return Boolean(
      bs &&
        bs !== "not_configured" &&
        bs !== "skipped_failed_inspection" &&
        !(bs === "unavailable" && o.website_v1_2_output?.reason === "bridge_not_configured")
    );
  }).length;

  const executedVersionSet = new Set<string>();
  for (const o of observations) {
    if (o.url_model_output?.status === "executed") executedVersionSet.add(o.url_model_output.model_version || "url-model-v1.0.0");
    if (o.website_v1_1_output?.status === "executed") executedVersionSet.add(o.website_v1_1_output.model_version || "website-content-model-v1.1.0");
    if (o.website_v1_2_output?.status === "executed") executedVersionSet.add(o.website_v1_2_output.model_version || "website-content-model-v1.2.0");
  }
  const executedModelVersions = Array.from(executedVersionSet);

  const failureReasonSet = new Set<string>();
  for (const o of observations) {
    const bs = o.evidence_provenance?.bridge_status;
    if (bs && bs !== "ok") {
      const reason = o.website_v1_2_output?.reason || bs;
      failureReasonSet.add(reason);
    }
  }
  const bridgeFailureReasons = Array.from(failureReasonSet);

  const lastSuccessfulBridgeAt =
    observations
      .filter(
        (o) =>
          o.evidence_provenance?.bridge_status === "ok" &&
          (o.url_model_output?.status === "executed" ||
            o.website_v1_1_output?.status === "executed" ||
            o.website_v1_2_output?.status === "executed")
      )
      .map((o) => o.created_at)
      .filter(Boolean)
      .sort()
      .reverse()[0] || null;

  const hasSufficientGroundTruth = eligibleLegitV12.length > 0 && eligibleMalV12.length > 0;
  const tpV12 = eligibleMalV12.length - fnV12;
  const tnV12 = eligibleLegitV12.length - fpV12;
  const accuracyV12 = hasSufficientGroundTruth
    ? (((tpV12 + tnV12) / (eligibleLegitV12.length + eligibleMalV12.length)) * 100).toFixed(2)
    : null;
  const precisionV12 =
    hasSufficientGroundTruth && tpV12 + fpV12 > 0 ? ((tpV12 / (tpV12 + fpV12)) * 100).toFixed(2) : null;
  const recallV12 = hasSufficientGroundTruth ? ((tpV12 / eligibleMalV12.length) * 100).toFixed(2) : null;

  return {
    reviewMap,
    total,
    executedV11,
    executedV12,
    executedUrl,
    anyModelExecutedCount,
    disagreements,
    failedInspections,
    partialInspections,
    reviewedCount: reviewedObs.length,
    confirmedLegitCount: confirmedLegit.length,
    confirmedMalCount: confirmedMal.length,
    inconclusiveCount: inconclusive.length,
    eligibleLegitV12Count: eligibleLegitV12.length,
    eligibleMalV12Count: eligibleMalV12.length,
    fpV12,
    fnV12,
    accuracyV12,
    precisionV12,
    recallV12,
    avgLatency,
    p50Latency,
    p95Latency,
    provStaging,
    provPublic,
    provSynthetic,
    provHistorical,
    htmlDomCount,
    urlOnlyCount,
    unreviewedCount,
    v12ConfTotal: v12WithProb.length,
    highConf,
    midConf,
    lowConf,
    uniqueDomains,
    bridgeOk,
    bridgeTimeouts,
    bridgeNotConfigured,
    bridgeInferenceErrors,
    bridgeFailed,
    inferenceAttempted,
    executedModelVersions,
    bridgeFailureReasons,
    lastSuccessfulBridgeAt,
    lastObservationAt,
  };
}

export function deriveOperationalStates(
  loadState: ShadowLoadState,
  stats: ReturnType<typeof computeShadowMetrics>,
  bridgeConfiguredHint: boolean = false
): { dbState: OperationalDbState; bridgeState: OperationalBridgeState; isDbConnected: boolean } {
  let dbState: OperationalDbState;
  switch (loadState) {
    case "loading":
      dbState = "LOADING";
      break;
    case "ready":
      dbState = "CONNECTED — DATA AVAILABLE";
      break;
    case "empty":
      dbState = "CONNECTED — NO OBSERVATIONS";
      break;
    case "supabase_unconfigured":
    case "staging_unconfigured":
      dbState = "SUPABASE NOT CONFIGURED";
      break;
    case "auth_required":
      dbState = "AUTHENTICATION REQUIRED";
      break;
    case "rls_denied":
      dbState = "PERMISSION DENIED";
      break;
    case "schema_missing":
    case "error":
    default:
      dbState = "DATABASE ERROR";
      break;
  }

  const isDbConnected = loadState === "ready" || loadState === "empty";

  let bridgeState: OperationalBridgeState;
  if (!isDbConnected || stats.total === 0) {
    bridgeState = bridgeConfiguredHint ? "BRIDGE UNAVAILABLE" : "BRIDGE NOT CONFIGURED";
  } else if (stats.bridgeOk > 0 && stats.anyModelExecutedCount > 0) {
    bridgeState = "BRIDGE CONNECTED";
  } else if (stats.bridgeInferenceErrors > 0 || (stats.bridgeOk > 0 && stats.anyModelExecutedCount === 0)) {
    bridgeState = "MODEL EXECUTION UNAVAILABLE";
  } else if (stats.bridgeNotConfigured === stats.total && !bridgeConfiguredHint) {
    bridgeState = "BRIDGE NOT CONFIGURED";
  } else if (stats.bridgeTimeouts > 0 || stats.bridgeFailed > 0) {
    bridgeState = "BRIDGE UNAVAILABLE";
  } else {
    bridgeState = "BRIDGE NOT CONFIGURED";
  }

  return { dbState, bridgeState, isDbConnected };
}

interface ShadowEvaluationProps {
  userId?: string;
}

export const ShadowEvaluation: React.FC<ShadowEvaluationProps> = ({ userId }) => {
  const [observations, setObservations] = useState<ShadowObservationRow[]>([]);
  const [reviews, setReviews] = useState<ShadowReviewRow[]>([]);
  const [totalCount, setTotalCount] = useState<number>(0);
  const [page, setPage] = useState<number>(0);
  const [loadState, setLoadState] = useState<ShadowLoadState>("loading");
  const [error, setError] = useState<string | null>(null);
  const [lastRefreshAt, setLastRefreshAt] = useState<string | null>(null);
  const [selectedObsId, setSelectedObsId] = useState<string | null>(null);
  const [activeInfoKey, setActiveInfoKey] = useState<string | null>(null);
  const [autoReviewRunning, setAutoReviewRunning] = useState(false);
  const [autoReviewProgress, setAutoReviewProgress] = useState<{ done: number; total: number; lastError?: string } | null>(null);
  const autoReviewAbortRef = useRef(false);
  const [reviewStatus, setReviewStatus] = useState<ShadowReviewRow["review_status"] | "needs_more_evidence">("confirmed_legitimate");
  const [reviewProvenance, setReviewProvenance] = useState<string>("analyst_manual_review");
  const [secondReviewerConfirmed, setSecondReviewerConfirmed] = useState<boolean>(false);
  const [secondReviewerId, setSecondReviewerId] = useState<string>("");
  const [evidenceNotes, setEvidenceNotes] = useState("");
  const [savingReview, setSavingReview] = useState(false);
  const [aiReviewsByObs, setAiReviewsByObs] = useState<Record<string, ShadowAiReviewResultUi>>({});
  const reviewPanelRef = useRef<HTMLDivElement | null>(null);

  const openObservationReview = (obsId: string) => {
    setSelectedObsId(obsId);
    setTimeout(() => {
      reviewPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }, 50);
  };

  const rawEnv = (import.meta.env.VITE_SHADOW_ENVIRONMENT as string) || (isLiveSupabaseConfigured ? "production" : "local");
  const environmentLabel = rawEnv.toLowerCase() === "staging" ? "Staging" : rawEnv.toLowerCase() === "local" ? "Local" : "Production";
  const bridgeConfiguredHint = Boolean(import.meta.env.VITE_SHADOW_BRIDGE_URL);

  const loadShadowData = useCallback(
    async (targetPage: number = page) => {
      setLoadState("loading");
      setError(null);

      if (rawEnv === "staging" && !isLiveSupabaseConfigured) {
        setObservations([]);
        setReviews([]);
        setTotalCount(0);
        setLoadState("staging_unconfigured");
        setError("Staging environment is selected, but staging Supabase environment variables are missing. Never falling back to production.");
        return;
      }

      if (!isLiveSupabaseConfigured) {
        setObservations([]);
        setReviews([]);
        setTotalCount(0);
        setLoadState("supabase_unconfigured");
        setError("Required Supabase environment variables (VITE_SUPABASE_URL / VITE_SUPABASE_ANON_KEY) are missing.");
        return;
      }

      try {
        const { session, error: sessionErr } = await getVerifiedCloudSession();
        if (sessionErr || !session) {
          setObservations([]);
          setReviews([]);
          setTotalCount(0);
          setLoadState("auth_required");
          setError(sessionErr?.message || "User session is missing or expired. Sign in to view shadow observations.");
          return;
        }

        const from = targetPage * SHADOW_PAGE_SIZE;
        const to = from + SHADOW_PAGE_SIZE - 1;

        const [obsRes, revRes] = await Promise.all([
          supabase
            .from("shadow_observations")
            .select("*", { count: "exact" })
            .order("created_at", { ascending: false })
            .range(from, to),
          supabase
            .from("shadow_review_labels")
            .select("*")
            .order("reviewed_at", { ascending: false })
            .limit(200),
        ]);

        if (obsRes.error) throw obsRes.error;
        if (revRes.error) throw revRes.error;

        const rows = (obsRes.data || []) as ShadowObservationRow[];
        setObservations(rows);
        setReviews((revRes.data || []) as ShadowReviewRow[]);
        setTotalCount(typeof obsRes.count === "number" ? obsRes.count : rows.length);
        setLastRefreshAt(new Date().toISOString());
        setLoadState(rows.length === 0 ? "empty" : "ready");

        // Best-effort load of saved advisory AI reviews (never fails main view if migration not yet applied)
        if (rows.length > 0) {
          try {
            const obsIds = rows.map((r) => r.observation_id);
            const { data: aiRows, error: aiErr } = await supabase
              .from("shadow_ai_reviews")
              .select("*")
              .in("observation_id", obsIds);
            if (!aiErr && Array.isArray(aiRows)) {
              const mapped: Record<string, ShadowAiReviewResultUi> = {};
              for (const row of aiRows as Array<Record<string, unknown>>) {
                const oid = String(row.observation_id || "");
                if (!oid) continue;
                mapped[oid] = {
                  ok: row.review_status === "advisory_completed",
                  review_status: row.review_status === "advisory_completed" ? "completed" : "partial",
                  stage_a_ok: true,
                  stage_b_ok: row.review_status === "advisory_completed",
                  observation_id: oid,
                  gemini_model: String(row.gemini_model || "gemini-3.1-flash-lite"),
                  provider: "google_gemini_free_tier",
                  reviewed_at: String(row.reviewed_at || new Date().toISOString()),
                  fallback_used: false,
                  db_saved: true,
                  review: {
                    review_version: "gemini-shadow-review-v1",
                    independent_assessment: {
                      category: String(row.independent_category || "INSUFFICIENT_EVIDENCE"),
                      summary: String(row.evidence_summary || ""),
                      supporting_evidence: Array.isArray(row.supporting_evidence) ? (row.supporting_evidence as string[]) : [],
                      contradicting_evidence: Array.isArray(row.contradicting_evidence) ? (row.contradicting_evidence as string[]) : [],
                      missing_evidence: Array.isArray(row.missing_evidence) ? (row.missing_evidence as string[]) : [],
                      limitations: Array.isArray(row.limitations) ? (row.limitations as string[]) : [],
                      certainty: String(row.ai_certainty || "LOW"),
                    },
                    model_comparison: {
                      outcome: String(row.comparison_outcome || "UNCERTAIN"),
                      explanation: String(row.comparison_explanation || ""),
                      potential_error_type: String(row.potential_error_type || "UNKNOWN"),
                      possible_model_weaknesses: Array.isArray(row.possible_model_weaknesses) ? (row.possible_model_weaknesses as string[]) : [],
                      recommended_follow_up: Array.isArray(row.recommended_follow_up) ? (row.recommended_follow_up as string[]) : [],
                    },
                    reviewer_note: String(row.reviewer_note || "AI-generated advisory assessment (not ground truth)"),
                  },
                };
              }
              setAiReviewsByObs((prev) => ({ ...prev, ...mapped }));
            }
          } catch {
            // Optional table if migration not yet applied
          }
        }
      } catch (err: unknown) {
        // Never convert a failed query into an empty ready state
        setObservations([]);
        setReviews([]);
        setTotalCount(0);
        const rawMsg = err instanceof Error ? err.message : String((err as { message?: string })?.message || "Database query failed or timed out.");
        const code = String((err as { code?: string })?.code || "");
        if (code === "PGRST205" || code === "42P01" || /shadow_observations|does not exist|schema cache/i.test(rawMsg)) {
          setLoadState("schema_missing");
          setError("Database schema missing: shadow_observations / shadow_review_labels tables are not provisioned on this Supabase project.");
        } else if (code === "42501" || /permission denied|row-level security|rls/i.test(rawMsg)) {
          setLoadState("rls_denied");
          setError("Permission denied: Supabase Row-Level Security (RLS) prevented access for the current session.");
        } else {
          setLoadState("error");
          setError(`Database query failed: ${rawMsg}`);
        }
      }
    },
    [rawEnv, page]
  );

  useEffect(() => {
    void loadShadowData(page);
  }, [loadShadowData, page]);

  const stats = useMemo(() => computeShadowMetrics(observations, reviews), [observations, reviews]);
  const { dbState, bridgeState, isDbConnected } = useMemo(
    () => deriveOperationalStates(loadState, stats, bridgeConfiguredHint),
    [loadState, stats, bridgeConfiguredHint]
  );

  const handleReviewSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedObsId || !userId || evidenceNotes.trim().length < 10) return;

    if (secondReviewerConfirmed) {
      const secondId = secondReviewerId.trim();
      if (!secondId) {
        setError("Enter a distinct second reviewer ID to record second-reviewer confirmation.");
        return;
      }
      if (secondId.toLowerCase() === userId.trim().toLowerCase()) {
        setError("Second-reviewer confirmation cannot be self-confirmed by the primary reviewer.");
        return;
      }
    }

    setSavingReview(true);
    setError(null);
    try {
      const { session, error: sessionErr } = await getVerifiedCloudSession();
      if (sessionErr || !session?.user?.id) {
        throw new Error("Verified authentication session required to submit an independent review.");
      }
      const authenticatedReviewerId = session.user.id;
      if (secondReviewerConfirmed && secondReviewerId.trim().toLowerCase() === authenticatedReviewerId.toLowerCase()) {
        throw new Error("Second-reviewer confirmation cannot be self-confirmed by the primary reviewer.");
      }

      const dbReviewStatus: ShadowReviewRow["review_status"] =
        reviewStatus === "needs_more_evidence" ? "insufficient_evidence" : reviewStatus;
      const provenanceTag = secondReviewerConfirmed && secondReviewerId.trim()
        ? `${reviewProvenance}|second_reviewer:${secondReviewerId.trim()}`
        : reviewProvenance;
      const { error: upsertErr } = await supabase.from("shadow_review_labels").upsert(
        {
          observation_id: selectedObsId,
          reviewer_id: authenticatedReviewerId,
          review_status: dbReviewStatus,
          evidence_notes: evidenceNotes.trim(),
          review_provenance: provenanceTag,
          reviewed_at: new Date().toISOString(),
        },
        { onConflict: "observation_id,reviewer_id" }
      );
      if (upsertErr) throw upsertErr;
      setEvidenceNotes("");
      setSecondReviewerConfirmed(false);
      setSecondReviewerId("");
      setSelectedObsId(null);
      await loadShadowData(page);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit shadow review.");
    } finally {
      setSavingReview(false);
    }
  };

  const dbBadgeColor =
    dbState === "CONNECTED — DATA AVAILABLE"
      ? { bg: "rgba(16, 185, 129, 0.14)", border: "#10b981", text: "#34d399" }
      : dbState === "CONNECTED — NO OBSERVATIONS"
        ? { bg: "rgba(56, 189, 248, 0.14)", border: "#38bdf8", text: "#7dd3fc" }
        : dbState === "LOADING"
          ? { bg: "rgba(148, 163, 184, 0.14)", border: "#64748b", text: "#cbd5e1" }
          : { bg: "rgba(239, 68, 68, 0.14)", border: "#ef4444", text: "#fca5a5" };

  const bridgeBadgeColor =
    bridgeState === "BRIDGE CONNECTED"
      ? { bg: "rgba(16, 185, 129, 0.14)", border: "#10b981", text: "#34d399" }
      : bridgeState === "BRIDGE NOT CONFIGURED"
        ? { bg: "rgba(100, 116, 139, 0.18)", border: "#64748b", text: "#cbd5e1" }
        : { bg: "rgba(245, 158, 11, 0.14)", border: "#f59e0b", text: "#fcd34d" };

  const formatTs = (iso: string | null) => {
    if (!iso) return null;
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
      {/* Header & Top Operational Telemetry Bar */}
      <div className="soc-card" style={{ padding: "20px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "12px" }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <h2 style={{ fontSize: "20px", fontWeight: 700, color: "#f8fafc", margin: 0 }}>
                Shadow Mode Model Evaluation
              </h2>
              <button
                type="button"
                className="info-icon-btn"
                aria-label="What Shadow Mode Model Evaluation means"
                aria-expanded={activeInfoKey === "shadow_mode"}
                onClick={() => setActiveInfoKey((prev) => (prev === "shadow_mode" ? null : "shadow_mode"))}
                title="What Shadow Mode Model Evaluation means"
              >
                i
              </button>
              <span style={{ fontSize: "11px", fontWeight: 600, padding: "2px 8px", borderRadius: "999px", background: "#1e293b", border: "1px solid #334155", color: "#38bdf8" }}>
                Environment: {environmentLabel}
              </span>
              <span
                data-testid="db-operational-state"
                style={{
                  fontSize: "11px",
                  fontWeight: 600,
                  padding: "2px 9px",
                  borderRadius: "999px",
                  background: dbBadgeColor.bg,
                  border: `1px solid ${dbBadgeColor.border}`,
                  color: dbBadgeColor.text,
                }}
              >
                {dbState}
              </span>
              <span
                data-testid="bridge-operational-state"
                style={{
                  fontSize: "11px",
                  fontWeight: 600,
                  padding: "2px 9px",
                  borderRadius: "999px",
                  background: bridgeBadgeColor.bg,
                  border: `1px solid ${bridgeBadgeColor.border}`,
                  color: bridgeBadgeColor.text,
                }}
              >
                {bridgeState}
              </span>
              <button
                type="button"
                className="info-icon-btn"
                aria-label="What Bridge Health status means"
                aria-expanded={activeInfoKey === "bridge_health"}
                onClick={() => setActiveInfoKey((prev) => (prev === "bridge_health" ? null : "bridge_health"))}
                title="What Bridge Health status means"
              >
                i
              </button>
            </div>
            <p style={{ fontSize: "13px", color: "#94a3b8", marginTop: "6px", marginBottom: 0 }}>
              Passive shadow observation comparing candidate models (`production_active: false`). Candidate predictions never affect blocking or user verdicts.
            </p>
          </div>
          <button
            type="button"
            disabled={loadState === "loading"}
            onClick={() => void loadShadowData(page)}
            style={{
              padding: "8px 14px",
              borderRadius: "6px",
              border: "1px solid #334155",
              background: loadState === "loading" ? "#0f172a" : "#1e293b",
              color: "#e2e8f0",
              fontSize: "13px",
              fontWeight: 600,
              cursor: loadState === "loading" ? "wait" : "pointer",
            }}
          >
            {loadState === "loading" ? "Refreshing…" : error ? "Retry" : "Refresh Telemetry"}
          </button>
        </div>

        {/* Top Telemetry Status Strip */}
        <div
          style={{
            marginTop: "14px",
            padding: "10px 14px",
            borderRadius: "8px",
            background: "#0f172a",
            border: "1px solid #1e293b",
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
            gap: "10px",
            fontSize: "12px",
          }}
        >
          <div>
            <div style={{ color: "#64748b", fontSize: "11px", display: "flex", alignItems: "center", gap: "6px" }}>
              <span>Environment</span>
              <button type="button" className="info-icon-btn sm" aria-label="Environment info" aria-expanded={activeInfoKey === "environment"} onClick={() => setActiveInfoKey((prev) => (prev === "environment" ? null : "environment"))}>i</button>
            </div>
            <div style={{ color: "#e2e8f0", fontWeight: 600 }}>{environmentLabel}</div>
          </div>
          <div>
            <div style={{ color: "#64748b", fontSize: "11px", display: "flex", alignItems: "center", gap: "6px" }}>
              <span>Supabase Connection</span>
              <button type="button" className="info-icon-btn sm" aria-label="Supabase Connection info" aria-expanded={activeInfoKey === "supabase_connection"} onClick={() => setActiveInfoKey((prev) => (prev === "supabase_connection" ? null : "supabase_connection"))}>i</button>
            </div>
            <div style={{ color: dbBadgeColor.text, fontWeight: 600 }}>{dbState}</div>
          </div>
          <div>
            <div style={{ color: "#64748b", fontSize: "11px", display: "flex", alignItems: "center", gap: "6px" }}>
              <span>Last Successful Refresh</span>
              <button type="button" className="info-icon-btn sm" aria-label="Last Successful Refresh info" aria-expanded={activeInfoKey === "last_refresh"} onClick={() => setActiveInfoKey((prev) => (prev === "last_refresh" ? null : "last_refresh"))}>i</button>
            </div>
            <div style={{ color: "#e2e8f0", fontWeight: 600 }}>{formatTs(lastRefreshAt) || "Not yet succeeded"}</div>
          </div>
          <div>
            <div style={{ color: "#64748b", fontSize: "11px", display: "flex", alignItems: "center", gap: "6px" }}>
              <span>Last Observation Timestamp</span>
              <button type="button" className="info-icon-btn sm" aria-label="Last Observation Timestamp info" aria-expanded={activeInfoKey === "last_observation"} onClick={() => setActiveInfoKey((prev) => (prev === "last_observation" ? null : "last_observation"))}>i</button>
            </div>
            <div style={{ color: "#e2e8f0", fontWeight: 600 }}>
              {!isDbConnected ? "Unavailable (DB access failed)" : formatTs(stats.lastObservationAt) || "None collected yet"}
            </div>
          </div>
          <div>
            <div style={{ color: "#64748b", fontSize: "11px", display: "flex", alignItems: "center", gap: "6px" }}>
              <span>Bridge Health</span>
              <button type="button" className="info-icon-btn sm" aria-label="Bridge Health info" aria-expanded={activeInfoKey === "bridge_health"} onClick={() => setActiveInfoKey((prev) => (prev === "bridge_health" ? null : "bridge_health"))}>i</button>
            </div>
            <div style={{ color: bridgeBadgeColor.text, fontWeight: 600 }}>{bridgeState}</div>
          </div>
          <div>
            <div style={{ color: "#64748b", fontSize: "11px", display: "flex", alignItems: "center", gap: "6px" }}>
              <span>Observation Count</span>
              <button type="button" className="info-icon-btn sm" aria-label="Observation Count info" aria-expanded={activeInfoKey === "observation_count"} onClick={() => setActiveInfoKey((prev) => (prev === "observation_count" ? null : "observation_count"))}>i</button>
            </div>
            <div style={{ color: "#e2e8f0", fontWeight: 600 }}>
              {isDbConnected ? `${totalCount} total (${stats.total} on page)` : "Data unavailable"}
            </div>
          </div>
        </div>

        {activeInfoKey && SHADOW_INFO_DEFINITIONS[activeInfoKey] && (
          <div
            role="region"
            aria-label={SHADOW_INFO_DEFINITIONS[activeInfoKey].title}
            style={{
              marginTop: "14px",
              padding: "14px 16px",
              borderRadius: "10px",
              background: "#0b192e",
              border: "1.5px solid #38bdf8",
              boxShadow: "0 10px 28px rgba(2, 6, 23, 0.75)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "flex-start",
              gap: "12px",
            }}
          >
            <div style={{ fontSize: "13px", color: "#f1f5f9", lineHeight: 1.55 }}>
              <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "4px" }}>
                <span style={{ fontSize: "10px", fontWeight: 800, padding: "2px 6px", borderRadius: "4px", background: "#38bdf8", color: "#082f49", letterSpacing: "0.05em" }}>
                  INFO
                </span>
                <strong style={{ color: "#7dd3fc", fontSize: "13.5px" }}>
                  {SHADOW_INFO_DEFINITIONS[activeInfoKey].title}
                </strong>
              </div>
              {SHADOW_INFO_DEFINITIONS[activeInfoKey].body}
            </div>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: "4px 9px", fontSize: "12px", flexShrink: 0, color: "#cbd5e1", borderColor: "rgba(148, 163, 184, 0.35)" }}
              onClick={() => setActiveInfoKey(null)}
              aria-label="Close info panel"
            >
              ✕
            </button>
          </div>
        )}

        {error && (
          <div
            style={{
              marginTop: "12px",
              padding: "12px 14px",
              borderRadius: "6px",
              background: "rgba(239,68,68,0.12)",
              border: "1px solid #ef4444",
              color: "#fca5a5",
              fontSize: "13px",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: "12px",
              flexWrap: "wrap",
            }}
          >
            <div>
              <strong>[{dbState}]</strong> {error}
            </div>
            <button
              type="button"
              onClick={() => void loadShadowData(page)}
              style={{
                padding: "5px 12px",
                borderRadius: "5px",
                border: "1px solid #ef4444",
                background: "rgba(239,68,68,0.2)",
                color: "#fecaca",
                fontSize: "12px",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              Retry Query
            </button>
          </div>
        )}

        {loadState === "empty" && (
          <div
            style={{
              marginTop: "12px",
              padding: "12px 14px",
              borderRadius: "6px",
              background: "rgba(56,189,248,0.10)",
              border: "1px solid #0284c7",
              color: "#bae6fd",
              fontSize: "13px",
            }}
          >
            <strong>[CONNECTED — NO OBSERVATIONS]</strong> Supabase query succeeded, but no shadow observations have been collected yet. Inspect a website in the Website Safety Inspector to record the first observation.
          </div>
        )}
      </div>

      {/* Observation Table */}
      <div className="soc-card" style={{ padding: "16px", overflowX: "auto" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px", flexWrap: "wrap", gap: "8px" }}>
          <h3 style={{ fontSize: "15px", fontWeight: 600, color: "#f8fafc", margin: 0 }}>
            Shadow Observation Log (Observed Prediction vs Reviewer-Confirmed Label)
          </h3>
          <div style={{ display: "flex", gap: "8px", alignItems: "center", fontSize: "12px", color: "#94a3b8", flexWrap: "wrap" }}>
            {!autoReviewRunning ? (
              <button
                type="button"
                onClick={async () => {
                  const targets = observations.filter(
                    (o) => !stats.reviewMap.has(o.observation_id) && !aiReviewsByObs[o.observation_id]
                  );
                  if (targets.length === 0) {
                    setAutoReviewProgress({ done: 0, total: 0 });
                    return;
                  }
                  autoReviewAbortRef.current = false;
                  setAutoReviewRunning(true);
                  setAutoReviewProgress({ done: 0, total: targets.length });
                  for (let i = 0; i < targets.length; i++) {
                    if (autoReviewAbortRef.current) break;
                    const obs = targets[i];
                    try {
                      const { data, error: fnErr } = await supabase.functions.invoke("generate-insights", {
                        body: {
                          action: "review_shadow_observation",
                          observation_id: obs.observation_id,
                        },
                      });
                      const parsed = data as ShadowAiReviewResultUi | null;
                      if (!fnErr && parsed?.ok) {
                        setAiReviewsByObs((prev) => ({ ...prev, [obs.observation_id]: parsed }));
                      } else if (fnErr) {
                        setAutoReviewProgress({ done: i + 1, total: targets.length, lastError: fnErr.message });
                        continue;
                      }
                    } catch (err) {
                      setAutoReviewProgress({
                        done: i + 1,
                        total: targets.length,
                        lastError: err instanceof Error ? err.message : String(err),
                      });
                      continue;
                    }
                    setAutoReviewProgress({ done: i + 1, total: targets.length });
                  }
                  setAutoReviewRunning(false);
                }}
                disabled={!isDbConnected || loadState === "loading" || observations.length === 0}
                style={{
                  padding: "4px 10px",
                  borderRadius: "4px",
                  border: "1px solid #9333ea",
                  background: "rgba(126, 34, 206, 0.28)",
                  color: "#f3e8ff",
                  cursor: !isDbConnected || observations.length === 0 ? "not-allowed" : "pointer",
                  fontSize: "12px",
                  fontWeight: 600,
                }}
              >
                Auto-Review Unreviewed (Gemini AI)
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  autoReviewAbortRef.current = true;
                }}
                style={{
                  padding: "4px 10px",
                  borderRadius: "4px",
                  border: "1px solid #ef4444",
                  background: "rgba(239, 68, 68, 0.2)",
                  color: "#fca5a5",
                  cursor: "pointer",
                  fontSize: "12px",
                  fontWeight: 600,
                }}
              >
                Stop Auto-Review
              </button>
            )}
            <button
              type="button"
              disabled={!isDbConnected || page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              style={{
                padding: "4px 10px",
                borderRadius: "4px",
                border: "1px solid #334155",
                background: "#1e293b",
                color: "#e2e8f0",
                cursor: !isDbConnected || page === 0 ? "not-allowed" : "pointer",
                opacity: !isDbConnected || page === 0 ? 0.5 : 1,
              }}
            >
              Prev
            </button>
            <span>Page {page + 1}</span>
            <button
              type="button"
              disabled={!isDbConnected || (page + 1) * SHADOW_PAGE_SIZE >= totalCount}
              onClick={() => setPage((p) => p + 1)}
              style={{
                padding: "4px 10px",
                borderRadius: "4px",
                border: "1px solid #334155",
                background: "#1e293b",
                color: "#e2e8f0",
                cursor: !isDbConnected || (page + 1) * SHADOW_PAGE_SIZE >= totalCount ? "not-allowed" : "pointer",
                opacity: !isDbConnected || (page + 1) * SHADOW_PAGE_SIZE >= totalCount ? 0.5 : 1,
              }}
            >
              Next
            </button>
          </div>
        </div>

        {autoReviewProgress && (
          <div style={{ marginBottom: "10px", padding: "8px 12px", borderRadius: "6px", background: "rgba(126, 34, 206, 0.14)", border: "1px solid rgba(168, 85, 247, 0.35)", fontSize: "12px", color: "#e9d5ff", display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" }}>
            <span>
              {autoReviewProgress.total === 0
                ? "All observations on this page already have a human or Gemini AI review."
                : autoReviewRunning
                  ? `Gemini Auto-Review running: ${autoReviewProgress.done} / ${autoReviewProgress.total} completed…`
                  : `Gemini Auto-Review finished: ${autoReviewProgress.done} / ${autoReviewProgress.total} processed.${autoReviewProgress.lastError ? ` (Last error: ${autoReviewProgress.lastError})` : ""}`}
            </span>
            {!autoReviewRunning && (
              <button type="button" onClick={() => setAutoReviewProgress(null)} style={{ background: "transparent", border: "none", color: "#e9d5ff", cursor: "pointer", fontSize: "12px" }}>
                ✕
              </button>
            )}
          </div>
        )}

        {loadState === "loading" ? (
          <p style={{ fontSize: "13px", color: "#94a3b8" }}>Loading shadow observations from Supabase…</p>
        ) : loadState === "empty" ? (
          <p style={{ fontSize: "13px", color: "#94a3b8" }}>
            No observations collected yet. Supabase query succeeded and returned 0 records.
          </p>
        ) : loadState !== "ready" ? (
          <p style={{ fontSize: "13px", color: "#fca5a5" }}>
            Data unavailable because database access failed ({dbState}). Use Retry above after resolving the connection or session issue.
          </p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12px", color: "#e2e8f0" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid #334155", textAlign: "left", color: "#94a3b8" }}>
                <th style={{ padding: "8px" }}>Domain / Privacy-Safe URL</th>
                <th style={{ padding: "8px" }}>Production Verdict</th>
                <th style={{ padding: "8px" }}>v1.1.0 (Observed)</th>
                <th style={{ padding: "8px" }}>v1.2.0 (Observed)</th>
                <th style={{ padding: "8px" }}>Disagreement / Completeness</th>
                <th style={{ padding: "8px" }}>Reviewer Label</th>
                <th style={{ padding: "8px" }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {observations.map((obs) => {
                const rev = stats.reviewMap.get(obs.observation_id);
                return (
                  <tr key={obs.observation_id} style={{ borderBottom: "1px solid #1e293b" }}>
                    <td style={{ padding: "8px", maxWidth: "240px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      <strong>{obs.registrable_domain}</strong>
                      <div style={{ fontSize: "11px", color: "#64748b" }}>{obs.privacy_safe_url}</div>
                    </td>
                    <td style={{ padding: "8px" }}>{obs.production_verdict} ({obs.production_score})</td>
                    <td style={{ padding: "8px" }}>{obs.website_v1_1_output?.predicted_label || obs.website_v1_1_output?.status}</td>
                    <td style={{ padding: "8px" }}>{obs.website_v1_2_output?.predicted_label || obs.website_v1_2_output?.status}</td>
                    <td style={{ padding: "8px" }}>
                      {obs.disagreement_category} · {obs.inspection_completeness}
                    </td>
                    <td style={{ padding: "8px" }}>
                      {rev ? rev.review_status : "unreviewed"}
                    </td>
                    <td style={{ padding: "8px", display: "flex", gap: "6px", flexWrap: "wrap" }}>
                      <button
                        type="button"
                        onClick={() => openObservationReview(obs.observation_id)}
                        style={{ padding: "4px 8px", borderRadius: "4px", border: "1px solid #334155", background: "#0f172a", color: "#38bdf8", cursor: "pointer", fontSize: "11px" }}
                      >
                        Review
                      </button>
                      <button
                        type="button"
                        onClick={() => openObservationReview(obs.observation_id)}
                        style={{ padding: "4px 8px", borderRadius: "4px", border: "1px solid #7e22ce", background: "rgba(107, 33, 168, 0.25)", color: "#e9d5ff", cursor: "pointer", fontSize: "11px", whiteSpace: "nowrap" }}
                      >
                        Review with Gemini AI
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}

        {selectedObsId && (() => {
          const selectedObs = observations.find((o) => o.observation_id === selectedObsId);
          return (
            <div ref={reviewPanelRef} style={{ marginTop: "16px", display: "flex", flexDirection: "column", gap: "12px" }}>
              {selectedObs && (
                <ShadowAiReviewPanel
                  observation={selectedObs}
                  existingHumanReview={stats.reviewMap.get(selectedObsId)}
                  savedAiReview={aiReviewsByObs[selectedObsId] || null}
                  onUseAsReference={(draftNote) =>
                    setEvidenceNotes((prev) => (prev.trim() ? `${prev}\n${draftNote}` : draftNote))
                  }
                  onReviewSaved={(res) =>
                    setAiReviewsByObs((prev) => ({ ...prev, [selectedObsId]: res }))
                  }
                />
              )}
              <form onSubmit={handleReviewSubmit} style={{ padding: "14px", borderRadius: "8px", border: "1px solid #334155", background: "#0f172a", display: "flex", flexDirection: "column", gap: "10px" }}>
            <div style={{ fontSize: "13px", fontWeight: 600, color: "#f8fafc" }}>
              Independent Analyst Verification for {selectedObsId}
            </div>
            <div style={{ fontSize: "11.5px", color: "#94a3b8" }}>
              Reviewer Identity: <code>{userId || "Sign in required"}</code> · Production verdict &amp; model predictions never establish ground truth automatically.
            </div>
            <select
              value={reviewStatus}
              onChange={(e) => setReviewStatus(e.target.value as ShadowReviewRow["review_status"] | "needs_more_evidence")}
              style={{ padding: "8px", borderRadius: "6px", background: "#1e293b", color: "#f8fafc", border: "1px solid #334155" }}
            >
              <option value="confirmed_legitimate">Confirmed legitimate (confirmed_legitimate)</option>
              <option value="confirmed_malicious">Confirmed malicious (confirmed_malicious)</option>
              <option value="inconclusive">Inconclusive (inconclusive)</option>
              <option value="needs_more_evidence">Needs more evidence (needs_more_evidence)</option>
              <option value="suspicious_unconfirmed">Suspicious but unconfirmed</option>
              <option value="duplicate_case">Duplicate case</option>
            </select>
            <select
              value={reviewProvenance}
              onChange={(e) => setReviewProvenance(e.target.value)}
              style={{ padding: "8px", borderRadius: "6px", background: "#1e293b", color: "#f8fafc", border: "1px solid #334155" }}
            >
              <option value="analyst_manual_review">Evidence Source: Analyst Manual Inspection</option>
              <option value="whois_dns_verification">Evidence Source: WHOIS / DNS / TLS Registry</option>
              <option value="official_brand_registry">Evidence Source: Official Brand Domain Registry</option>
              <option value="sandbox_detonation">Evidence Source: Isolated Sandbox / Detonation</option>
              <option value="threat_intel_feed">Evidence Source: Independent Threat Intel Feed</option>
            </select>
            <textarea
              placeholder="Document independent evidence notes (minimum 10 characters required)..."
              value={evidenceNotes}
              onChange={(e) => setEvidenceNotes(e.target.value)}
              rows={3}
              style={{ padding: "8px", borderRadius: "6px", background: "#1e293b", color: "#f8fafc", border: "1px solid #334155" }}
            />
            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap", fontSize: "12px", color: "#cbd5e1" }}>
              <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={secondReviewerConfirmed}
                  onChange={(e) => setSecondReviewerConfirmed(e.target.checked)}
                />
                Optional second-reviewer confirmation
              </label>
              {secondReviewerConfirmed && (
                <input
                  type="text"
                  placeholder="Second reviewer ID / handle"
                  value={secondReviewerId}
                  onChange={(e) => setSecondReviewerId(e.target.value)}
                  style={{ padding: "5px 8px", borderRadius: "4px", background: "#1e293b", color: "#f8fafc", border: "1px solid #334155", fontSize: "12px" }}
                />
              )}
            </div>
            <div style={{ display: "flex", gap: "8px" }}>
              <button type="submit" disabled={savingReview || !userId || evidenceNotes.trim().length < 10} style={{ padding: "8px 14px", borderRadius: "6px", background: "#0284c7", color: "#fff", border: "none", cursor: "pointer" }}>
                {savingReview ? "Saving..." : "Save Independent Review"}
              </button>
              <button type="button" onClick={() => setSelectedObsId(null)} style={{ padding: "8px 14px", borderRadius: "6px", background: "#1e293b", color: "#cbd5e1", border: "1px solid #334155", cursor: "pointer" }}>
                Cancel
              </button>
            </div>
          </form>
            </div>
          );
        })()}
      </div>
    </div>
  );
};
