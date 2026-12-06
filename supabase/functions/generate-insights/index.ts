// Supabase Edge Function: generate-insights
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { corsHeaders, handleCors } from "../_shared/cors.ts";
import { generateAiInsights, type AiInsightsRequest } from "../_shared/aiInsightsEngine.ts";
import { reviewShadowObservationWithGemini, type ShadowObservationInput } from "../_shared/shadowAiReviewer.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";

serve(async (req) => {
  const cors = handleCors(req);
  if (cors) return cors;

  try {
    const authHeader = req.headers.get("Authorization");
    if (!authHeader) {
      return new Response(JSON.stringify({ error_code: "AUTH_REQUIRED", error: "Missing authorization header" }), {
        status: 401,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);
    const token = authHeader.replace("Bearer ", "");
    const { data: { user }, error: authErr } = await supabase.auth.getUser(token);

    if (authErr || !user) {
      return new Response(JSON.stringify({ error_code: "AUTH_REQUIRED", error: "Invalid session token" }), {
        status: 401,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // Phase 7: On-demand Gemini AI Insights explanation mode (leaves weekly_summary GET/POST untouched)
    if (req.method === "POST") {
      let body: Record<string, unknown> | null = null;
      try {
        const rawText = await req.text();
        body = rawText ? JSON.parse(rawText) : null;
      } catch {
        return new Response(JSON.stringify({ error: "Invalid JSON request body" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }

      if (body && body.action === "explain_detection") {
        const aiResult = await generateAiInsights(body as unknown as AiInsightsRequest, user.id);
        const status =
          aiResult.error_code === "INVALID_REQUEST" || aiResult.error_code === "OVERSIZED_INPUT"
            ? 400
            : aiResult.error_code === "RATE_LIMITED"
            ? 429
            : 200;

        return new Response(JSON.stringify(aiResult), {
          status,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }

      if (body && body.action === "review_shadow_observation") {
        const obsInput = (body.observation || {}) as ShadowObservationInput;
        const obsId = typeof body.observation_id === "string" ? body.observation_id.trim() : obsInput.observation_id;
        if (!obsId) {
          return new Response(JSON.stringify({ error_code: "INVALID_REQUEST", error: "Missing observation_id" }), {
            status: 400,
            headers: { ...corsHeaders, "Content-Type": "application/json" }
          });
        }

        // Verify observation exists and belongs to the authenticated user
        const { data: dbObs, error: dbObsErr } = await supabase
          .from("shadow_observations")
          .select(
            "observation_id, user_id, privacy_safe_url, registrable_domain, production_verdict, production_score, deterministic_rule_ids, reputation_output, url_model_output, website_v1_1_output, website_v1_2_output, disagreement_category, inspection_completeness, page_extraction_status, html_dom_extraction_status, redirect_count, evidence_provenance"
          )
          .eq("observation_id", obsId)
          .maybeSingle();

        if (dbObsErr) {
          return new Response(JSON.stringify({ error_code: "INTERNAL_ERROR", error: "Failed to query shadow observation" }), {
            status: 500,
            headers: { ...corsHeaders, "Content-Type": "application/json" }
          });
        }
        if (!dbObs) {
          return new Response(JSON.stringify({ error_code: "OBSERVATION_NOT_FOUND", error: "Shadow observation not found" }), {
            status: 404,
            headers: { ...corsHeaders, "Content-Type": "application/json" }
          });
        }
        if (dbObs.user_id !== user.id) {
          return new Response(JSON.stringify({ error_code: "OBSERVATION_ACCESS_DENIED", error: "Unauthorized access to observation" }), {
            status: 403,
            headers: { ...corsHeaders, "Content-Type": "application/json" }
          });
        }

        const mergedObs: ShadowObservationInput = {
          ...dbObs,
          extracted_text_indicators: Array.isArray(obsInput.extracted_text_indicators)
            ? obsInput.extracted_text_indicators
            : undefined,
          html_dom_evidence: obsInput.html_dom_evidence,
        };

        const stageBOnly = Boolean(body.stage_b_only);
        const existingStageA = body.existing_stage_a && typeof body.existing_stage_a === "object"
          ? body.existing_stage_a
          : null;

        const aiReview = await reviewShadowObservationWithGemini(mergedObs, user.id, {
          stageBOnly,
          existingStageA,
        });

        // Store advisory review in shadow_ai_reviews only when Stage A succeeded (never touches shadow_review_labels)
        let dbSaved = false;
        let dbErrorCode: string | undefined;
        if (aiReview.stage_a_ok && aiReview.review?.independent_assessment) {
          const stageA = aiReview.review.independent_assessment;
          const stageB = aiReview.review.model_comparison;
          const { error: dbUpsertErr } = await supabase.from("shadow_ai_reviews").upsert(
            {
              observation_id: obsId,
              user_id: user.id,
              review_version: aiReview.review.review_version,
              gemini_model: aiReview.gemini_model,
              independent_category: stageA.category,
              comparison_outcome: stageB?.outcome || "UNCERTAIN",
              potential_error_type: stageB?.potential_error_type || "UNKNOWN",
              ai_certainty: stageA.certainty,
              evidence_summary: stageA.summary,
              comparison_explanation: stageB?.explanation || aiReview.error_message || "Stage B comparison incomplete.",
              supporting_evidence: stageA.supporting_evidence,
              contradicting_evidence: stageA.contradicting_evidence,
              missing_evidence: stageA.missing_evidence,
              limitations: stageA.limitations,
              possible_model_weaknesses: stageB?.possible_model_weaknesses || [],
              recommended_follow_up: stageB?.recommended_follow_up || [],
              reviewer_note: aiReview.review.reviewer_note,
              review_status: aiReview.ok ? "advisory_completed" : "fallback_used",
              reviewed_at: aiReview.reviewed_at,
            },
            { onConflict: "observation_id,user_id" }
          );
          if (dbUpsertErr) {
            dbErrorCode = "DATABASE_INSERT_FAILED";
          } else {
            dbSaved = true;
          }
        }

        console.info(
          JSON.stringify({
            event: "shadow_ai_review",
            observation_id: obsId,
            gemini_model: aiReview.gemini_model,
            review_status: aiReview.review_status,
            stage_a_ok: aiReview.stage_a_ok,
            stage_b_ok: aiReview.stage_b_ok,
            error_code: aiReview.error_code || null,
            db_saved: dbSaved,
            db_error_code: dbErrorCode || null,
            duration_ms: aiReview.diagnostics?.duration_ms ?? null,
          })
        );

        const status =
          aiReview.error_code === "INVALID_REQUEST" || aiReview.error_code === "OVERSIZED_INPUT"
            ? 400
            : aiReview.error_code === "RATE_LIMITED" || aiReview.error_code === "OBSERVATION_RATE_LIMITED"
            ? 429
            : 200;

        return new Response(
          JSON.stringify({
            ...aiReview,
            db_saved: dbSaved,
            ...(dbErrorCode ? { db_error_code: dbErrorCode } : {}),
          }),
          {
            status,
            headers: { ...corsHeaders, "Content-Type": "application/json" }
          }
        );
      }
    }

    // Retrieve user scans from past 30 days
    const thirtyDaysAgo = new Date();
    thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);

    const { data: scans, error: scansErr } = await supabase
      .from("scan_history")
      .select("id, scan_type, risk_score, risk_level, indicators, normalized_domain, created_at")
      .eq("user_id", user.id)
      .gte("created_at", thirtyDaysAgo.toISOString())
      .order("created_at", { ascending: false });

    if (scansErr) throw scansErr;

    const totalScans = scans?.length || 0;
    if (totalScans === 0) {
      return new Response(
        JSON.stringify({
          insights: [],
          metrics: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
          message: "No scans found in the reporting period. Scan URLs or messages to generate personalized insights."
        }),
        {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        }
      );
    }

    // Metrics aggregation
    const riskCounts = { low: 0, medium: 0, high: 0, critical: 0 };
    const categoryFrequency: Record<string, number> = {};
    const domainCounts: Record<string, number> = {};

    scans?.forEach((s) => {
      const lvl = (s.risk_level || "low").toLowerCase() as keyof typeof riskCounts;
      if (riskCounts[lvl] !== undefined) riskCounts[lvl]++;

      if (Array.isArray(s.indicators)) {
        s.indicators.forEach((ind: { indicator_type?: string }) => {
          if (ind.indicator_type) {
            categoryFrequency[ind.indicator_type] = (categoryFrequency[ind.indicator_type] || 0) + 1;
          }
        });
      }

      if (s.normalized_domain) {
        domainCounts[s.normalized_domain] = (domainCounts[s.normalized_domain] || 0) + 1;
      }
    });

    const topCategories = Object.entries(categoryFrequency)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3)
      .map(([cat, count]) => ({ category: cat, count }));

    // Generate evidence-based recommendations
    const recommendations: string[] = [];
    if (categoryFrequency["OTP_REQUEST"]) {
      recommendations.push("High frequency of OTP scams detected: never share verification codes with callers.");
    }
    if (categoryFrequency["BRAND_IMPERSONATION"]) {
      recommendations.push("Brand look-alike attacks observed: bookmark your primary banking and shopping sites.");
    }
    if (riskCounts.critical + riskCounts.high > 0) {
      recommendations.push(`You encountered ${riskCounts.critical + riskCounts.high} high/critical risk links. Enable browser warnings.`);
    }

    const title = `Security Summary: ${totalScans} Scans Audited`;
    const description = `In the last 30 days, ${riskCounts.critical} critical and ${riskCounts.high} high risk items were intercepted. Dominant vector: ${topCategories[0]?.category || "None"}.`;

    // Save insight record
    await supabase.from("ai_insights").insert({
      user_id: user.id,
      insight_type: "weekly_summary",
      title,
      description,
      supporting_metrics: {
        total_scans: totalScans,
        risk_breakdown: riskCounts,
        top_categories: topCategories
      },
      recommendations,
      period_start: thirtyDaysAgo.toISOString(),
      period_end: new Date().toISOString()
    });

    return new Response(
      JSON.stringify({
        summary: {
          title,
          description,
          metrics: {
            total: totalScans,
            ...riskCounts
          },
          top_categories: topCategories,
          recommendations
        }
      }),
      {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      }
    );
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Internal error";
    return new Response(JSON.stringify({ error: message }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  }
});
