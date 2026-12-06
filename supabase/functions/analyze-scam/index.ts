// Supabase Edge Function: analyze-scam
// Server-side hybrid scam analysis (Rules + Threat Intelligence + Gemini AI)

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { corsHeaders, handleCors } from "../_shared/cors.ts";
import {
  analyzeUrlIntelligence,
  analyzeTextAndEmailIntelligence,
  calculateDeterministicScore,
  combineHybridScore,
  classifyRisk,
  type DetectionIndicator,
  type RiskClassification
} from "../_shared/detectionEngine.ts";
import { callGeminiAnalysis, type GeminiAnalysisResponse } from "../_shared/geminiClient.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
const AI_MODEL = Deno.env.get("AI_MODEL") || "gemini-1.5-flash";

serve(async (req) => {
  const cors = handleCors(req);
  if (cors) return cors;

  try {
    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);
    const authHeader = req.headers.get("Authorization");
    let userId: string | null = null;

    if (authHeader) {
      const token = authHeader.replace("Bearer ", "");
      const { data: { user } } = await supabase.auth.getUser(token);
      if (user) userId = user.id;
    }

    const body = await req.json();
    const scanType = body.scan_type || "url";
    const content = (body.content || "").trim();
    const allowAi = body.allow_ai !== false;

    if (!content) {
      return new Response(JSON.stringify({ error: "Submitted content cannot be empty" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 1. Run Deterministic Analysis
    let indicators: DetectionIndicator[] = [];
    let normalizedDomain: string | undefined;
    let senderAnalysis: any = undefined;

    if (scanType === "url" || /(https?:\/\/[^\s]+)/i.test(content)) {
      const urlResult = analyzeUrlIntelligence(content);
      indicators.push(...urlResult.indicators);
      normalizedDomain = urlResult.normalizedDomain;
    }

    if (scanType === "text" || scanType === "email" || scanType === "message") {
      const textResult = analyzeTextAndEmailIntelligence(content);
      indicators.push(...textResult.indicators);
      senderAnalysis = textResult.senderAnalysis;
    }

    // 2. Query Known Threat Intelligence
    if (normalizedDomain) {
      const { data: threatData } = await supabase
        .from("threat_intelligence")
        .select("*")
        .eq("indicator_value", normalizedDomain)
        .maybeSingle();

      if (threatData) {
        indicators.unshift({
          indicator_type: "KNOWN_THREAT_INTEL",
          description: `Domain matched verified malicious threat database: ${threatData.source}`,
          severity: "critical",
          confidence: 1.0,
          evidence: threatData.metadata
        });
      }
    }

    const { score: ruleScore, confidence: ruleConf } = calculateDeterministicScore(indicators);

    // 3. AI Analysis (Gemini)
    let aiResponse: GeminiAnalysisResponse | null = null;
    if (allowAi) {
      aiResponse = await callGeminiAnalysis(content, scanType as any);
      if (aiResponse && aiResponse.available && aiResponse.indicators.length > 0) {
        // Merge AI indicators (avoiding duplicates)
        for (const aiInd of aiResponse.indicators) {
          if (!indicators.some((i) => i.indicator_type === aiInd.indicator_type)) {
            indicators.push(aiInd);
          }
        }
      }
    }

    // 4. Combine Hybrid Scoring with Strict Floor Enforcement
    const { finalScore, confidence, classification, method, limitations } = combineHybridScore(
      ruleScore,
      indicators,
      aiResponse
    );

    // Map classification to DB enum ('low', 'medium', 'high', 'critical')
    let dbRiskLevel: "low" | "medium" | "high" | "critical" = "low";
    if (classification === "critical") dbRiskLevel = "critical";
    else if (classification === "high") dbRiskLevel = "high";
    else if (classification === "suspicious") dbRiskLevel = "medium";
    else dbRiskLevel = "low";

    // Recommendations
    const recommendedActions: string[] = [];
    if (indicators.some((i) => i.indicator_type.includes("OTP") || i.indicator_type.includes("CREDENTIAL"))) {
      recommendedActions.push("Never disclose your OTP, PIN, or login password to anyone.");
    }
    if (indicators.some((i) => i.indicator_type.includes("URL") || i.indicator_type.includes("BRAND"))) {
      recommendedActions.push("Do not click links or enter credentials on unverified look-alike pages.");
    }
    if (indicators.some((i) => i.indicator_type.includes("URGENCY") || i.indicator_type.includes("EXTORTION"))) {
      recommendedActions.push("Urgent threats and arrests are pressure tactics. Verify through official customer care or police stations.");
    }
    if (indicators.some((i) => i.indicator_type.includes("REVERSE_COLLECT") || i.indicator_type.includes("JOB_TASK"))) {
      recommendedActions.push("Do not enter your UPI PIN. UPI PIN is only needed to send money, never to receive refunds or earnings.");
    }
    if (aiResponse?.recommended_actions && aiResponse.recommended_actions.length > 0) {
      for (const a of aiResponse.recommended_actions) {
        if (!recommendedActions.includes(a)) recommendedActions.push(a);
      }
    }
    if (recommendedActions.length === 0) {
      recommendedActions.push("No immediate scam signals found. Always inspect website SSL certificates and sender addresses.");
    }

    // Summary / Explanation
    let explanation = "";
    if (aiResponse && aiResponse.summary && aiResponse.available) {
      explanation = aiResponse.summary;
    } else if (indicators.length > 0) {
      explanation = `Flagged by ScamShield deterministic rules with ${indicators.length} suspicious threat indicator(s).`;
    } else {
      explanation = "No indicators of scam, phishing, or identity theft detected. Exercise standard security vigilance.";
    }

    // 5. Check user preferences & persist scan
    let scanId: string | null = null;
    let shouldSave = Boolean(userId);

    if (userId) {
      const { data: pref } = await supabase
        .from("user_preferences")
        .select("save_scan_history")
        .eq("user_id", userId)
        .maybeSingle();

      if (pref && pref.save_scan_history === false) {
        shouldSave = false;
      }
    }

    if (shouldSave && userId) {
      const { data: savedScan, error: scanErr } = await supabase
        .from("scan_history")
        .insert({
          user_id: userId,
          scan_type: scanType,
          submitted_content: content.slice(0, 500),
          normalized_domain: normalizedDomain || null,
          risk_score: finalScore,
          risk_level: dbRiskLevel,
          detection_method: method,
          explanation: explanation,
          indicators: indicators,
          recommended_actions: recommendedActions,
          model_version: aiResponse?.available ? AI_MODEL : "rules-v2"
        })
        .select("id")
        .single();

      if (!scanErr && savedScan) {
        scanId = savedScan.id;

        if (indicators.length > 0) {
          const indicatorRows = indicators.map((ind) => ({
            scan_id: scanId,
            indicator_type: ind.indicator_type,
            description: ind.description,
            severity: ind.severity,
            evidence: ind.evidence || {}
          }));
          await supabase.from("scam_indicators").insert(indicatorRows);
        }
      }
    }

    return new Response(
      JSON.stringify({
        scan_id: scanId,
        risk_score: finalScore,
        confidence,
        classification,
        risk_level: dbRiskLevel, // backward compatibility
        detection_method: method,
        summary: explanation,
        explanation,
        indicators,
        threat_types: aiResponse?.threat_types || (indicators.length > 0 ? indicators.map((i) => i.indicator_type) : []),
        suspicious_urls: aiResponse?.suspicious_urls || [],
        sender_analysis: senderAnalysis || aiResponse?.sender_analysis,
        recommended_actions: recommendedActions,
        limitations,
        status: "completed"
      }),
      {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      }
    );
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Internal server error";
    return new Response(JSON.stringify({ error: message }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  }
});
