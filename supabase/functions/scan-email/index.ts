// Supabase Edge Function: scan-email
// Hybrid email security analysis: phishing heuristics, impersonation detection, AI explanation

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { corsHeaders, handleCors } from "../_shared/cors.ts";
import { EmailTemplates } from "../_shared/emailTemplates.ts";
import { sendTransactionalEmail } from "../_shared/emailSender.ts";
import { getAuthenticatedUser } from "../_shared/authHelper.ts";
import {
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

serve(async (req) => {
  const corsRes = handleCors(req);
  if (corsRes) return corsRes;

  try {
    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);
    const authUser = await getAuthenticatedUser(req, supabase);

    const {
      connectedAccountId,
      providerMessageId,
      sender,
      subject,
      bodyText = "",
      allowAi = true
    } = await req.json();

    if (!sender || !subject) {
      return new Response(JSON.stringify({ error: "Missing sender or subject" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 1. Run Deterministic Email Intelligence
    const { indicators, senderAnalysis } = analyzeTextAndEmailIntelligence(bodyText, sender, subject);
    const { score: ruleScore } = calculateDeterministicScore(indicators);

    // 2. Invoke Gemini AI Analysis (if permitted)
    let aiResponse: GeminiAnalysisResponse | null = null;
    if (allowAi !== false) {
      aiResponse = await callGeminiAnalysis(bodyText, "email", { sender, subject });
      if (aiResponse && aiResponse.available && aiResponse.indicators.length > 0) {
        for (const aiInd of aiResponse.indicators) {
          if (!indicators.some((i) => i.indicator_type === aiInd.indicator_type)) {
            indicators.push(aiInd);
          }
        }
      }
    }

    // 3. Combine Hybrid Scoring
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

    // Minimized subject and fingerprint
    const subjectRedacted = subject.length > 80 ? subject.slice(0, 77) + "…" : subject;
    const msgId = providerMessageId || `manual_msg_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

    const enc = new TextEncoder();
    const fpDigest = await crypto.subtle.digest("SHA-256", enc.encode(`${sender}:${subject}:${msgId}`));
    const fingerprint = Array.from(new Uint8Array(fpDigest)).map((b) => b.toString(16).padStart(2, "0")).join("");

    let explanation = "";
    if (aiResponse && aiResponse.summary && aiResponse.available) {
      explanation = aiResponse.summary;
    } else if (indicators.length > 0) {
      explanation = `Flagged with ${indicators.length} threat indicators. Sender analysis: ${senderAnalysis?.is_spoofed ? "Spoofed sender address" : "Standard headers"}.`;
    } else {
      explanation = "Standard email: no deceptive impersonation or phishing patterns identified.";
    }

    const recommendations = finalScore >= 40 ? [
      "Do not click any links or download attached files.",
      "Do not reply with passwords, OTPs, or financial information.",
      "Verify the sender's authentic domain directly via official channels."
    ] : [
      "Exercise standard caution before opening external attachments."
    ];

    let scanRecord = null;
    const effectiveUserId = authUser?.id || null;

    // Save scan result only if authenticated (prevents FK violation with auth.users)
    if (effectiveUserId) {
      let validConnectedAccountId: string | null = null;
      if (connectedAccountId) {
        const { data: acct } = await supabase
          .from("connected_email_accounts")
          .select("id")
          .eq("id", connectedAccountId)
          .eq("user_id", effectiveUserId)
          .maybeSingle();
        if (acct?.id) validConnectedAccountId = acct.id;
      }

      const { data: savedRecord } = await supabase
        .from("email_scan_results")
        .upsert({
          user_id: effectiveUserId,
          connected_account_id: validConnectedAccountId,
          provider_message_id: msgId,
          normalized_message_fingerprint: fingerprint,
          sender_address: sender,
          subject_redacted: subjectRedacted,
          risk_score: finalScore,
          risk_level: dbRiskLevel,
          detection_method: method,
          indicators,
          explanation,
          recommended_actions: recommendations,
          scanned_at: new Date().toISOString()
        }, { onConflict: "user_id,provider_message_id" })
        .select()
        .single();

      scanRecord = savedRecord;

      // Trigger notification if high or critical risk and user is authenticated
      if (dbRiskLevel === "high" || dbRiskLevel === "critical") {
        const { data: prefs } = await supabase
          .from("notification_preferences")
          .select("recipient_email, recipient_verified, critical_risk_alerts, suspicious_email_alerts")
          .eq("user_id", effectiveUserId)
          .maybeSingle();

        const shouldSend = (dbRiskLevel === "critical" && prefs?.critical_risk_alerts) ||
                           (dbRiskLevel === "high" && prefs?.suspicious_email_alerts);

        if (shouldSend && prefs?.recipient_email && prefs?.recipient_verified) {
          const template = EmailTemplates.highRiskAlert({
            sender,
            subject: subjectRedacted,
            riskScore: finalScore,
            riskLevel: dbRiskLevel,
            explanation,
            indicators,
            recommendations,
            detectedAt: new Date().toUTCString()
          });

          await sendTransactionalEmail({
            userId: effectiveUserId,
            to: prefs.recipient_email,
            subject: template.subject,
            html: template.html,
            notificationType: `email_alert_${dbRiskLevel}`,
            deduplicationKey: `scan_alert_${fingerprint}_${dbRiskLevel}`,
            providerMessageId: msgId
          });
        }
      }
    }

    return new Response(JSON.stringify({
      success: true,
      scan: scanRecord || {
        provider_message_id: msgId,
        risk_score: finalScore,
        confidence,
        classification,
        risk_level: dbRiskLevel,
        detection_method: method,
        explanation,
        indicators,
        sender_analysis: senderAnalysis,
        recommended_actions: recommendations,
        limitations
      }
    }), {
      status: 200,
      headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: err instanceof Error ? err.message : "Email scan failed" }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  }
});
