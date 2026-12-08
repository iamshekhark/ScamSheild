// Supabase Edge Function: request-email-verification
// Issues cryptographically secure, salted 6-digit OTP with 5-minute expiry and 60s cooldown

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { corsHeaders, handleCors } from "../_shared/cors.ts";
import { generateSecureOtp, generateSalt, hashOtp, OTP_EXPIRY_MS, OTP_COOLDOWN_MS } from "../_shared/otpService.ts";
import { EmailTemplates } from "../_shared/emailTemplates.ts";
import { sendTransactionalEmail } from "../_shared/emailSender.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";

serve(async (req) => {
  const corsRes = handleCors(req);
  if (corsRes) return corsRes;

  try {
    const { email, purpose = "registration", userId: bodyUserId } = await req.json();
    const cleanEmail = (email || "").toLowerCase().trim();

    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return new Response(JSON.stringify({
        success: false,
        error_code: "INVALID_EMAIL",
        error: "Please enter a valid email address."
      }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);
    let authenticatedUserId: string | null = bodyUserId || null;

    if (purpose === "recipient_verification") {
      const authHeader = req.headers.get("Authorization") || "";
      if (!authHeader.startsWith("Bearer ")) {
        return new Response(JSON.stringify({
          success: false,
          error_code: "AUTHENTICATION_REQUIRED",
          error: "Authentication required to verify an alert recipient email."
        }), {
          status: 401,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
      const token = authHeader.slice(7).trim();
      const { data: authData, error: authErr } = await supabase.auth.getUser(token);
      if (authErr || !authData?.user) {
        return new Response(JSON.stringify({
          success: false,
          error_code: "AUTHENTICATION_REQUIRED",
          error: "Invalid or expired session. Please sign in again."
        }), {
          status: 401,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
      if (bodyUserId && bodyUserId !== authData.user.id) {
        return new Response(JSON.stringify({
          success: false,
          error_code: "FORBIDDEN",
          error: "Cannot request verification for another user."
        }), {
          status: 403,
          headers: { ...corsHeaders, "Content-Type": "application/json" }
        });
      }
      authenticatedUserId = authData.user.id;
    }

    const now = new Date();

    // 0. Rate-limit: max 5 OTP requests per 15 minutes for this email & purpose
    const fifteenMinAgo = new Date(now.getTime() - 15 * 60 * 1000).toISOString();
    const { count: recentCount } = await supabase
      .from("email_verification_challenges")
      .select("id", { count: "exact", head: true })
      .eq("email_address", cleanEmail)
      .eq("purpose", purpose)
      .gte("created_at", fifteenMinAgo);

    if ((recentCount || 0) >= 5) {
      return new Response(JSON.stringify({
        success: false,
        error_code: "MAIL_RATE_LIMITED",
        error: "Too many verification code requests. Please wait 15 minutes before trying again."
      }), {
        status: 429,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 1. Check for active cooldown (prevent spamming requests)
    const { data: recentChallenge } = await supabase
      .from("email_verification_challenges")
      .select("id, resend_after, created_at")
      .eq("email_address", cleanEmail)
      .eq("purpose", purpose)
      .is("consumed_at", null)
      .gt("resend_after", now.toISOString())
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    if (recentChallenge) {
      const waitSeconds = Math.max(1, Math.ceil((new Date(recentChallenge.resend_after).getTime() - now.getTime()) / 1000));
      return new Response(JSON.stringify({
        error: `Please wait ${waitSeconds} seconds before requesting a new verification code.`,
        retryAfter: waitSeconds
      }), {
        status: 429,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 2. Invalidate previous unconsumed challenges for this email and purpose
    await supabase
      .from("email_verification_challenges")
      .update({ consumed_at: now.toISOString() })
      .eq("email_address", cleanEmail)
      .eq("purpose", purpose)
      .is("consumed_at", null);

    // 3. Generate cryptographically secure OTP & Salt
    const code = generateSecureOtp();
    const salt = generateSalt();
    const codeHash = `${salt}:${await hashOtp(code, salt)}`;

    const expiresAt = new Date(now.getTime() + OTP_EXPIRY_MS);
    const resendAfter = new Date(now.getTime() + OTP_COOLDOWN_MS);

    // 4. Store challenge in database
    const { data: insertedChallenge, error: insertErr } = await supabase
      .from("email_verification_challenges")
      .insert({
        user_id: authenticatedUserId,
        email_address: cleanEmail,
        purpose,
        code_hash: codeHash,
        expires_at: expiresAt.toISOString(),
        resend_after: resendAfter.toISOString(),
        attempt_count: 0,
        max_attempts: 5
      })
      .select("id")
      .single();

    if (insertErr) {
      return new Response(JSON.stringify({
        success: false,
        provider_accepted: false,
        error_code: "OTP_DATABASE_ERROR",
        error: "Failed to persist verification challenge. Please try again."
      }), {
        status: 500,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 5. Render email template & dispatch via transactional sender
    const template = EmailTemplates.verificationCode(code, purpose, 5);
    const sendResult = await sendTransactionalEmail({
      userId: authenticatedUserId || "guest_verify",
      to: cleanEmail,
      subject: template.subject,
      html: template.html,
      notificationType: "verification_code",
      deduplicationKey: `verify_${cleanEmail}_${now.getTime()}`
    });

    if (!sendResult.success) {
      const errorCode = sendResult.errorCode || "INTERNAL_ERROR";
      console.warn(`[request-email-verification] Mail dispatch failed (${errorCode})`);

      // Fail-closed invariant: delete the undelivered challenge so it cannot be used or burn rate limit
      if (insertedChallenge?.id) {
        await supabase
          .from("email_verification_challenges")
          .delete()
          .eq("id", insertedChallenge.id);
      }

      const messageByCode: Record<string, { status: number; message: string }> = {
        MAIL_CONFIGURATION_MISSING: {
          status: 503,
          message: "Transactional email delivery is not configured on the server (set RESEND_API_KEY + FROM_EMAIL, or MAIL_SERVICE_URL + MAIL_SERVICE_API_KEY in Supabase secrets)."
        },
        MAIL_AUTHENTICATION_FAILED: {
          status: 502,
          message: "Email provider credentials were rejected. Contact the administrator."
        },
        MAIL_SENDER_NOT_VERIFIED: {
          status: 502,
          message: "The sender domain or email address is not verified with the email provider."
        },
        MAIL_PROVIDER_REJECTED: {
          status: 502,
          message: "Email sender identity or recipient address was rejected by the mail provider."
        },
        MAIL_PROVIDER_TIMEOUT: {
          status: 504,
          message: "Email provider timed out while dispatching the verification code. Please retry."
        },
        MAIL_REQUEST_TIMEOUT: {
          status: 504,
          message: "Email provider timed out while dispatching the verification code. Please retry."
        },
        MAIL_INVALID_RECIPIENT: {
          status: 400,
          message: "Recipient email address is invalid."
        },
        MAIL_PROVIDER_UNAVAILABLE: {
          status: 502,
          message: "Email provider is temporarily unavailable. Please try again shortly."
        },
        MAIL_RATE_LIMITED: {
          status: 429,
          message: "Email provider rate limit reached. Please wait briefly before retrying."
        },
        MAIL_DELIVERY_UNKNOWN: {
          status: 502,
          message: "Failed to dispatch verification email. Please try again shortly."
        },
        INTERNAL_ERROR: {
          status: 502,
          message: "Failed to dispatch verification email. Please try again shortly."
        }
      };

      const mapped = messageByCode[errorCode] || messageByCode.INTERNAL_ERROR;

      return new Response(JSON.stringify({
        success: false,
        provider_accepted: false,
        error_code: errorCode,
        error: mapped.message
      }), {
        status: mapped.status,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });
    }

    // 6. Generic response: distinguish provider acceptance from confirmed inbox delivery
    return new Response(JSON.stringify({
      success: true,
      provider_accepted: true,
      message: "Verification email accepted for delivery by the mail provider. Check your inbox (and spam folder).",
      resendAfterSeconds: 60,
      expiresInMinutes: 5
    }), {
      status: 200,
      headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: err instanceof Error ? err.message : "Verification request failed" }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" }
    });
  }
});
