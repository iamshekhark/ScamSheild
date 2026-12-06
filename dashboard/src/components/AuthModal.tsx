import React, { useState, useEffect, useRef } from "react";
import { supabase, localMockClient, isLiveSupabaseConfigured, withTimeout, AUTH_TIMEOUT_MS } from "../lib/supabase";

export type AuthModalMode = "signin" | "register" | "otp_verify" | "forgot" | "recovery_otp" | "reset";
export type SignInMethod = "password" | "code";

interface AuthModalProps {
  open: boolean;
  initialMode?: AuthModalMode;
  onClose: () => void;
  onAuthenticated: (user: { id: string; email?: string }, isLocal: boolean) => void;
}

export function maskAuthEmail(email: string): string {
  const [local, domain] = String(email || "").trim().split("@");
  if (!local || !domain) return email;
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}${"*".repeat(Math.max(2, local.length - visible.length))}@${domain}`;
}

export const AuthModal: React.FC<AuthModalProps> = ({
  open,
  initialMode = "signin",
  onClose,
  onAuthenticated,
}) => {
  const [mode, setMode] = useState<AuthModalMode>(initialMode);
  const [signInMethod, setSignInMethod] = useState<SignInMethod>("password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [otpCode, setOtpCode] = useState("");
  const [otpCooldown, setOtpCooldown] = useState(0);

  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [resetDone, setResetDone] = useState(false);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const submittingRef = useRef(false);

  useEffect(() => {
    setMode(initialMode);
    setError("");
    setSuccess("");
    setResetDone(false);
  }, [initialMode, open]);

  useEffect(() => {
    if (otpCooldown <= 0) return;
    const t = setTimeout(() => setOtpCooldown((c) => Math.max(0, c - 1)), 1000);
    return () => clearTimeout(t);
  }, [otpCooldown]);

  useEffect(() => {
    if (mode === "otp_verify" || mode === "recovery_otp") {
      setTimeout(() => document.getElementById("auth-otp-input")?.focus(), 50);
    }
  }, [mode]);

  if (!open) return null;

  const client = isLiveSupabaseConfigured ? supabase : localMockClient;

  const handlePasswordOrRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    submittingRef.current = true;
    setError("");
    setSuccess("");
    setLoading(true);
    try {
      const cleanEmail = email.trim().toLowerCase();
      if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
        throw new Error("Please enter a valid email address.");
      }
      if (!password || password.length < 6) {
        throw new Error("Password must be at least 6 characters.");
      }

      const res = mode === "register"
        ? await withTimeout<any>(client.auth.signUp({ email: cleanEmail, password }), AUTH_TIMEOUT_MS, "Registration timed out.")
        : await withTimeout<any>(client.auth.signInWithPassword({ email: cleanEmail, password }), AUTH_TIMEOUT_MS, "Sign in timed out.");

      if (res?.error) throw res.error;

      if (mode === "register" && !res?.data?.session) {
        setSuccess("Account created! Please check your email to confirm your account before signing in.");
        setMode("signin");
        setPassword("");
      } else if (res?.data?.user) {
        onAuthenticated(res.data.user, !isLiveSupabaseConfigured);
        onClose();
        setPassword("");
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  const handleSendSignInCode = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (submittingRef.current || otpCooldown > 0) return;
    submittingRef.current = true;
    setError("");
    setSuccess("");
    setLoading(true);
    try {
      const cleanEmail = email.trim().toLowerCase();
      if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
        throw new Error("Please enter a valid email address.");
      }

      const res = await withTimeout<any>(
        client.auth.signInWithOtp({
          email: cleanEmail,
          options: { shouldCreateUser: false },
        }),
        AUTH_TIMEOUT_MS,
        "Sending sign-in code timed out. Please retry.",
      );

      if (res?.error) {
        const msg = String(res.error.message || "");
        if (/rate limit|too many|429/i.test(msg)) {
          throw new Error("Too many sign-in code requests. Please wait a moment before trying again.");
        }
        // Non-enumerating: if user does not exist ("Signups not allowed for otp"), do not reveal account existence
        if (!/signup|not allowed|not found|user/i.test(msg)) {
          throw res.error;
        }
      }

      setOtpCode("");
      setOtpCooldown(60);
      setMode("otp_verify");
      setSuccess(`If an account exists for ${maskAuthEmail(cleanEmail)}, a sign-in code has been sent.`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to send sign-in code.");
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  const handleOtpInputChange = (raw: string) => {
    setOtpCode(raw.replace(/\D/g, "").slice(0, 8));
  };

  const handleOtpPaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData?.getData("text") || "";
    const digits = pasted.replace(/\D/g, "").slice(0, 8);
    if (digits) {
      e.preventDefault();
      setOtpCode(digits);
    }
  };

  const handleVerifySignInCode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    submittingRef.current = true;
    setError("");
    setSuccess("");
    setLoading(true);
    try {
      const cleanEmail = email.trim().toLowerCase();
      const token = otpCode.trim();
      if (!/^\d{6,8}$/.test(token)) {
        throw new Error("Please enter the 6 to 8 digit verification code from your email.");
      }

      const res = await withTimeout<any>(
        client.auth.verifyOtp({ email: cleanEmail, token, type: "email" }),
        AUTH_TIMEOUT_MS,
        "Verification timed out. Please retry.",
      );
      if (res?.error) {
        const msg = String(res.error.message || "");
        if (/expired|invalid|token/i.test(msg)) {
          throw new Error("That sign-in code is invalid, expired, or already used. Please request a new code.");
        }
        throw res.error;
      }
      if (!res?.data?.user || !res?.data?.session) {
        throw new Error("Unable to verify sign-in code. Please request a new code.");
      }

      onAuthenticated(res.data.user, !isLiveSupabaseConfigured);
      setOtpCode("");
      onClose();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Invalid or expired sign-in code.");
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  const handleForgotSubmit = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (submittingRef.current || otpCooldown > 0) return;
    submittingRef.current = true;
    setError("");
    setSuccess("");
    setLoading(true);
    try {
      const cleanEmail = email.trim().toLowerCase();
      if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
        throw new Error("Please enter a valid email address.");
      }
      const res = await withTimeout<any>(
        client.auth.resetPasswordForEmail(cleanEmail),
        AUTH_TIMEOUT_MS,
        "Password recovery request timed out.",
      );
      if (res?.error) {
        const msg = String(res.error.message || "");
        if (/rate limit|too many|429/i.test(msg)) {
          throw new Error("Too many recovery requests. Please wait before trying again.");
        }
        if (!/not found|user/i.test(msg)) {
          throw res.error;
        }
      }
      setOtpCode("");
      setOtpCooldown(60);
      setMode("recovery_otp");
      setSuccess(`If an account exists for ${maskAuthEmail(cleanEmail)}, a password recovery code has been sent.`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to send password recovery code.");
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  const handleVerifyRecoveryCode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    submittingRef.current = true;
    setError("");
    setSuccess("");
    setLoading(true);
    try {
      const cleanEmail = email.trim().toLowerCase();
      const token = otpCode.trim();
      if (!/^\d{6,8}$/.test(token)) {
        throw new Error("Please enter the 6 to 8 digit recovery code from your email.");
      }

      const res = await withTimeout<any>(
        client.auth.verifyOtp({ email: cleanEmail, token, type: "recovery" }),
        AUTH_TIMEOUT_MS,
        "Recovery code verification timed out. Please retry.",
      );
      if (res?.error || !res?.data?.session) {
        throw new Error("That recovery code is invalid, expired, or already used. Please request a new code.");
      }

      setOtpCode("");
      setNewPassword("");
      setConfirmPassword("");
      setResetDone(false);
      setMode("reset");
      setSuccess("Recovery code verified. Enter your new password below.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Invalid or expired recovery code.");
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  const handleResetPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    submittingRef.current = true;
    setError("");
    setSuccess("");
    setLoading(true);
    try {
      if (!newPassword || newPassword.length < 8) {
        throw new Error("New password must be at least 8 characters.");
      }
      if (newPassword !== confirmPassword) {
        throw new Error("Passwords do not match.");
      }
      const res = await withTimeout<any>(
        client.auth.updateUser({ password: newPassword }),
        AUTH_TIMEOUT_MS,
        "Password update timed out.",
      );
      if (res?.error) throw res.error;

      setResetDone(true);
      setNewPassword("");
      setConfirmPassword("");
      setSuccess("Your password has been updated securely.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to update password. Your recovery session may have expired.");
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  const switchMethod = (next: SignInMethod) => {
    setSignInMethod(next);
    setError("");
    setSuccess("");
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-content"
        onClick={(e) => e.stopPropagation()}
        style={{ maxWidth: 420, width: "100%", padding: "26px 24px" }}
      >
        {/* Brand Header */}
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 18 }}>
          <span style={{ fontSize: 24 }}>🛡️</span>
          <div>
            <div style={{ fontSize: 16, fontWeight: 800, color: "#f8fafc", lineHeight: 1.2 }}>ScamShield</div>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>Cyber Threat Defense Console</div>
          </div>
        </div>

        {/* Headings */}
        {mode === "signin" && (
          <>
            <h2 style={{ fontSize: 20, fontWeight: 800, color: "#f8fafc", margin: "0 0 6px" }}>Sign in to your account</h2>
            <p style={{ fontSize: 13, color: "var(--text-muted)", margin: "0 0 16px" }}>
              Choose password sign-in or a one-time code sent to your email.
            </p>
            <div
              role="tablist"
              aria-label="Sign-in method"
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: 6,
                padding: 4,
                borderRadius: 8,
                background: "rgba(15, 23, 42, 0.8)",
                border: "1px solid var(--border-subtle)",
                marginBottom: 16,
              }}
            >
              <button
                type="button"
                role="tab"
                aria-selected={signInMethod === "password"}
                onClick={() => switchMethod("password")}
                style={{
                  padding: "7px 10px",
                  borderRadius: 6,
                  border: "none",
                  fontSize: 12.5,
                  fontWeight: 700,
                  cursor: "pointer",
                  background: signInMethod === "password" ? "var(--accent-cyan)" : "transparent",
                  color: signInMethod === "password" ? "#060913" : "#cbd5e1",
                }}
              >
                Sign in with Password
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={signInMethod === "code"}
                onClick={() => switchMethod("code")}
                style={{
                  padding: "7px 10px",
                  borderRadius: 6,
                  border: "none",
                  fontSize: 12.5,
                  fontWeight: 700,
                  cursor: "pointer",
                  background: signInMethod === "code" ? "var(--accent-cyan)" : "transparent",
                  color: signInMethod === "code" ? "#060913" : "#cbd5e1",
                }}
              >
                Sign in with Code
              </button>
            </div>
          </>
        )}

        {mode === "register" && (
          <>
            <h2 style={{ fontSize: 20, fontWeight: 800, color: "#f8fafc", margin: "0 0 6px" }}>Create Security Account</h2>
            <p style={{ fontSize: 13, color: "var(--text-muted)", margin: "0 0 16px" }}>
              Register with your email and a strong password.
            </p>
          </>
        )}

        {mode === "otp_verify" && (
          <>
            <h2 style={{ fontSize: 20, fontWeight: 800, color: "#f8fafc", margin: "0 0 6px" }}>Check your email</h2>
            <p style={{ fontSize: 13, color: "var(--text-muted)", margin: "0 0 16px" }}>
              Enter the verification code sent to <strong style={{ color: "#f8fafc" }}>{maskAuthEmail(email)}</strong>.
            </p>
          </>
        )}

        {mode === "forgot" && (
          <>
            <h2 style={{ fontSize: 20, fontWeight: 800, color: "#f8fafc", margin: "0 0 6px" }}>Reset your password</h2>
            <p style={{ fontSize: 13, color: "var(--text-muted)", margin: "0 0 16px" }}>
              Enter your registered email to receive a password recovery code.
            </p>
          </>
        )}

        {mode === "recovery_otp" && (
          <>
            <h2 style={{ fontSize: 20, fontWeight: 800, color: "#f8fafc", margin: "0 0 6px" }}>Enter recovery code</h2>
            <p style={{ fontSize: 13, color: "var(--text-muted)", margin: "0 0 16px" }}>
              Enter the recovery code sent to <strong style={{ color: "#f8fafc" }}>{maskAuthEmail(email)}</strong>.
            </p>
          </>
        )}

        {mode === "reset" && (
          <>
            <h2 style={{ fontSize: 20, fontWeight: 800, color: "#f8fafc", margin: "0 0 6px" }}>Set a new password</h2>
            <p style={{ fontSize: 13, color: "var(--text-muted)", margin: "0 0 16px" }}>
              Choose a new password for your ScamShield account.
            </p>
          </>
        )}

        {error && (
          <div role="alert" style={{ padding: "10px 12px", background: "rgba(239, 68, 68, 0.14)", border: "1px solid #ef4444", borderRadius: 6, color: "#fca5a5", fontSize: 12.5, marginBottom: 14 }}>
            {error}
          </div>
        )}
        {success && (
          <div role="status" style={{ padding: "10px 12px", background: "rgba(16, 185, 129, 0.14)", border: "1px solid #10b981", borderRadius: 6, color: "#6ee7b7", fontSize: 12.5, marginBottom: 14 }}>
            {success}
          </div>
        )}

        {/* Views */}
        {mode === "signin" && signInMethod === "code" && (
          <form onSubmit={handleSendSignInCode}>
            <div style={{ marginBottom: 16 }}>
              <label htmlFor="auth-code-email" style={{ display: "block", fontSize: 12, fontWeight: 600, color: "#cbd5e1", marginBottom: 6 }}>
                Email Address
              </label>
              <input
                id="auth-code-email"
                type="email"
                required
                className="input-field"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@domain.com"
                disabled={loading}
              />
            </div>
            <button type="submit" className="btn btn-primary" style={{ width: "100%" }} disabled={loading || otpCooldown > 0}>
              {loading ? "Sending Code…" : otpCooldown > 0 ? `Wait (${otpCooldown}s)` : "Send Sign-in Code"}
            </button>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 14 }}>
              <button type="button" className="btn btn-ghost" style={{ fontSize: 12 }} onClick={() => setMode("register")}>
                Create account
              </button>
              <button type="button" className="btn btn-ghost" style={{ fontSize: 12 }} onClick={() => setMode("forgot")}>
                Forgot password?
              </button>
            </div>
          </form>
        )}

        {((mode === "signin" && signInMethod === "password") || mode === "register") && (
          <form onSubmit={handlePasswordOrRegisterSubmit}>
            <div style={{ marginBottom: 14 }}>
              <label htmlFor="auth-email-input" style={{ display: "block", fontSize: 12, fontWeight: 600, color: "#cbd5e1", marginBottom: 6 }}>
                Email Address
              </label>
              <input
                id="auth-email-input"
                type="email"
                required
                className="input-field"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@domain.com"
                disabled={loading}
              />
            </div>
            <div style={{ marginBottom: 14 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                <label htmlFor="auth-password-input" style={{ fontSize: 12, fontWeight: 600, color: "#cbd5e1" }}>
                  Password
                </label>
                {mode === "signin" && (
                  <button
                    type="button"
                    onClick={() => { setError(""); setSuccess(""); setMode("forgot"); }}
                    style={{ background: "none", border: "none", color: "var(--accent-cyan)", fontSize: 11.5, cursor: "pointer" }}
                  >
                    Forgot password?
                  </button>
                )}
              </div>
              <div style={{ position: "relative" }}>
                <input
                  id="auth-password-input"
                  type={showPassword ? "text" : "password"}
                  required
                  minLength={6}
                  className="input-field"
                  style={{ paddingRight: 60 }}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Minimum 6 characters"
                  disabled={loading}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  style={{ position: "absolute", right: 10, top: "50%", transform: "translateY(-50%)", background: "none", border: "none", color: "var(--text-muted)", fontSize: 11.5, cursor: "pointer" }}
                >
                  {showPassword ? "Hide" : "Show"}
                </button>
              </div>
            </div>
            <button type="submit" className="btn btn-primary" style={{ width: "100%" }} disabled={loading}>
              {loading ? "Signing in…" : mode === "signin" ? "Sign In" : "Create Account"}
            </button>
            <div style={{ textAlign: "center", marginTop: 14 }}>
              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: 12.5 }}
                onClick={() => { setError(""); setSuccess(""); setMode(mode === "signin" ? "register" : "signin"); }}
              >
                {mode === "signin" ? "Need an account? Register" : "Already have an account? Sign in"}
              </button>
            </div>
          </form>
        )}

        {mode === "otp_verify" && (
          <form onSubmit={handleVerifySignInCode}>
            <div style={{ marginBottom: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                <label htmlFor="auth-otp-input" style={{ fontSize: 12, fontWeight: 600, color: "#cbd5e1" }}>
                  One-Time Sign-in Code
                </label>
                <span style={{ fontSize: 11, color: "var(--text-muted)" }}>Paste or type 6–8 digits</span>
              </div>
              <input
                id="auth-otp-input"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
                aria-label="Sign-in verification code"
                maxLength={8}
                placeholder="12345678"
                value={otpCode}
                onChange={(e) => handleOtpInputChange(e.target.value)}
                onPaste={handleOtpPaste}
                style={{
                  width: "100%",
                  height: 54,
                  textAlign: "center",
                  fontSize: 24,
                  fontWeight: 800,
                  fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
                  fontVariantNumeric: "tabular-nums",
                  letterSpacing: "0.3em",
                  borderRadius: 10,
                  border: otpCode.length >= 6 ? "1.5px solid var(--accent-cyan)" : "1px solid var(--border-subtle)",
                  background: "rgba(15, 23, 42, 0.85)",
                  color: "#f8fafc",
                  outline: "none",
                  transition: "border-color 0.15s ease",
                }}
                disabled={loading}
              />
            </div>
            <p style={{ fontSize: 11.5, color: "var(--text-muted)", margin: "0 0 14px" }}>
              Single-use code. Expires according to your account OTP timeout (default 60 minutes).
            </p>
            <button type="submit" className="btn btn-primary" style={{ width: "100%", marginBottom: 10 }} disabled={loading}>
              {loading ? "Verifying…" : "Verify & Sign In"}
            </button>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <button
                type="button"
                className="btn btn-secondary"
                style={{ fontSize: 12, padding: "6px 10px" }}
                disabled={loading || otpCooldown > 0}
                onClick={() => handleSendSignInCode()}
              >
                {otpCooldown > 0 ? `Resend (${otpCooldown}s)` : "Resend Code"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: 12 }}
                onClick={() => { setError(""); setSuccess(""); setMode("signin"); setSignInMethod("code"); }}
              >
                Change email
              </button>
            </div>
          </form>
        )}

        {mode === "forgot" && (
          <form onSubmit={handleForgotSubmit}>
            <div style={{ marginBottom: 16 }}>
              <label htmlFor="auth-forgot-email" style={{ display: "block", fontSize: 12, fontWeight: 600, color: "#cbd5e1", marginBottom: 6 }}>
                Account Email Address
              </label>
              <input
                id="auth-forgot-email"
                type="email"
                required
                className="input-field"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@domain.com"
                disabled={loading}
              />
            </div>
            <button type="submit" className="btn btn-primary" style={{ width: "100%", marginBottom: 10 }} disabled={loading || otpCooldown > 0}>
              {loading ? "Sending Password Reset Code…" : otpCooldown > 0 ? `Wait (${otpCooldown}s)` : "Send Password Reset Code"}
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ width: "100%", fontSize: 12.5 }}
              onClick={() => { setError(""); setSuccess(""); setMode("signin"); }}
            >
              ← Back to Sign In
            </button>
          </form>
        )}

        {mode === "recovery_otp" && (
          <form onSubmit={handleVerifyRecoveryCode}>
            <div style={{ marginBottom: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                <label htmlFor="auth-otp-input" style={{ fontSize: 12, fontWeight: 600, color: "#cbd5e1" }}>
                  Password Recovery Code
                </label>
                <span style={{ fontSize: 11, color: "var(--text-muted)" }}>Paste or type 6–8 digits</span>
              </div>
              <input
                id="auth-otp-input"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
                aria-label="Password recovery code"
                maxLength={8}
                placeholder="12345678"
                value={otpCode}
                onChange={(e) => handleOtpInputChange(e.target.value)}
                onPaste={handleOtpPaste}
                style={{
                  width: "100%",
                  height: 54,
                  textAlign: "center",
                  fontSize: 24,
                  fontWeight: 800,
                  fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
                  fontVariantNumeric: "tabular-nums",
                  letterSpacing: "0.3em",
                  borderRadius: 10,
                  border: otpCode.length >= 6 ? "1.5px solid var(--accent-cyan)" : "1px solid var(--border-subtle)",
                  background: "rgba(15, 23, 42, 0.85)",
                  color: "#f8fafc",
                  outline: "none",
                  transition: "border-color 0.15s ease",
                }}
                disabled={loading}
              />
            </div>
            <p style={{ fontSize: 11.5, color: "var(--text-muted)", margin: "0 0 14px" }}>
              Single-use recovery code. No password changes occur until verified. Expires in 60 minutes.
            </p>
            <button type="submit" className="btn btn-primary" style={{ width: "100%", marginBottom: 10 }} disabled={loading}>
              {loading ? "Verifying Recovery Code…" : "Verify Recovery Code"}
            </button>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <button
                type="button"
                className="btn btn-secondary"
                style={{ fontSize: 12, padding: "6px 10px" }}
                disabled={loading || otpCooldown > 0}
                onClick={() => handleForgotSubmit()}
              >
                {otpCooldown > 0 ? `Resend (${otpCooldown}s)` : "Resend Code"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: 12 }}
                onClick={() => { setError(""); setSuccess(""); setMode("forgot"); }}
              >
                Change email
              </button>
            </div>
          </form>
        )}

        {mode === "reset" && (
          resetDone ? (
            <div>
              <button
                type="button"
                className="btn btn-primary"
                style={{ width: "100%" }}
                onClick={() => { setResetDone(false); setError(""); setSuccess(""); setMode("signin"); }}
              >
                Return to Sign In
              </button>
            </div>
          ) : (
            <form onSubmit={handleResetPasswordSubmit}>
              <div style={{ marginBottom: 14 }}>
                <label htmlFor="auth-new-pass" style={{ display: "block", fontSize: 12, fontWeight: 600, color: "#cbd5e1", marginBottom: 6 }}>
                  New Password
                </label>
                <div style={{ position: "relative" }}>
                  <input
                    id="auth-new-pass"
                    type={showNewPassword ? "text" : "password"}
                    required
                    minLength={8}
                    className="input-field"
                    style={{ paddingRight: 60 }}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="At least 8 characters"
                    disabled={loading}
                  />
                  <button
                    type="button"
                    onClick={() => setShowNewPassword((v) => !v)}
                    aria-label={showNewPassword ? "Hide new password" : "Show new password"}
                    style={{ position: "absolute", right: 10, top: "50%", transform: "translateY(-50%)", background: "none", border: "none", color: "var(--text-muted)", fontSize: 11.5, cursor: "pointer" }}
                  >
                    {showNewPassword ? "Hide" : "Show"}
                  </button>
                </div>
              </div>
              <div style={{ marginBottom: 12 }}>
                <label htmlFor="auth-confirm-pass" style={{ display: "block", fontSize: 12, fontWeight: 600, color: "#cbd5e1", marginBottom: 6 }}>
                  Confirm Password
                </label>
                <input
                  id="auth-confirm-pass"
                  type={showNewPassword ? "text" : "password"}
                  required
                  minLength={8}
                  className="input-field"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Repeat new password"
                  disabled={loading}
                />
              </div>
              <ul style={{ margin: "0 0 14px", paddingLeft: 18, fontSize: 11.5, color: "var(--text-muted)" }}>
                <li style={{ color: newPassword.length >= 8 ? "#34d399" : undefined }}>At least 8 characters</li>
                <li style={{ color: newPassword && newPassword === confirmPassword ? "#34d399" : undefined }}>Passwords match</li>
              </ul>
              <button type="submit" className="btn btn-primary" style={{ width: "100%", marginBottom: 10 }} disabled={loading}>
                {loading ? "Updating…" : "Update Password"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                style={{ width: "100%", fontSize: 12.5 }}
                onClick={() => { setError(""); setSuccess(""); setMode("signin"); }}
              >
                Return to Sign In
              </button>
            </form>
          )
        )}

        <div style={{ marginTop: 16, paddingTop: 12, borderTop: "1px solid var(--border-subtle)", fontSize: 11, color: "var(--text-muted)", textAlign: "center" }}>
          Protected by Supabase Auth · Never share passwords, recovery codes, or sign-in codes.
        </div>
      </div>
    </div>
  );
};
