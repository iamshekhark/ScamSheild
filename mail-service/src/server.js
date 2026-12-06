// ScamShield Nodemailer Mail Microservice
// Express HTTP server with API-key authentication, rate limiting, and branded email dispatch

const path = require("node:path");
try {
  require("dotenv").config({ path: path.join(__dirname, "..", ".env") });
  if (!process.env.SMTP_HOST) {
    require("dotenv").config({ path: path.join(__dirname, "..", "..", ".env") });
  }
} catch {
  // dotenv optional if environment is already configured
}

let express;
try {
  express = require("express");
} catch {
  try {
    const path = require("node:path");
    express = require(path.join(__dirname, "..", "node_modules", "express"));
  } catch (err) {
    throw new Error("Missing express dependency. Run 'npm install' or 'npm install --prefix mail-service'. Details: " + err.message);
  }
}
const crypto = require("node:crypto");
const { MailerService } = require("./mailer");
const {
  verificationCodeEmail,
  passwordResetEmail,
  welcomeEmail,
  awarenessAdvisoryEmail,
  highRiskAlertEmail
} = require("./templates");

const PORT = parseInt(process.env.PORT || "8787", 10);
const API_KEY = process.env.MAIL_SERVICE_API_KEY || "";
const RATE_LIMIT_MAX = parseInt(process.env.RATE_LIMIT_PER_MINUTE || "60", 10);

const app = express();

// ---------------------------------------------------------------------------
// 0. Cross-Origin Resource Sharing (CORS) Middleware
// ---------------------------------------------------------------------------
// Strictly controls browser cross-origin requests.
// CRITICAL: CORS is strictly a browser access policy, NEVER an authentication mechanism.
const ALLOWED_ORIGINS = new Set([
  "http://localhost:5173",
  "http://localhost:5174",
  "http://127.0.0.1:5173",
  "http://127.0.0.1:5174",
  "http://localhost:3000"
]);

if (process.env.ALLOWED_ORIGINS) {
  process.env.ALLOWED_ORIGINS.split(",").forEach((o) => {
    const trimmed = o.trim();
    if (trimmed) ALLOWED_ORIGINS.add(trimmed);
  });
}
if (process.env.ALLOWED_ORIGIN) {
  process.env.ALLOWED_ORIGIN.split(",").forEach((o) => {
    const trimmed = o.trim();
    if (trimmed) ALLOWED_ORIGINS.add(trimmed);
  });
}
if (process.env.ALLOWED_EXTENSION_ID) {
  ALLOWED_ORIGINS.add(`chrome-extension://${process.env.ALLOWED_EXTENSION_ID.trim()}`);
}

function isOriginAllowed(origin) {
  if (!origin || typeof origin !== "string") return false;
  return ALLOWED_ORIGINS.has(origin);
}

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && isOriginAllowed(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
    res.header("Vary", "Origin");
    res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key");
  }
  if (req.method === "OPTIONS") {
    if (origin && !isOriginAllowed(origin)) {
      return res.status(403).json({
        error: "Forbidden",
        message: "Origin not allowed by CORS policy."
      });
    }
    return res.sendStatus(204);
  }
  next();
});

app.use(express.json({ limit: "500kb" }));

const mailer = new MailerService();

// ---------------------------------------------------------------------------
// In-Memory Verification Challenge Store (Salted SHA-256 OTPs)
// ---------------------------------------------------------------------------
const verificationChallenges = new Map();
const OTP_EXPIRY_MS = 5 * 60 * 1000; // 5 minutes
const OTP_COOLDOWN_MS = 60 * 1000;   // 60 seconds resend cooldown
const OTP_MAX_ATTEMPTS = 5;

function generateSecureOtp() {
  return crypto.randomInt(100000, 1000000).toString();
}

function hashOtpCode(code, salt) {
  return crypto.createHash("sha256").update(`${salt}:${code.trim()}`).digest("hex");
}

// ---------------------------------------------------------------------------
// 1. In-Memory Sliding-Window Rate Limiter
// ---------------------------------------------------------------------------
const rateLimitMap = new Map();

function rateLimiter(req, res, next) {
  if (req.method === "OPTIONS") return next();

  const ip = req.ip || req.connection.remoteAddress || "unknown";
  const now = Date.now();
  const windowMs = 60 * 1000;

  let record = rateLimitMap.get(ip);
  if (!record || now - record.startTime > windowMs) {
    record = { startTime: now, count: 1 };
    rateLimitMap.set(ip, record);
    return next();
  }

  record.count += 1;
  if (record.count > RATE_LIMIT_MAX) {
    return res.status(429).json({
      error: "Too Many Requests",
      message: `Rate limit exceeded. Maximum ${RATE_LIMIT_MAX} requests per minute allowed.`
    });
  }

  next();
}

// ---------------------------------------------------------------------------
// 2. Server-to-Server API Key Authentication Middleware
// ---------------------------------------------------------------------------
// Enforces strict API-key verification on all sensitive endpoints.
// CRITICAL: Bypasses based on Origin or IP headers are completely forbidden.

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function requireApiKey(req, res, next) {
  // 1. Allow preflight OPTIONS (handled strictly by CORS middleware)
  if (req.method === "OPTIONS") {
    return next();
  }

  // 2. Allow public health status check (GET /health only, exposes zero secrets)
  if (req.path === "/health" && req.method === "GET") {
    return next();
  }

  // 3. Allow public client verification endpoints (rate-limited, server-generated OTP, zero secrets leaked)
  if (req.path === "/verification/request" || req.path === "/verification/verify") {
    return next();
  }

  // 4. For ALL sensitive routes (/send, /send-verification-code, /oauth/*, etc.), require valid API key
  const serverApiKey = process.env.MAIL_SERVICE_API_KEY || API_KEY;
  if (!serverApiKey) {
    console.error("[MailService] CRITICAL CONFIGURATION ERROR: MAIL_SERVICE_API_KEY is not configured.");
    return res.status(500).json({
      error: "Server Configuration Error",
      message: "MAIL_SERVICE_API_KEY is not configured on the mail service."
    });
  }

  const authHeader = req.headers["authorization"] || req.headers["Authorization"] || "";
  const xApiKey = req.headers["x-api-key"] || req.headers["X-API-Key"] || "";

  let providedKey = "";
  if (xApiKey && typeof xApiKey === "string") {
    providedKey = xApiKey.trim();
  } else if (authHeader.startsWith("Bearer ")) {
    providedKey = authHeader.replace(/^Bearer\s+/i, "").trim();
  }

  if (!providedKey || !timingSafeEqualStr(providedKey, serverApiKey)) {
    return res.status(401).json({
      error: "Unauthorized",
      message: "Invalid or missing API key."
    });
  }

  next();
}

// Apply Middlewares
app.use(rateLimiter);
app.use(requireApiKey);

// ---------------------------------------------------------------------------
// 3. API Endpoints
// ---------------------------------------------------------------------------

// Health & Status Check
app.get("/health", async (req, res) => {
  const isLiveTest = process.env.LIVE_SMTP_TEST === "true";
  const connStatus = (process.env.NODE_ENV === "test" && !isLiveTest)
    ? { configured: mailer.isConfigured(), status: mailer.isConfigured() ? "SMTP configured (test mode)" : "SMTP unconfigured (missing host or user)" }
    : await mailer.verifyConnection();
  res.status(200).json({
    status: "ok",
    service: "scamshield-mail-service",
    version: "1.0.0",
    smtp: connStatus
  });
});

// Generic Transactional Email Dispatch (compatible with Supabase emailSender)
app.post("/send", async (req, res) => {
  try {
    const { to, subject, html, text, notificationType, deduplicationKey } = req.body || {};

    if (!to || (!html && !text)) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Missing required fields: 'to' and either 'html' or 'text' are required."
      });
    }

    const result = await mailer.sendMail({
      to,
      subject: subject || "ScamShield Security Notification",
      html,
      text
    });

    return res.status(200).json({
      success: true,
      messageId: result.messageId,
      accepted: result.accepted
    });
  } catch (err) {
    console.error("[MailService /send] Error:", err.message);
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
});

// Branded 6-Digit OTP Verification Code Dispatch (Server-to-Server, Authenticated)
app.post("/send-verification-code", async (req, res) => {
  try {
    const { email, code, purpose = "registration", expiryMinutes = 10 } = req.body || {};

    if (!email || !mailer.validateEmail(email)) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Valid 'email' address is required."
      });
    }

    if (!code || typeof code !== "string" || !/^\d{6}$/.test(code.trim())) {
      return res.status(400).json({
        error: "Bad Request",
        message: "A 6-digit numeric verification 'code' is required."
      });
    }

    if (!mailer.isConfigured()) {
      return res.status(503).json({
        success: false,
        error: "SMTP transporter is not configured on this server"
      });
    }

    const template = verificationCodeEmail({
      code: code.trim(),
      email: email.trim(),
      purpose,
      expiryMinutes
    });

    const result = await mailer.sendMail({
      to: email.trim(),
      subject: template.subject,
      html: template.html,
      text: template.text
    });

    return res.status(200).json({
      success: true,
      email: email.trim(),
      purpose,
      messageId: result.messageId
    });
  } catch (err) {
    let status = 500;
    if (err.message && err.message.includes("Invalid destination email")) status = 400;
    else if (err.message && err.message.includes("not configured")) status = 503;
    else if (err.message && (err.message.includes("authentication failed") || err.message.includes("timeout") || err.message.includes("rejected"))) status = 502;

    return res.status(status).json({
      success: false,
      error: err.message
    });
  }
});

// Client Email Verification Code Request (Generates Secure OTP, Rate-Limited, Dispatches Branded Email)
app.post("/verification/request", async (req, res) => {
  try {
    const { email, purpose = "recipient_verification", userId } = req.body || {};
    const cleanEmail = (email || "").toLowerCase().trim();

    if (!cleanEmail || !mailer.validateEmail(cleanEmail)) {
      return res.status(400).json({
        success: false,
        error: "A valid email address is required."
      });
    }

    const now = Date.now();
    const challengeKey = `${cleanEmail}:${purpose}`;

    // 1. Enforce 60-second cooldown per email
    const existing = verificationChallenges.get(challengeKey);
    if (existing && !existing.consumed && existing.resendAfter > now) {
      const waitSeconds = Math.max(1, Math.ceil((existing.resendAfter - now) / 1000));
      return res.status(429).json({
        success: false,
        error: `Please wait ${waitSeconds} seconds before requesting a new verification code.`,
        retryAfter: waitSeconds
      });
    }

    // 2. Validate SMTP configuration before issuing code
    if (!mailer.isConfigured()) {
      return res.status(503).json({
        success: false,
        error: "SMTP service is not configured. Missing required SMTP host or user."
      });
    }

    // 3. Generate cryptographically secure OTP & Salt
    const code = generateSecureOtp();
    const salt = crypto.randomBytes(16).toString("hex");
    const codeHash = `${salt}:${hashOtpCode(code, salt)}`;

    // 4. Dispatch verification email via Nodemailer
    const template = purpose === "password_reset"
      ? passwordResetEmail({
          code,
          email: cleanEmail,
          expiryMinutes: 5
        })
      : verificationCodeEmail({
          code,
          email: cleanEmail,
          purpose,
          expiryMinutes: 5
        });

    try {
      await mailer.sendMail({
        to: cleanEmail,
        subject: template.subject,
        html: template.html,
        text: template.text
      });
    } catch (smtpErr) {
      // Fail closed: if SMTP fails, DO NOT store the challenge and return clear error
      let status = 502;
      if (smtpErr.message.includes("authentication failed")) status = 502;
      else if (smtpErr.message.includes("timeout")) status = 502;
      else if (smtpErr.message.includes("rejected")) status = 502;

      return res.status(status).json({
        success: false,
        error: `Failed to deliver verification code: ${smtpErr.message}`
      });
    }

    // 5. Invalidate earlier unconsumed challenges and save new challenge record only after successful dispatch
    verificationChallenges.set(challengeKey, {
      userId: userId || null,
      email: cleanEmail,
      purpose,
      codeHash,
      salt,
      expiresAt: now + OTP_EXPIRY_MS,
      resendAfter: now + OTP_COOLDOWN_MS,
      attempts: 0,
      maxAttempts: OTP_MAX_ATTEMPTS,
      consumed: false
    });

    // 6. Return success response (NEVER return code in response or log code)
    return res.status(200).json({
      success: true,
      email: cleanEmail,
      purpose,
      message: "A verification code has been dispatched to your email address.",
      resendAfterSeconds: 60,
      expiresInMinutes: 5
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message || "Failed to process verification request."
    });
  }
});

// Client Verification Code Confirmation (Salted Constant-Time Validation, 5-Attempt Lockout, Single-Use)
app.post("/verification/verify", async (req, res) => {
  try {
    const { email, code, purpose = "recipient_verification", userId } = req.body || {};
    const cleanEmail = (email || "").toLowerCase().trim();
    const cleanCode = (code || "").trim();

    if (!cleanEmail || !mailer.validateEmail(cleanEmail)) {
      return res.status(400).json({
        success: false,
        error: "Valid email address is required."
      });
    }

    if (!cleanCode || !/^\d{6}$/.test(cleanCode)) {
      return res.status(400).json({
        success: false,
        error: "Please enter a valid 6-digit verification code."
      });
    }

    const challengeKey = `${cleanEmail}:${purpose}`;
    const challenge = verificationChallenges.get(challengeKey);
    const now = Date.now();

    if (!challenge) {
      return res.status(400).json({
        success: false,
        error: "No active verification challenge found. Please request a new code."
      });
    }

    if (challenge.consumed) {
      return res.status(400).json({
        success: false,
        error: "Verification code has already been consumed or is no longer valid."
      });
    }

    if (now > challenge.expiresAt) {
      challenge.consumed = true;
      return res.status(400).json({
        success: false,
        error: "Verification code has expired. Please request a new code."
      });
    }

    // Check maximum attempts limit
    if (challenge.attempts >= challenge.maxAttempts) {
      challenge.consumed = true;
      return res.status(429).json({
        success: false,
        error: "Maximum verification attempts exceeded. This code has been invalidated."
      });
    }

    challenge.attempts += 1;

    // Verify salted SHA-256 hash in constant time
    const computedHash = hashOtpCode(cleanCode, challenge.salt);
    const storedHash = challenge.codeHash.split(":")[1];

    const bufComputed = Buffer.from(computedHash, "utf8");
    const bufStored = Buffer.from(storedHash, "utf8");
    const isMatch = bufComputed.length === bufStored.length && crypto.timingSafeEqual(bufComputed, bufStored);

    if (!isMatch) {
      const remaining = Math.max(0, challenge.maxAttempts - challenge.attempts);
      if (remaining === 0) {
        challenge.consumed = true;
      }
      return res.status(400).json({
        success: false,
        error: `Incorrect verification code. ${remaining} attempts remaining.`,
        remainingAttempts: remaining
      });
    }

    // Success: atomically consume challenge (single-use)
    challenge.consumed = true;
    challenge.consumedAt = new Date().toISOString();

    return res.status(200).json({
      success: true,
      verified: true,
      email: cleanEmail,
      purpose,
      message: "Email address successfully verified."
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message || "Verification failed."
    });
  }
});

// Dedicated Password Reset / Change Password OTP Dispatch
app.post("/send-password-reset", async (req, res) => {
  try {
    const { email, code, expiryMinutes = 10 } = req.body || {};

    if (!email || !mailer.validateEmail(email)) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Valid 'email' address is required."
      });
    }

    if (!code || typeof code !== "string" || !/^\d{6}$/.test(code.trim())) {
      return res.status(400).json({
        error: "Bad Request",
        message: "A 6-digit numeric verification 'code' is required."
      });
    }

    const template = passwordResetEmail({
      email: email.trim(),
      code: code.trim(),
      expiryMinutes
    });

    const result = await mailer.sendMail({
      to: email.trim(),
      subject: template.subject,
      html: template.html,
      text: template.text
    });

    return res.status(200).json({
      success: true,
      email: email.trim(),
      messageId: result.messageId
    });
  } catch (err) {
    console.error("[MailService /send-password-reset] Error:", err.message);
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
});

// Welcome / Onboarding Email Dispatch
app.post("/send-welcome", async (req, res) => {
  try {
    const { name, email } = req.body || {};

    if (!email || !mailer.validateEmail(email)) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Valid 'email' address is required."
      });
    }

    const template = welcomeEmail({
      name: name || "Security Defender",
      email: email.trim()
    });

    const result = await mailer.sendMail({
      to: email.trim(),
      subject: template.subject,
      html: template.html,
      text: template.text
    });

    return res.status(200).json({
      success: true,
      email: email.trim(),
      messageId: result.messageId
    });
  } catch (err) {
    console.error("[MailService /send-welcome] Error:", err.message);
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
});

// Cyber Awareness & Security Advisory Bulletin Dispatch
app.post("/send-awareness", async (req, res) => {
  try {
    const { email, title, topic, summary, tips } = req.body || {};

    if (!email || !mailer.validateEmail(email)) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Valid 'email' address is required."
      });
    }

    const template = awarenessAdvisoryEmail({
      email: email.trim(),
      title,
      topic,
      summary,
      tips
    });

    const result = await mailer.sendMail({
      to: email.trim(),
      subject: template.subject,
      html: template.html,
      text: template.text
    });

    return res.status(200).json({
      success: true,
      email: email.trim(),
      topic: template.subject,
      messageId: result.messageId
    });
  } catch (err) {
    console.error("[MailService /send-awareness] Error:", err.message);
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
});

// Branded Security & Phishing Alert Dispatch
app.post("/send-alert", async (req, res) => {
  try {
    const { to, sender, subject, riskScore, riskLevel, explanation } = req.body || {};

    if (!to || !mailer.validateEmail(to)) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Valid 'to' recipient email address is required."
      });
    }

    const template = highRiskAlertEmail({
      sender,
      subject,
      riskScore,
      riskLevel,
      explanation
    });

    const result = await mailer.sendMail({
      to: to.trim(),
      subject: template.subject,
      html: template.html,
      text: template.text
    });

    return res.status(200).json({
      success: true,
      recipient: to.trim(),
      messageId: result.messageId
    });
  } catch (err) {
    console.error("[MailService /send-alert] Error:", err.message);
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
});

// ---------------------------------------------------------------------------
// 6. OAuth Token Exchange & Email Audit Service (Encrypted Persistence & Heuristics)
// ---------------------------------------------------------------------------
const fs = require("fs");

const TOKEN_CACHE_FILE = process.env.TOKEN_CACHE_FILE || path.join(__dirname, "..", ".token_cache.json");

const HEX_KEY_REGEX = /^[0-9a-fA-F]{64}$/;

function validateTokenEncryptionKey(key) {
  if (!key) {
    throw new Error(
      "CRITICAL_SECURITY_ERROR: Dedicated TOKEN_ENCRYPTION_KEY must be configured in environment. Insecure fallbacks are strictly prohibited."
    );
  }
  const cleanKey = String(key).trim();
  if (!HEX_KEY_REGEX.test(cleanKey)) {
    throw new Error(
      "CRITICAL_SECURITY_ERROR: TOKEN_ENCRYPTION_KEY must be exactly 32 bytes represented as 64 hexadecimal characters."
    );
  }
  return cleanKey;
}

function getStorageEncryptionKey(overrideKey) {
  const secret = overrideKey || process.env.TOKEN_ENCRYPTION_KEY;
  const validHexKey = validateTokenEncryptionKey(secret);
  return Buffer.from(validHexKey, "hex");
}

function encryptTokenV1(plaintext, overrideKey) {
  if (!plaintext) return "";
  const key = getStorageEncryptionKey(overrideKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const combined = Buffer.concat([encrypted, authTag]);
  return `enc:v1:${iv.toString("hex")}:${combined.toString("hex")}`;
}

function decryptTokenV1(encryptedString, overrideKey) {
  if (!encryptedString) return "";
  if (typeof encryptedString !== "string" || !encryptedString.startsWith("enc:v1:")) {
    throw new Error("CRITICAL_SECURITY_ERROR: Unencrypted or malformed token rejected. All tokens must be encrypted with AES-256-GCM.");
  }
  const parts = encryptedString.split(":");
  if (parts.length !== 4) {
    throw new Error("CRITICAL_SECURITY_ERROR: Invalid encrypted token envelope structure.");
  }
  const iv = Buffer.from(parts[2], "hex");
  const combined = Buffer.from(parts[3], "hex");
  if (iv.length !== 12 || combined.length < 17) {
    throw new Error("CRITICAL_SECURITY_ERROR: Malformed hex in encrypted token envelope.");
  }
  const ciphertext = combined.subarray(0, combined.length - 16);
  const authTag = combined.subarray(combined.length - 16);

  const secret = validateTokenEncryptionKey(overrideKey || process.env.TOKEN_ENCRYPTION_KEY);
  const primaryKey = Buffer.from(secret, "hex");

  const tryDecrypt = (k) => {
    const decipher = crypto.createDecipheriv("aes-256-gcm", k, iv);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  };

  try {
    return tryDecrypt(primaryKey);
  } catch {
    try {
      const legacyShaKey = crypto.createHash("sha256").update(secret).digest();
      return tryDecrypt(legacyShaKey);
    } catch {
      throw new Error("CRITICAL_SECURITY_ERROR: Decryption failed. Authentication tag mismatch or incorrect key.");
    }
  }
}

function encryptCachePayload(plainText, overrideKey) {
  const key = getStorageEncryptionKey(overrideKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  let encrypted = cipher.update(plainText, "utf8", "hex");
  encrypted += cipher.final("hex");
  const authTag = cipher.getAuthTag().toString("hex");
  return {
    version: "aes-256-gcm",
    iv: iv.toString("hex"),
    tag: authTag,
    data: encrypted
  };
}

function decryptCachePayload(envelope, overrideKey) {
  if (!envelope || envelope.version !== "aes-256-gcm" || !envelope.iv || !envelope.tag || !envelope.data) {
    throw new Error("Invalid or unencrypted token cache envelope");
  }
  const key = getStorageEncryptionKey(overrideKey);
  const iv = Buffer.from(envelope.iv, "hex");
  const authTag = Buffer.from(envelope.tag, "hex");

  // 1. Primary decryption with direct 32-byte key material
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(authTag);
    let decrypted = decipher.update(envelope.data, "hex", "utf8");
    decrypted += decipher.final("utf8");
    return decrypted;
  } catch (primaryErr) {
    // 2. Legacy fallback: Try SHA-256 key derivation if primary failed
    try {
      const secret = overrideKey || process.env.TOKEN_ENCRYPTION_KEY;
      const validHexKey = validateTokenEncryptionKey(secret);
      const legacyKey = crypto.createHash("sha256").update(validHexKey).digest();
      const legacyDecipher = crypto.createDecipheriv("aes-256-gcm", legacyKey, iv);
      legacyDecipher.setAuthTag(authTag);
      let decrypted = legacyDecipher.update(envelope.data, "hex", "utf8");
      decrypted += legacyDecipher.final("utf8");
      return decrypted;
    } catch {
      throw new Error("CRITICAL_SECURITY_ERROR: Decryption failed. Unsupported state or unable to authenticate data (auth tag mismatch or incorrect key).");
    }
  }
}

function loadStoredTokens() {
  try {
    if (fs.existsSync(TOKEN_CACHE_FILE)) {
      const raw = fs.readFileSync(TOKEN_CACHE_FILE, "utf-8");
      const envelope = JSON.parse(raw);
      const decryptedJson = decryptCachePayload(envelope);
      const obj = JSON.parse(decryptedJson);
      return new Map(Object.entries(obj));
    }
  } catch (err) {
    console.warn("[MailService] Warning: Could not load encrypted token cache:", err.message);
  }
  return new Map();
}

function persistStoredTokens(tokensMap) {
  const obj = Object.fromEntries(tokensMap);
  const envelope = encryptCachePayload(JSON.stringify(obj));
  fs.writeFileSync(TOKEN_CACHE_FILE, JSON.stringify(envelope, null, 2), { mode: 0o600 });
}

const mailTokens = loadStoredTokens();

function setMailToken(email, data) {
  mailTokens.set(email, data);
  persistStoredTokens(mailTokens);
}

function evaluateEmailRules(sender, subject, bodyText) {
  const indicators = [];
  let score = 0;
  const content = `${sender} ${subject} ${bodyText}`.toLowerCase();

  // 1. Sender Spoofing / Impersonation
  if (sender.includes("<") && sender.includes(">")) {
    const displayName = sender.split("<")[0].trim().toLowerCase();
    const address = sender.split("<")[1].replace(">", "").trim().toLowerCase();
    const senderDomain = address.includes("@") ? address.split("@")[1].trim() : address;

    const trustedBrands = [
      { token: "paypal", domains: ["paypal.com", "paypal.me"] },
      { token: "paytm", domains: ["paytm.com", "paytmbank.com"] },
      { token: "amazon", domains: ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de"] },
      { token: "apple", domains: ["apple.com", "icloud.com"] },
      { token: "google", domains: ["google.com", "google.co.in", "gmail.com"] },
      { token: "microsoft", domains: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"] },
      { token: "netflix", domains: ["netflix.com"] },
      { token: "hdfc", domains: ["hdfcbank.com", "hdfcbank.net"] },
      { token: "sbi", domains: ["onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"] }
    ];

    for (const b of trustedBrands) {
      if (displayName.includes(b.token)) {
        const isOfficial = b.domains.some((d) => senderDomain === d || senderDomain.endsWith("." + d));
        if (!isOfficial) {
          indicators.push({
            indicator_type: "SENDER_IMPERSONATION",
            description: `Sender displays brand '${b.token.toUpperCase()}' but originates from untrusted domain '${address}'`,
            severity: "critical"
          });
          score += 55;
          break;
        }
      }
    }
  }

  // 2. Negation Check: Ensure educational / security disclaimers are not flagged as threats
  const hasSecurityNegation = /(do\s+not|never|don't|should\s+not)\s+(share|disclose|give|send|enter)\s+.*(otp|pin|password|credentials)/i.test(content);

  // 3. Urgent Extortion / Account Suspension
  if (/(account.*suspend|account.*block|verify.*immediately|urgent action required|terminate.*access)/i.test(content)) {
    indicators.push({
      indicator_type: "URGENT_EXTORTION",
      description: "Aggressive urgency wording threatening account suspension or service termination",
      severity: "high"
    });
    score += 35;
  }

  // 4. OTP or Password Harvesting
  if (!hasSecurityNegation && /(share.*otp|enter.*otp|provide.*password|send.*code|wire.*funds|crypto.*transfer)/i.test(content)) {
    indicators.push({
      indicator_type: "CREDENTIAL_HARVESTING",
      description: "Requests confidential OTP verification codes, credentials, or wire transfers",
      severity: "critical"
    });
    score += 50;
  }

  // 5. Overdue Invoices & Wire Fraud
  if (/(invoice.*attached|payment.*overdue|wire.*amount|gift card|bitcoin wallet)/i.test(content)) {
    indicators.push({
      indicator_type: "FINANCIAL_FRAUD",
      description: "Mentions unsolicited invoice, overdue bill, or cryptocurrency transaction",
      severity: "medium"
    });
    score += 25;
  }

  // 6. Digital Arrest & Legal Coercion
  if (/(?:digital\s+arrest|cbi\s+arrest|police\s+interrogation|customs\s+department\s+narcotics|mha\s+cyber\s+crime\s+notice)/i.test(content)) {
    indicators.push({
      indicator_type: "DIGITAL_ARREST_EXTORTION",
      description: "Coercive legal impersonation: Police and CBI never conduct video interrogations or digital arrests",
      severity: "critical"
    });
    score += 60;
  }

  // 7. Embedded Risky URLs
  const urlMatches = content.match(/https?:\/\/[^\s]+/g) || [];
  for (const u of urlMatches) {
    if (/\.(xyz|top|buzz|click|club|tk|ml|cf|gq|icu|rest|surf)\b/i.test(u) || /^\d{1,3}(\.\d{1,3}){3}$/.test(u)) {
      indicators.push({
        indicator_type: "SUSPICIOUS_LINK",
        description: `Contains embedded link pointing to risky throwaway or IP host [${u.slice(0, 35)}...]`,
        severity: "high"
      });
      score += 35;
      break;
    }
  }

  const finalScore = Math.min(100, score);
  let riskLevel = "safe";
  if (finalScore >= 75) riskLevel = "critical";
  else if (finalScore >= 50) riskLevel = "high";
  else if (finalScore >= 25) riskLevel = "medium";
  else if (finalScore > 0) riskLevel = "low";

  const explanation = finalScore >= 50
    ? "High-risk scam indicators detected in message headers and content."
    : finalScore > 0
    ? "Low-level promotional or cautionary pattern detected."
    : "Legitimate email with authentic sender headers and no suspicious links or urgent extortion detected.";

  const recommendations = finalScore >= 50
    ? ["Do not click links or reply to this email.", "Mark as Phishing in your email provider."]
    : ["Standard safe email. No action required."];

  return { score: finalScore, level: riskLevel, indicators, explanation, recommendations };
}

async function fetchAndAuditGmailMessages(accessToken, cursor = null, maxResults = 10) {
  try {
    const limit = Math.min(50, Math.max(1, parseInt(maxResults, 10) || 10));
    let messageIds = [];
    let nextCursor = cursor;

    // 1. If cursor (historyId) is present, attempt incremental sync via Gmail History API
    if (cursor) {
      try {
        const historyUrl = `https://gmail.googleapis.com/gmail/v1/users/me/history?startHistoryId=${encodeURIComponent(cursor)}&maxResults=${limit}`;
        const histRes = await fetch(historyUrl, {
          headers: { Authorization: `Bearer ${accessToken}` }
        });

        if (histRes.status === 200) {
          const histData = await histRes.json();
          nextCursor = histData.historyId || cursor;
          const historyItems = histData.history || [];
          for (const item of historyItems) {
            const added = item.messagesAdded || [];
            for (const m of added) {
              if (m.message?.id && !messageIds.includes(m.message.id)) {
                messageIds.push(m.message.id);
              }
            }
          }
        } else if (histRes.status === 404) {
          // History ID expired or too old per Google API spec; fall back to standard list
          cursor = null;
        }
      } catch (histErr) {
        console.warn("[Gmail History API] incremental check fallback:", histErr.message);
        cursor = null;
      }
    }

    // 2. Standard message list query if cursor was absent or history fell back
    if (!cursor || messageIds.length === 0) {
      const listRes = await fetch(`https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=${limit}`, {
        headers: { Authorization: `Bearer ${accessToken}` }
      });
      if (listRes.status === 401) {
        const err = new Error("Gmail access token expired or unauthorized");
        err.status = 401;
        throw err;
      }
      if (!listRes.ok) {
        const errBody = await listRes.text().catch(() => "");
        const err = new Error(`Gmail API list messages error (HTTP ${listRes.status})${errBody ? `: ${errBody.slice(0, 160)}` : ""}`);
        err.status = listRes.status;
        throw err;
      }
      const listData = await listRes.json();
      messageIds = (listData.messages || []).map((m) => m.id);

      // Fetch user profile to get latest historyId for subsequent incremental sync
      try {
        const profRes = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/profile", {
          headers: { Authorization: `Bearer ${accessToken}` }
        });
        if (profRes.ok) {
          const profData = await profRes.json();
          if (profData.historyId) nextCursor = String(profData.historyId);
        }
      } catch {}
    }

    const auditResults = [];
    const targetIds = messageIds.slice(0, limit);
    const BATCH_SIZE = 5;

    for (let i = 0; i < targetIds.length; i += BATCH_SIZE) {
      const batch = targetIds.slice(i, i + BATCH_SIZE);
      const batchResults = await Promise.all(
        batch.map(async (msgId) => {
          try {
            const msgRes = await fetch(
              `https://gmail.googleapis.com/gmail/v1/users/me/messages/${msgId}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date`,
              { headers: { Authorization: `Bearer ${accessToken}` } }
            );
            if (!msgRes.ok) return null;
            const msgData = await msgRes.json();
            const headers = msgData.payload?.headers || [];
            const fromHeader = headers.find((h) => h.name.toLowerCase() === "from")?.value || "Unknown Sender";
            const subjectHeader = headers.find((h) => h.name.toLowerCase() === "subject")?.value || "No Subject";
            const dateHeader = headers.find((h) => h.name.toLowerCase() === "date")?.value;
            const snippet = msgData.snippet || "";

            const audit = evaluateEmailRules(fromHeader, subjectHeader, snippet);

            return {
              provider_message_id: msgId,
              sender_address: fromHeader,
              subject_redacted: subjectHeader,
              risk_score: audit.score,
              risk_level: audit.level,
              detection_method: "rules",
              indicators: audit.indicators,
              explanation: audit.explanation,
              recommended_actions: audit.recommendations,
              scanned_at: new Date().toISOString(),
              created_at: dateHeader ? new Date(dateHeader).toISOString() : new Date().toISOString()
            };
          } catch (itemErr) {
            console.warn("[Gmail Audit] error reading message:", msgId, itemErr.message);
            return null;
          }
        })
      );
      batchResults.forEach((item) => {
        if (item) auditResults.push(item);
      });
    }

    auditResults.scannedMessages = auditResults;
    auditResults.nextCursor = nextCursor;
    return auditResults;
  } catch (err) {
    if (err.status === 401 || err.status === 429 || err.status >= 500) throw err;
    console.warn("[Gmail API] fetch error:", err.message);
    throw err;
  }
}

async function fetchAndAuditOutlookMessages(accessToken, cursor = null, maxResults = 10) {
  try {
    const limit = Math.min(50, Math.max(1, parseInt(maxResults, 10) || 10));
    let queryUrl = "";
    let nextCursor = cursor;

    // 1. Determine query endpoint: follow deltaLink or query delta with deltaToken
    if (cursor) {
      if (cursor.startsWith("http://") || cursor.startsWith("https://")) {
        queryUrl = cursor;
      } else {
        queryUrl = `https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$top=${limit}&$deltatoken=${encodeURIComponent(cursor)}&$select=id,from,subject,bodyPreview,receivedDateTime`;
      }
    } else {
      queryUrl = `https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$top=${limit}&$select=id,from,subject,bodyPreview,receivedDateTime`;
    }

    let listRes = await fetch(queryUrl, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Prefer: `odata.maxpagesize=${limit}`
      }
    });

    // Fallback to standard messages list if delta query is not supported on this folder
    if (listRes.status === 400 || listRes.status === 404) {
      listRes = await fetch(
        `https://graph.microsoft.com/v1.0/me/messages?$top=${limit}&$select=id,from,subject,bodyPreview,receivedDateTime`,
        { headers: { Authorization: `Bearer ${accessToken}` } }
      );
    }

    if (listRes.status === 401) {
      const err = new Error("Outlook access token expired or unauthorized");
      err.status = 401;
      throw err;
    }
    if (!listRes.ok) {
      const err = new Error(`Microsoft Graph API error (HTTP ${listRes.status})`);
      err.status = listRes.status;
      throw err;
    }

    const listData = await listRes.json();
    const messages = listData.value || [];
    nextCursor = listData["@odata.deltaLink"] || listData["@odata.nextLink"] || nextCursor;
    const auditResults = [];

    for (const msg of messages) {
      try {
        const fromName = msg.from?.emailAddress?.name || "";
        const fromAddr = msg.from?.emailAddress?.address || "";
        const fromHeader = fromName && fromAddr ? `${fromName} <${fromAddr}>` : (fromAddr || fromName || "Unknown Sender");
        const subjectHeader = msg.subject || "No Subject";
        const snippet = msg.bodyPreview || "";
        const dateHeader = msg.receivedDateTime;

        const audit = evaluateEmailRules(fromHeader, subjectHeader, snippet);

        auditResults.push({
          provider_message_id: msg.id,
          sender_address: fromHeader,
          subject_redacted: subjectHeader,
          risk_score: audit.score,
          risk_level: audit.level,
          detection_method: "rules",
          indicators: audit.indicators,
          explanation: audit.explanation,
          recommended_actions: audit.recommendations,
          scanned_at: new Date().toISOString(),
          created_at: dateHeader ? new Date(dateHeader).toISOString() : new Date().toISOString()
        });
      } catch (itemErr) {
        console.warn("[Outlook Audit] error reading message:", msg.id, itemErr.message);
      }
    }

    auditResults.scannedMessages = auditResults;
    auditResults.nextCursor = nextCursor;
    return auditResults;
  } catch (err) {
    console.warn("[Outlook Graph API] fetch error:", err.message);
    throw err;
  }
}

async function refreshAccessTokenDirect(provider, refreshToken) {
  if (provider === "gmail") {
    const clientId = process.env.GOOGLE_CLIENT_ID || process.env.VITE_GOOGLE_CLIENT_ID || "";
    const clientSecret = process.env.GOOGLE_CLIENT_SECRET || "";
    if (!clientId || !clientSecret) {
      throw new Error("Google OAuth credentials are not configured in environment");
    }

    const res = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        refresh_token: refreshToken,
        grant_type: "refresh_token"
      })
    });

    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.error_description || data.error || "Google token refresh failed");
      err.code = data.error === "invalid_grant" ? "REVOKED_CONSENT" : "REFRESH_FAILED";
      err.status = res.status;
      throw err;
    }

    return {
      accessToken: data.access_token,
      rotatedRefreshToken: data.refresh_token || null,
      expiresIn: data.expires_in || 3600
    };
  } else if (provider === "outlook") {
    const clientId = process.env.MICROSOFT_CLIENT_ID || process.env.AZURE_CLIENT_ID || "";
    const clientSecret = process.env.MICROSOFT_CLIENT_SECRET || process.env.AZURE_CLIENT_SECRET || "";
    const tenantId = process.env.MICROSOFT_TENANT_ID || "common";
    if (!clientId || !clientSecret) {
      throw new Error("Microsoft OAuth credentials are not configured in environment");
    }

    const res = await fetch(`https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        refresh_token: refreshToken,
        grant_type: "refresh_token"
      })
    });

    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.error_description || data.error || "Microsoft token refresh failed");
      err.code = data.error === "invalid_grant" ? "REVOKED_CONSENT" : "REFRESH_FAILED";
      err.status = res.status;
      throw err;
    }

    return {
      accessToken: data.access_token,
      rotatedRefreshToken: data.refresh_token || null,
      expiresIn: data.expires_in || 3600
    };
  }
  throw new Error(`Unsupported provider: ${provider}`);
}

async function refreshProviderToken(email, tokenEntry) {
  if (!tokenEntry || !tokenEntry.refreshToken) {
    throw new Error("No refresh token available for account");
  }

  const cleanEmail = email.toLowerCase().trim();
  const provider = tokenEntry.provider;

  if (provider === "gmail") {
    const clientId = process.env.GOOGLE_CLIENT_ID || process.env.VITE_GOOGLE_CLIENT_ID || "";
    const clientSecret = process.env.GOOGLE_CLIENT_SECRET || "";
    if (!clientId || !clientSecret) {
      throw new Error("Google OAuth credentials are not configured in environment");
    }

    const res = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        refresh_token: tokenEntry.refreshToken,
        grant_type: "refresh_token"
      })
    });

    const data = await res.json();
    if (!res.ok) {
      tokenEntry.connectionStatus = "error";
      tokenEntry.lastError = data.error_description || data.error || "Token refresh failed";
      persistStoredTokens(mailTokens);
      const err = new Error(data.error_description || data.error || "Google token refresh failed");
      err.code = data.error === "invalid_grant" ? "REVOKED_CONSENT" : "REFRESH_FAILED";
      throw err;
    }

    tokenEntry.accessToken = data.access_token;
    if (data.refresh_token) {
      tokenEntry.refreshToken = data.refresh_token;
    }
    tokenEntry.expiresAt = Date.now() + (data.expires_in || 3600) * 1000;
    tokenEntry.connectionStatus = "connected";
    tokenEntry.lastError = null;
    persistStoredTokens(mailTokens);

    return {
      success: true,
      provider: "gmail",
      expiresIn: data.expires_in || 3600
    };
  } else if (provider === "outlook") {
    const clientId = process.env.MICROSOFT_CLIENT_ID || process.env.AZURE_CLIENT_ID || "";
    const clientSecret = process.env.MICROSOFT_CLIENT_SECRET || process.env.AZURE_CLIENT_SECRET || "";
    const tenantId = process.env.MICROSOFT_TENANT_ID || "common";
    if (!clientId || !clientSecret) {
      throw new Error("Microsoft OAuth credentials are not configured in environment");
    }

    const res = await fetch(`https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        refresh_token: tokenEntry.refreshToken,
        grant_type: "refresh_token"
      })
    });

    const data = await res.json();
    if (!res.ok) {
      tokenEntry.connectionStatus = "error";
      tokenEntry.lastError = data.error_description || data.error || "Token refresh failed";
      persistStoredTokens(mailTokens);
      const err = new Error(data.error_description || data.error || "Microsoft token refresh failed");
      err.code = data.error === "invalid_grant" ? "REVOKED_CONSENT" : "REFRESH_FAILED";
      throw err;
    }

    tokenEntry.accessToken = data.access_token;
    if (data.refresh_token) {
      tokenEntry.refreshToken = data.refresh_token;
    }
    tokenEntry.expiresAt = Date.now() + (data.expires_in || 3600) * 1000;
    tokenEntry.connectionStatus = "connected";
    tokenEntry.lastError = null;
    persistStoredTokens(mailTokens);

    return {
      success: true,
      provider: "outlook",
      expiresIn: data.expires_in || 3600
    };
  } else {
    throw new Error(`Unsupported provider: ${provider}`);
  }
}

app.post("/oauth/exchange-token", async (req, res) => {
  try {
    const { provider, code, codeVerifier, redirectUri } = req.body || {};

    if (!code || !provider) {
      return res.status(400).json({ success: false, error: "Missing required parameters: code or provider" });
    }

    if (provider === "gmail") {
      const clientId = process.env.GOOGLE_CLIENT_ID || process.env.VITE_GOOGLE_CLIENT_ID || "";
      const clientSecret = process.env.GOOGLE_CLIENT_SECRET || "";

      if (!clientId) {
        return res.status(503).json({
          success: false,
          error: "GOOGLE_CLIENT_ID is not configured. Please set GOOGLE_CLIENT_ID in mail-service/.env."
        });
      }

      if (!clientSecret) {
        return res.status(503).json({
          success: false,
          error: "GOOGLE_CLIENT_SECRET is not configured in mail-service/.env. Please paste your Google Client Secret."
        });
      }

      // 1. Exchange code with Google OAuth 2.0 Token Endpoint
      const tokenParams = new URLSearchParams({
        code,
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: redirectUri || "http://localhost:5174/",
        grant_type: "authorization_code"
      });
      if (codeVerifier) {
        tokenParams.set("code_verifier", codeVerifier);
      }

      const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: tokenParams
      });

      const tokenData = await tokenRes.json();
      if (!tokenRes.ok) {
        console.error("[OAuth Exchange] Google error:", tokenData);
        return res.status(400).json({
          success: false,
          error: tokenData.error_description || tokenData.error || "Google token exchange failed"
        });
      }

      // 2. Fetch authenticated profile directly from Google
      const userRes = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` }
      });
      const userData = await userRes.json();

      if (!userData || !userData.email) {
        return res.status(400).json({ success: false, error: "Failed to retrieve verified email from Google" });
      }

      const email = userData.email.toLowerCase().trim();
      setMailToken(email, {
        accessToken: tokenData.access_token,
        refreshToken: tokenData.refresh_token,
        provider: "gmail"
      });

      // 3. Inspect recent incoming messages in real-time
      const scannedMessages = await fetchAndAuditGmailMessages(tokenData.access_token);

      return res.status(200).json({
        success: true,
        provider: "gmail",
        email,
        providerAccountId: userData.id || email,
        scopes: (tokenData.scope || "").split(" "),
        scannedMessages
      });
    }

    if (provider === "outlook") {
      const clientId = process.env.MICROSOFT_CLIENT_ID || process.env.AZURE_CLIENT_ID || "";
      const clientSecret = process.env.MICROSOFT_CLIENT_SECRET || process.env.AZURE_CLIENT_SECRET || "";
      const tenantId = process.env.MICROSOFT_TENANT_ID || "common";

      if (!clientId || !clientSecret) {
        return res.status(503).json({
          success: false,
          error: "MICROSOFT_CLIENT_ID or MICROSOFT_CLIENT_SECRET is not configured in mail-service/.env"
        });
      }

      const tokenParams = new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri || "http://localhost:5174/",
        grant_type: "authorization_code"
      });
      if (codeVerifier) {
        tokenParams.set("code_verifier", codeVerifier);
      }

      const tokenRes = await fetch(`https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: tokenParams
      });

      const tokenData = await tokenRes.json();
      if (!tokenRes.ok) {
        return res.status(400).json({
          success: false,
          error: tokenData.error_description || tokenData.error || "Microsoft token exchange failed"
        });
      }

      const userRes = await fetch("https://graph.microsoft.com/v1.0/me", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` }
      });
      const userData = await userRes.json();
      const rawEmail = userData?.mail || userData?.userPrincipalName;

      if (!rawEmail) {
        return res.status(400).json({ success: false, error: "Failed to retrieve verified email from Microsoft Graph" });
      }

      const email = rawEmail.toLowerCase().trim();
      setMailToken(email, {
        accessToken: tokenData.access_token,
        refreshToken: tokenData.refresh_token,
        provider: "outlook"
      });

      // Fetch and audit latest Outlook messages with read-only permissions
      const scannedMessages = await fetchAndAuditOutlookMessages(tokenData.access_token);

      return res.status(200).json({
        success: true,
        provider: "outlook",
        email,
        providerAccountId: userData.id || email,
        scopes: (tokenData.scope || "").split(" "),
        scannedMessages
      });
    }

    return res.status(400).json({ success: false, error: `Unsupported provider: ${provider}` });
  } catch (err) {
    console.error("[OAuth Exchange] Error:", err.message);
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.post("/oauth/sync-mailbox", async (req, res) => {
  try {
    const { email } = req.body || {};
    const cleanEmail = (email || "").toLowerCase().trim();
    const tokenEntry = mailTokens.get(cleanEmail);

    if (!tokenEntry || !tokenEntry.accessToken) {
      return res.status(200).json({
        success: true,
        count: 0,
        scannedMessages: [],
        message: "No cached token for this session. Connect mailbox to refresh credentials."
      });
    }

    let scans = [];
    try {
      if (tokenEntry.provider === "gmail") {
        scans = await fetchAndAuditGmailMessages(tokenEntry.accessToken);
      } else if (tokenEntry.provider === "outlook") {
        scans = await fetchAndAuditOutlookMessages(tokenEntry.accessToken);
      }
    } catch (fetchErr) {
      if (fetchErr.status === 401 && tokenEntry.refreshToken) {
        // Attempt bounded token refresh
        try {
          await refreshProviderToken(cleanEmail, tokenEntry);
          if (tokenEntry.provider === "gmail") {
            scans = await fetchAndAuditGmailMessages(tokenEntry.accessToken);
          } else {
            scans = await fetchAndAuditOutlookMessages(tokenEntry.accessToken);
          }
        } catch (refreshErr) {
          return res.status(401).json({
            success: false,
            error: "Session expired or consent revoked. Reauthorization required.",
            code: "REAUTHORIZATION_REQUIRED"
          });
        }
      } else {
        throw fetchErr;
      }
    }

    return res.status(200).json({
      success: true,
      count: scans.length,
      scannedMessages: scans
    });
  } catch (err) {
    console.error("[Sync Mailbox] Error:", err.message);
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.post("/oauth/refresh-token", async (req, res) => {
  try {
    const { email } = req.body || {};
    const cleanEmail = (email || "").toLowerCase().trim();
    const tokenEntry = mailTokens.get(cleanEmail);

    if (!tokenEntry || !tokenEntry.refreshToken) {
      return res.status(404).json({
        success: false,
        error: "No refresh token found for this account. Reconnection required.",
        code: "NO_REFRESH_TOKEN"
      });
    }

    const result = await refreshProviderToken(cleanEmail, tokenEntry);
    return res.status(200).json({
      success: true,
      provider: tokenEntry.provider,
      email: cleanEmail,
      refreshed: true,
      expiresIn: result.expiresIn
    });
  } catch (err) {
    const statusCode = err.code === "REVOKED_CONSENT" ? 401 : 500;
    return res.status(statusCode).json({
      success: false,
      error: err.message,
      code: err.code || "REFRESH_FAILED"
    });
  }
});

app.post("/oauth/disconnect", async (req, res) => {
  try {
    const { email } = req.body || {};
    const cleanEmail = (email || "").toLowerCase().trim();

    if (mailTokens.has(cleanEmail)) {
      mailTokens.delete(cleanEmail);
      persistStoredTokens(mailTokens);
    }

    return res.status(200).json({
      success: true,
      disconnected: true,
      email: cleanEmail
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 7. Internal Stateless Mailbox Audit Worker Endpoint (Server-to-Server)
// ---------------------------------------------------------------------------
// Called exclusively by Supabase Edge Functions with X-API-Key.
// Stateless: Uses decrypted refreshToken provided in the authenticated request payload.
// Fetches fresh messages, runs heuristic rules, supports pagination and incremental sync,
// and detects token rotation or revocation without storing credentials on disk.

app.post("/internal/audit-mailbox", async (req, res) => {
  try {
    const { userId, accountId, provider, emailAddress, refreshToken, cursor, maxResults = 20 } = req.body || {};

    if (!provider || !["gmail", "outlook"].includes(provider)) {
      return res.status(400).json({ success: false, error: "Invalid or unsupported provider. Must be 'gmail' or 'outlook'." });
    }
    if (!refreshToken) {
      return res.status(400).json({ success: false, error: "Missing required refreshToken parameter." });
    }
    if (!emailAddress) {
      return res.status(400).json({ success: false, error: "Missing required emailAddress parameter." });
    }

    const cleanEmail = emailAddress.toLowerCase().trim();
    const effectiveLimit = Math.min(50, Math.max(1, parseInt(maxResults, 10) || 20));

    // 1. Refresh access token directly via provider token endpoint
    let refreshResult;
    try {
      refreshResult = await refreshAccessTokenDirect(provider, refreshToken);
    } catch (refErr) {
      if (refErr.code === "REVOKED_CONSENT" || refErr.status === 400 || refErr.status === 401) {
        return res.status(200).json({
          success: false,
          status: "token_revoked",
          error: "Mailbox refresh token has expired or consent was revoked by provider.",
          provider,
          email: cleanEmail
        });
      }
      throw refErr;
    }

    if (!refreshResult || !refreshResult.accessToken) {
      return res.status(502).json({
        success: false,
        status: "provider_error",
        error: "Failed to obtain access token from upstream identity provider.",
        retryable: true
      });
    }

    const accessToken = refreshResult.accessToken;
    const rotatedRefreshToken = refreshResult.rotatedRefreshToken || null;

    // 2. Fetch and audit recent messages from the provider
    let fetchResult;
    if (provider === "gmail") {
      fetchResult = await fetchAndAuditGmailMessages(accessToken, cursor, effectiveLimit);
    } else {
      fetchResult = await fetchAndAuditOutlookMessages(accessToken, cursor, effectiveLimit);
    }

    const scannedMessages = Array.isArray(fetchResult) ? fetchResult : (fetchResult.scannedMessages || []);
    const nextCursor = fetchResult.nextCursor || null;

    return res.status(200).json({
      success: true,
      status: "connected",
      provider,
      email: cleanEmail,
      messagesAudited: scannedMessages.length,
      scannedMessages,
      nextCursor,
      rotatedRefreshToken
    });
  } catch (err) {
    if (err.status === 429) {
      return res.status(429).json({
        success: false,
        status: "rate_limited",
        error: "Upstream provider rate limit reached. Please retry after a brief delay.",
        retryable: true
      });
    }
    console.error("[Internal Audit Worker] Error:", err.message);
    return res.status(502).json({
      success: false,
      status: "provider_error",
      error: `Upstream integration error: ${err.message}`,
      retryable: true
    });
  }
});

// Start listener only when run directly (not during tests)
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`🛡️ ScamShield Mail Service listening on port ${PORT}`);
    console.log(`   SMTP configured: ${mailer.isConfigured()}`);
    console.log(`   API Key required: ${Boolean(API_KEY)}`);
  });
}

module.exports = {
  app,
  mailer,
  rateLimitMap,
  isOriginAllowed,
  requireApiKey,
  validateTokenEncryptionKey,
  getStorageEncryptionKey,
  encryptCachePayload,
  decryptCachePayload,
  encryptTokenV1,
  decryptTokenV1,
  loadStoredTokens,
  persistStoredTokens,
  mailTokens,
  setMailToken,
  refreshProviderToken,
  evaluateEmailRules,
  fetchAndAuditGmailMessages,
  fetchAndAuditOutlookMessages,
  refreshAccessTokenDirect,
  verificationChallenges,
  generateSecureOtp,
  hashOtpCode
};
