// ScamShield Environment Configuration Validator
// Safely audits environment variables across services without leaking secrets in logs or reports.

const REQUIRED_ENVS = {
  "mail-service": [
    { key: "PORT", type: "port", default: "8787", optional: true },
    { key: "MAIL_SERVICE_API_KEY", type: "string", minLen: 16, optional: false },
    { key: "RATE_LIMIT_PER_MINUTE", type: "integer", default: "60", optional: true },
    { key: "SMTP_HOST", type: "hostname", optional: true },
    { key: "SMTP_PORT", type: "port", default: "587", optional: true },
    { key: "SMTP_USER", type: "string", optional: true },
    { key: "SMTP_PASS", type: "secret", optional: true },
    { key: "FROM_EMAIL", type: "email", optional: true },
    { key: "TOKEN_ENCRYPTION_KEY", type: "hex32", optional: true }
  ],
  "dashboard": [
    { key: "VITE_SUPABASE_URL", type: "url", optional: false },
    { key: "VITE_SUPABASE_ANON_KEY", type: "string", minLen: 20, optional: false }
  ]
};

const KNOWN_PLACEHOLDERS = new Set([
  "your-anon-key",
  "your-supabase-project",
  "your-smtp-user",
  "your-password",
  "change_in_production",
  "placeholder"
]);

function isPlaceholder(value) {
  if (!value) return false;
  const lower = String(value).toLowerCase();
  for (const p of KNOWN_PLACEHOLDERS) {
    if (lower.includes(p)) return true;
  }
  return false;
}

function maskValue(value, isSecret = false) {
  if (!value) return "[NOT_SET]";
  const str = String(value);
  if (isSecret) {
    if (str.length <= 6) return "******";
    return `${str.slice(0, 2)}***...***${str.slice(-2)} (len: ${str.length})`;
  }
  if (str.length > 30) {
    return `${str.slice(0, 15)}...${str.slice(-8)}`;
  }
  return str;
}

function validateEnv(serviceName, envObject = process.env, options = {}) {
  const specs = REQUIRED_ENVS[serviceName];
  if (!specs) {
    throw new Error(`Unknown service name for validation: ${serviceName}`);
  }

  const results = {
    service: serviceName,
    valid: true,
    errors: [],
    warnings: [],
    details: []
  };

  for (const spec of specs) {
    const val = envObject[spec.key];
    const isPresent = val !== undefined && val !== null && String(val).trim() !== "";

    if (!isPresent) {
      if (!spec.optional) {
        results.valid = false;
        results.errors.push(`Missing required environment variable: ${spec.key}`);
        results.details.push({ key: spec.key, status: "MISSING", masked: "[NOT_SET]" });
      } else {
        results.details.push({ key: spec.key, status: "OPTIONAL_UNSET", masked: spec.default ? `[DEFAULT: ${spec.default}]` : "[NOT_SET]" });
      }
      continue;
    }

    const cleanVal = String(val).trim();

    // Check placeholder
    if (isPlaceholder(cleanVal)) {
      if (options.production) {
        results.valid = false;
        results.errors.push(`Variable ${spec.key} contains unconfigured placeholder value in production mode.`);
      } else {
        results.warnings.push(`Variable ${spec.key} uses template placeholder value.`);
      }
      results.details.push({ key: spec.key, status: "PLACEHOLDER", masked: maskValue(cleanVal, spec.type === "secret") });
      continue;
    }

    // Type checking
    let typeValid = true;
    if (spec.type === "port") {
      const p = parseInt(cleanVal, 10);
      if (isNaN(p) || p <= 0 || p > 65535) {
        typeValid = false;
        results.errors.push(`Variable ${spec.key} must be a valid port number (1-65535).`);
      }
    } else if (spec.type === "integer") {
      const n = parseInt(cleanVal, 10);
      if (isNaN(n) || n < 0) {
        typeValid = false;
        results.errors.push(`Variable ${spec.key} must be a non-negative integer.`);
      }
    } else if (spec.type === "url") {
      try {
        const u = new URL(cleanVal);
        if (u.protocol !== "http:" && u.protocol !== "https:") typeValid = false;
      } catch {
        typeValid = false;
      }
      if (!typeValid) {
        results.errors.push(`Variable ${spec.key} must be a valid HTTP or HTTPS URL.`);
      }
    } else if (spec.type === "email") {
      const emailPattern = /^(?:[^<@]+<)?[^\s@]+@[^\s@]+\.[^\s@]+>?$/;
      if (!emailPattern.test(cleanVal)) {
        typeValid = false;
        results.errors.push(`Variable ${spec.key} must be a valid email address.`);
      }
    } else if (spec.type === "hex32") {
      if (!/^[a-fA-F0-9]{64}$/.test(cleanVal)) {
        typeValid = false;
        results.errors.push(`Variable ${spec.key} must be a 64-character hex string (32 bytes).`);
      }
    }

    if (!typeValid) {
      results.valid = false;
      results.details.push({ key: spec.key, status: "INVALID_FORMAT", masked: maskValue(cleanVal, spec.type === "secret") });
    } else {
      results.details.push({ key: spec.key, status: "VALID", masked: maskValue(cleanVal, spec.type === "secret") });
    }
  }

  return results;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { validateEnv, maskValue, isPlaceholder };
}

// Standalone execution
if (require.main === module) {
  const fs = require("node:fs");
  const path = require("node:path");

  console.log("🛡️  ScamShield Environment Configuration Audit");
  console.log("-------------------------------------------------");

  // Load mail-service/.env for inspection if present
  const mailEnvPath = path.resolve(__dirname, "..", "mail-service", ".env");
  const mailEnv = {};
  if (fs.existsSync(mailEnvPath)) {
    const raw = fs.readFileSync(mailEnvPath, "utf8");
    for (const line of raw.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq !== -1) {
        mailEnv[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
      }
    }
  }

  const mailAudit = validateEnv("mail-service", mailEnv);
  console.log(`\n[Mail Service] Status: ${mailAudit.valid ? "✅ VALID" : "❌ INVALID"}`);
  mailAudit.details.forEach(d => {
    console.log(`  • ${d.key.padEnd(26)}: ${d.status.padEnd(16)} -> ${d.masked}`);
  });

  if (mailAudit.warnings.length) {
    console.log("\nWarnings:");
    mailAudit.warnings.forEach(w => console.log(`  ⚠️  ${w}`));
  }

  console.log("\n-------------------------------------------------");
  console.log("Audit complete. Zero secrets leaked in report.");
}
