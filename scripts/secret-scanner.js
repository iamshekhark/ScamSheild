// ScamShield Automated Release Security Scanner
// Audits release files for forbidden filenames and active credential patterns.
// Zero external dependencies - pure Node.js

const fs = require("node:fs");
const path = require("node:path");

const FORBIDDEN_FILE_PATTERNS = [
  /^\.env(?!(\.[^.]+)?\.example$)/,
  /\.env\.(?!([^.]+\.)?example$).+$/,
  /\.token_cache/,
  /\.key$/,
  /\.pem$/,
  /\.pfx$/,
  /\.p12$/,
  /\.zip$/,
  /\.tar$/,
  /\.gz$/,
  /\.log$/
];

const SECRET_CONTENT_PATTERNS = [
  {
    name: "Private Cryptographic Key",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/
  },
  {
    name: "Google OAuth Client Secret",
    regex: /GOCSPX-[a-zA-Z0-9_-]{20,}/,
    isPlaceholder: (m) => m.toLowerCase().includes("your-") || m.includes("example")
  },
  {
    name: "OpenAI Secret Key",
    regex: /sk-[a-zA-Z0-9]{20,}/,
    isPlaceholder: (m) => m.toLowerCase().includes("your-") || m.includes("example")
  },
  {
    name: "Google Gemini API Key",
    regex: /AIza[0-9A-Za-z-_]{35}/,
    isPlaceholder: (m) => m.toLowerCase().includes("your-") || m.includes("example")
  },
  {
    name: "Live Database URL with Credentials",
    regex: /postgres(?:ql)?:\/\/[a-zA-Z0-9_.-]+:(?!\[YOUR-PASSWORD\]|your-password|password)[^@\s]+@[a-zA-Z0-9_.-]+/i,
    isPlaceholder: (m) => m.includes("[YOUR-PASSWORD]") || m.includes("your-password") || m.includes("example.com")
  },
  {
    name: "Live Supabase JWT Secret",
    regex: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/,
    isPlaceholder: () => false // Any raw signed JWT should never be in clean source release
  }
];

function scanFile(filePath, relPath) {
  const fileName = path.basename(filePath);
  for (const pat of FORBIDDEN_FILE_PATTERNS) {
    // Whitelist traineddata models used for offline client-side OCR
    if (fileName.endsWith(".traineddata.gz") || fileName.endsWith(".traineddata")) {
      continue;
    }
    if (pat.test(fileName)) {
      return {
        valid: false,
        reason: `Forbidden sensitive or archive file type detected: ${relPath}`
      };
    }
  }

  // Skip binary files and compiled WebAssembly bundles from content scan
  const ext = path.extname(filePath).toLowerCase();
  const binaryExts = new Set([".png", ".jpg", ".jpeg", ".ico", ".wasm", ".zip", ".gz"]);
  if (binaryExts.has(ext) || filePath.endsWith(".wasm.js") || fileName.endsWith(".traineddata.gz")) {
    return { valid: true };
  }

  let content;
  try {
    content = fs.readFileSync(filePath, "utf8");
  } catch {
    return { valid: true };
  }

  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const pat of SECRET_CONTENT_PATTERNS) {
      const match = line.match(pat.regex);
      if (match) {
        if (pat.isPlaceholder && pat.isPlaceholder(match[0])) {
          continue;
        }
        return {
          valid: false,
          reason: `Security violation: ${pat.name} detected in ${relPath} on line ${i + 1}. Packaging aborted.`
        };
      }
    }
  }

  return { valid: true };
}

module.exports = { scanFile, FORBIDDEN_FILE_PATTERNS, SECRET_CONTENT_PATTERNS };
