// Cryptographic helpers for Supabase Edge Functions
// Enforces real AES-256-GCM authenticated encryption for OAuth refresh tokens and secrets
// Hardened in Phase 2: Dedicated 32-byte (64-hex) TOKEN_ENCRYPTION_KEY required. Zero insecure fallbacks.

const HEX_KEY_REGEX = /^[0-9a-fA-F]{64}$/;

function getEnvVar(name: string): string | undefined {
  // Supports Deno.env and process.env
  try {
    if (typeof Deno !== "undefined" && Deno.env) {
      return Deno.env.get(name);
    }
  } catch {}
  try {
    if (typeof process !== "undefined" && process.env) {
      return process.env[name];
    }
  } catch {}
  return undefined;
}

/**
 * Validates that the provided encryption key is exactly 32 bytes (64 hexadecimal characters).
 * Throws a critical security exception if missing, malformed, or insecure.
 */
export function validateEncryptionKey(key?: string | null): string {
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

function getEncryptionSecret(): string {
  const key = getEnvVar("TOKEN_ENCRYPTION_KEY");
  return validateEncryptionKey(key);
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function getCryptoKey(hexSecret?: string, useShaFallback = false): Promise<CryptoKey> {
  const validHex = validateEncryptionKey(hexSecret || getEncryptionSecret());
  const subtle = globalThis.crypto?.subtle || (typeof crypto !== "undefined" ? crypto.subtle : null);
  if (!subtle) {
    throw new Error("CRITICAL_SECURITY_ERROR: WebCrypto API (crypto.subtle) is unavailable in current runtime.");
  }

  if (useShaFallback) {
    const enc = new TextEncoder();
    const hash = await subtle.digest("SHA-256", enc.encode(validHex));
    return subtle.importKey("raw", hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  const rawBytes = hexToBytes(validHex);
  return subtle.importKey("raw", rawBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

/**
 * Encrypts a plaintext string using AES-256-GCM with a fresh 96-bit random IV per operation.
 * Returns formatted ciphertext: "enc:v1:<iv_hex>:<ciphertext_hex>"
 * Never logs plaintext, keys, or ciphertexts.
 */
export async function encryptToken(plaintext: string, overrideKey?: string): Promise<string> {
  if (!plaintext) return "";
  const key = await getCryptoKey(overrideKey);
  const subtle = globalThis.crypto?.subtle || (typeof crypto !== "undefined" ? crypto.subtle : null);
  if (!subtle) {
    throw new Error("CRITICAL_SECURITY_ERROR: WebCrypto API is unavailable.");
  }

  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const encoded = new TextEncoder().encode(plaintext);

  const encryptedBuffer = await subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoded
  );

  const ivHex = Array.from(iv)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const cipherHex = Array.from(new Uint8Array(encryptedBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return `enc:v1:${ivHex}:${cipherHex}`;
}

/**
 * Decrypts an AES-256-GCM ciphertext created by encryptToken.
 * Validates envelope structure and authenticates the GCM tag.
 * Preserves backward compatibility with legacy enc:v1 values while strictly rejecting
 * unencrypted or wrong-key inputs.
 */
export async function decryptToken(encryptedString: string, overrideKey?: string): Promise<string> {
  if (!encryptedString) return "";

  if (!encryptedString.startsWith("enc:v1:")) {
    throw new Error(
      "CRITICAL_SECURITY_ERROR: Unencrypted or malformed token rejected. All tokens must be encrypted with AES-256-GCM."
    );
  }

  const parts = encryptedString.split(":");
  if (parts.length !== 4) {
    throw new Error("CRITICAL_SECURITY_ERROR: Invalid encrypted token envelope structure.");
  }

  const ivHex = parts[2];
  const cipherHex = parts[3];

  const ivMatches = ivHex.match(/.{1,2}/g);
  const cipherMatches = cipherHex.match(/.{1,2}/g);
  if (!ivMatches || !cipherMatches || ivMatches.length !== 12) {
    throw new Error("CRITICAL_SECURITY_ERROR: Malformed hex in encrypted token envelope.");
  }

  const iv = new Uint8Array(ivMatches.map((byte) => parseInt(byte, 16)));
  const ciphertext = new Uint8Array(cipherMatches.map((byte) => parseInt(byte, 16)));

  const subtle = globalThis.crypto?.subtle || (typeof crypto !== "undefined" ? crypto.subtle : null);
  if (!subtle) {
    throw new Error("CRITICAL_SECURITY_ERROR: WebCrypto API is unavailable.");
  }

  // 1. Primary decryption with direct 32-byte key material
  try {
    const primaryKey = await getCryptoKey(overrideKey, false);
    const decryptedBuffer = await subtle.decrypt(
      { name: "AES-GCM", iv },
      primaryKey,
      ciphertext
    );
    return new TextDecoder().decode(decryptedBuffer);
  } catch {
    // 2. Legacy fallback: Try SHA-256 key derivation on current key if primary failed
    try {
      const fallbackKey = await getCryptoKey(overrideKey, true);
      const fallbackBuffer = await subtle.decrypt(
        { name: "AES-GCM", iv },
        fallbackKey,
        ciphertext
      );
      return new TextDecoder().decode(fallbackBuffer);
    } catch {
      // 3. Controlled dual-key migration: Try explicitly configured LEGACY_TOKEN_ENCRYPTION_KEY if present
      const legacyHex = !overrideKey ? getEnvVar("LEGACY_TOKEN_ENCRYPTION_KEY") : undefined;
      if (legacyHex && HEX_KEY_REGEX.test(legacyHex.trim())) {
        try {
          const legacyPrimary = await getCryptoKey(legacyHex, false);
          const buf = await subtle.decrypt({ name: "AES-GCM", iv }, legacyPrimary, ciphertext);
          return new TextDecoder().decode(buf);
        } catch {
          try {
            const legacySha = await getCryptoKey(legacyHex, true);
            const buf = await subtle.decrypt({ name: "AES-GCM", iv }, legacySha, ciphertext);
            return new TextDecoder().decode(buf);
          } catch {
            // fall through to standard authentication failure
          }
        }
      }
      // All attempts failed: surface original authentication failure without revealing key
      throw new Error("CRITICAL_SECURITY_ERROR: Decryption failed. Authentication tag mismatch or incorrect key.");
    }
  }
}
