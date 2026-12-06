#!/usr/bin/env node
/**
 * ScamShield Phase 5.9 — Staging Isolation Preflight Verifier
 * Verifies staging project reference, environment, HTTPS bridge URL, and secret separation
 * without printing any secret values.
 */

const fs = require("node:fs");
const path = require("node:path");

function main() {
  const prodRefPath = path.join(__dirname, "..", "supabase", ".temp", "project-ref");
  const prodRef = fs.existsSync(prodRefPath) ? fs.readFileSync(prodRefPath, "utf8").trim() : "";
  const stgRef = (process.env.STAGING_SUPABASE_PROJECT_REF || "").trim();
  const stgBridgeUrl = (process.env.SHADOW_BRIDGE_URL || "").trim();
  const stgToken = (process.env.SHADOW_BRIDGE_TOKEN || "").trim();
  const prodToken = (process.env.PROD_SHADOW_BRIDGE_TOKEN || "").trim();
  const envName = (process.env.SHADOW_ENVIRONMENT || "").trim();

  if (!stgRef) {
    console.error("BLOCKED: STAGING_SUPABASE_PROJECT_REF is not set.");
    process.exit(2);
  }
  if (prodRef && stgRef === prodRef) {
    console.error("ABORTED: STAGING_SUPABASE_PROJECT_REF matches production project-ref.");
    process.exit(3);
  }
  if (envName !== "staging") {
    console.error("ABORTED: SHADOW_ENVIRONMENT must equal 'staging'.");
    process.exit(4);
  }
  try {
    const u = new URL(stgBridgeUrl);
    if (u.protocol !== "https:") {
      console.error("ABORTED: Remote staging SHADOW_BRIDGE_URL must use https://.");
      process.exit(5);
    }
  } catch {
    console.error("ABORTED: SHADOW_BRIDGE_URL is invalid or missing.");
    process.exit(6);
  }
  if (!stgToken || stgToken.length < 24 || (prodToken && stgToken === prodToken)) {
    console.error("ABORTED: SHADOW_BRIDGE_TOKEN missing, too short (<24 chars), or reuses production token.");
    process.exit(7);
  }
  console.log("OK: Staging isolation preflight passed (refs distinct, HTTPS bridge, staging-only token).");
}

main();
