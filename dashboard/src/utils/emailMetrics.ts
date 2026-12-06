export interface EmailMetricScanInput {
  id?: string;
  provider_message_id?: string | null;
  risk_score?: number | null;
  risk_level?: string | null;
  status?: string | null;
  scan_status?: string | null;
}

export interface EmailDashboardMetrics {
  totalAnalyzed: number;
  criticalCount: number;
  highCount: number;
  safeCount: number;
  otherUnclassifiedCount: number;
  excludedFailedOrPendingCount: number;
  duplicateRecordsIgnored: number;
}

/**
 * Computes consistent, mutually exclusive, and exhaustive Gmail/Outlook dashboard metrics.
 * - Excludes failed/pending scans from totalAnalyzed.
 * - Deduplicates by provider_message_id (falling back to id).
 * - Never classifies unknown, null, or 25-49 risk emails as Safe.
 * - Guarantees: criticalCount + highCount + safeCount + otherUnclassifiedCount === totalAnalyzed.
 */
export function computeEmailDashboardMetrics(scans: EmailMetricScanInput[]): EmailDashboardMetrics {
  const seenKeys = new Set<string>();
  let duplicateRecordsIgnored = 0;
  let excludedFailedOrPendingCount = 0;

  let totalAnalyzed = 0;
  let criticalCount = 0;
  let highCount = 0;
  let safeCount = 0;
  let otherUnclassifiedCount = 0;

  for (let i = 0; i < scans.length; i++) {
    const s = scans[i];
    if (!s || typeof s !== "object") continue;

    const status = String(s.scan_status || s.status || "completed").toLowerCase();
    if (status === "failed" || status === "pending" || status === "error") {
      excludedFailedOrPendingCount += 1;
      continue;
    }

    const dedupeKey = s.provider_message_id ? `msg:${s.provider_message_id}` : `id:${s.id || i}`;
    if (seenKeys.has(dedupeKey)) {
      duplicateRecordsIgnored += 1;
      continue;
    }
    seenKeys.add(dedupeKey);

    totalAnalyzed += 1;

    const score = s.risk_score;
    const level = String(s.risk_level || "").toLowerCase();

    if (typeof score === "number" && Number.isFinite(score)) {
      if (score >= 75) {
        criticalCount += 1;
      } else if (score >= 50) {
        highCount += 1;
      } else if (score >= 0 && score < 25 && level !== "unknown" && level !== "unclassified") {
        safeCount += 1;
      } else {
        otherUnclassifiedCount += 1;
      }
    } else {
      otherUnclassifiedCount += 1;
    }
  }

  return {
    totalAnalyzed,
    criticalCount,
    highCount,
    safeCount,
    otherUnclassifiedCount,
    excludedFailedOrPendingCount,
    duplicateRecordsIgnored,
  };
}
