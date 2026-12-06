import type { ScanRecord } from "./supabase";

export type SignatureStatusKind = "observed_threat" | "unverified_or_incomplete";
export type SignatureStatusFilter = "all" | SignatureStatusKind;

export interface SignatureOccurrence {
  scanId: string | null;
  scanType: string | null;
  createdAt: string | null;
  target: string | null;
  detectionMethod: string | null;
  riskScore: number | null;
  riskLevel: string | null;
  explanation: string | null;
  evidenceDescription: string | null;
  severity: string | null;
  confidence: number | string | null;
  unverifiedReason: string | null;
  unavailableFields: string[];
}

export interface CategorizedSignature {
  id: string;
  kind: SignatureStatusKind;
  count: number;
  occurrences: SignatureOccurrence[];
  scanIds: string[];
  scanTypes: string[];
  severities: string[];
}

export interface MonitoredSignaturesSummary {
  hasScans: boolean;
  observedThreatSignatures: CategorizedSignature[];
  unverifiedSignatures: CategorizedSignature[];
}

export interface SignatureFilterOptions {
  searchQuery: string;
  statusFilter: SignatureStatusFilter;
  signatureFilter: string;
}

export interface FilteredMonitoredSignatures {
  observed: CategorizedSignature[];
  unverified: CategorizedSignature[];
  totalMatching: number;
  hasActiveFilters: boolean;
}

const UNVERIFIED_INDICATOR_IDS = new Set([
  "UNVERIFIED_EVIDENCE_SOURCE",
  "UNVERIFIED_INCOMPLETE",
  "AI_UNAVAILABLE_FALLBACK",
]);

function trimOrNull(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function validTimestampOrNull(value: unknown): string | null {
  const str = trimOrNull(value);
  if (!str) return null;
  const parsed = Date.parse(str);
  return Number.isNaN(parsed) ? null : str;
}

function extractConfidence(ind: Record<string, unknown>, scan: Record<string, unknown>): number | string | null {
  const raw = ind.confidence ?? scan.confidence ?? scan.model_confidence;
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return raw;
  }
  if (typeof raw === "string" && raw.trim().length > 0) {
    return raw.trim();
  }
  return null;
}

function buildUnverifiedReason(
  isUnverified: boolean,
  explanation: string | null,
  evidenceDescription: string | null,
  signatureId: string
): string | null {
  if (!isUnverified) return null;
  if (explanation === "UNVERIFIED_INCOMPLETE") {
    return "Scan explanation is UNVERIFIED_INCOMPLETE — inspection did not complete.";
  }
  if (explanation === "UNABLE TO INSPECT") {
    return "Scan explanation is UNABLE TO INSPECT — target could not be fully verified.";
  }
  if (explanation) {
    return explanation;
  }
  if (evidenceDescription && evidenceDescription !== signatureId) {
    return evidenceDescription;
  }
  return `Classified as unverified/incomplete because the source emitted ${signatureId} without a confirmed completion reason.`;
}

/**
 * Extracts categorized threat signatures from recorded scans.
 *
 * Aggregation & deduplication rules:
 * 1. Completed scans and unverified/incomplete scans are never mixed; entries are keyed by `${kind}::${signatureId}`.
 * 2. Within a single scan, duplicate identical `(kind, signatureId, evidenceDescription)` indicators are deduplicated
 *    so repeated identical entries in one scan record do not inflate occurrence counts.
 * 3. Counts, scan IDs, timestamps, severity, and confidence are derived strictly from recorded fields without invention.
 */
export function extractMonitoredThreatSignatures(
  scans: ScanRecord[] | null | undefined
): MonitoredSignaturesSummary {
  const safeScans = Array.isArray(scans) ? scans : [];
  const map = new Map<string, CategorizedSignature>();

  for (const s of safeScans) {
    if (!s || !Array.isArray(s.indicators)) continue;
    const scanObj = s as unknown as Record<string, unknown>;
    const scanExplanation = trimOrNull(s.explanation);
    const scanIsUnverified =
      scanExplanation === "UNVERIFIED_INCOMPLETE" || scanExplanation === "UNABLE TO INSPECT";

    const scanId = trimOrNull(s.id);
    const scanType = trimOrNull(s.scan_type);
    const createdAt = validTimestampOrNull(s.created_at);
    const target = trimOrNull(s.normalized_domain) ?? trimOrNull(s.submitted_content);
    const detectionMethod = trimOrNull(s.detection_method);
    const riskScore = typeof s.risk_score === "number" && Number.isFinite(s.risk_score) ? s.risk_score : null;
    const riskLevel = trimOrNull(s.risk_level);

    const seenInScan = new Set<string>();

    for (const ind of s.indicators) {
      if (!ind) continue;
      const indObj = ind as unknown as Record<string, unknown>;
      const rawId = trimOrNull(ind.indicator_type) ?? trimOrNull(ind.description);
      if (!rawId) continue;

      const isUnverified =
        scanIsUnverified ||
        UNVERIFIED_INDICATOR_IDS.has(rawId.toUpperCase()) ||
        /^UNVERIFIED_/i.test(rawId);
      const kind: SignatureStatusKind = isUnverified ? "unverified_or_incomplete" : "observed_threat";

      const evidenceDescription = trimOrNull(ind.description);
      const dedupeKey = `${kind}::${rawId}::${evidenceDescription ?? ""}`;
      if (seenInScan.has(dedupeKey)) continue;
      seenInScan.add(dedupeKey);

      const severity = trimOrNull(ind.severity);
      const confidence = extractConfidence(indObj, scanObj);
      const unverifiedReason = buildUnverifiedReason(isUnverified, scanExplanation, evidenceDescription, rawId);

      const unavailableFields: string[] = [];
      if (!scanId) unavailableFields.push("Scan ID");
      if (!createdAt) unavailableFields.push("Detection timestamp");
      if (confidence === null) unavailableFields.push("Confidence score");
      if (!evidenceDescription && !scanExplanation) unavailableFields.push("Detailed evidence");
      if (isUnverified) unavailableFields.push("Confirmed threat classification");

      const occurrence: SignatureOccurrence = {
        scanId,
        scanType,
        createdAt,
        target,
        detectionMethod,
        riskScore,
        riskLevel,
        explanation: scanExplanation,
        evidenceDescription,
        severity,
        confidence,
        unverifiedReason,
        unavailableFields,
      };

      const bucketKey = `${kind}::${rawId}`;
      const existing = map.get(bucketKey);
      if (existing) {
        existing.occurrences.push(occurrence);
        existing.count = existing.occurrences.length;
        if (scanId && !existing.scanIds.includes(scanId)) {
          existing.scanIds.push(scanId);
        }
        if (scanType && !existing.scanTypes.includes(scanType)) {
          existing.scanTypes.push(scanType);
        }
        if (severity && !existing.severities.includes(severity)) {
          existing.severities.push(severity);
        }
      } else {
        map.set(bucketKey, {
          id: rawId,
          kind,
          count: 1,
          occurrences: [occurrence],
          scanIds: scanId ? [scanId] : [],
          scanTypes: scanType ? [scanType] : [],
          severities: severity ? [severity] : [],
        });
      }
    }
  }

  const all = Array.from(map.values());
  return {
    hasScans: safeScans.length > 0,
    observedThreatSignatures: all.filter((item) => item.kind === "observed_threat"),
    unverifiedSignatures: all.filter((item) => item.kind === "unverified_or_incomplete"),
  };
}

export function filterMonitoredSignatures(
  summary: MonitoredSignaturesSummary,
  options: SignatureFilterOptions
): FilteredMonitoredSignatures {
  const q = options.searchQuery.trim().toLowerCase();
  const hasActiveFilters =
    q.length > 0 || options.statusFilter !== "all" || options.signatureFilter !== "all";

  const matchesSignature = (sig: CategorizedSignature): boolean => {
    if (options.signatureFilter !== "all" && sig.id !== options.signatureFilter) {
      return false;
    }
    if (!q) return true;
    if (sig.id.toLowerCase().includes(q)) return true;
    return sig.occurrences.some((occ) =>
      [
        occ.scanId,
        occ.scanType,
        occ.target,
        occ.evidenceDescription,
        occ.explanation,
        occ.unverifiedReason,
      ]
        .filter((val): val is string => Boolean(val))
        .some((val) => val.toLowerCase().includes(q))
    );
  };

  const observed =
    options.statusFilter === "unverified_or_incomplete"
      ? []
      : summary.observedThreatSignatures.filter(matchesSignature);

  const unverified =
    options.statusFilter === "observed_threat"
      ? []
      : summary.unverifiedSignatures.filter(matchesSignature);

  return {
    observed,
    unverified,
    totalMatching: observed.length + unverified.length,
    hasActiveFilters,
  };
}

export function formatSignatureTimestamp(timestamp: string | null): string {
  if (!timestamp) return "Timestamp unavailable";
  const parsed = Date.parse(timestamp);
  if (Number.isNaN(parsed)) return "Timestamp unavailable";
  return new Date(parsed).toLocaleString([], {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
