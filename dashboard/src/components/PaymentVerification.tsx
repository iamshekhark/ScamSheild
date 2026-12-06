import React, { useState, useEffect, useRef, useCallback } from "react";
import { supabase } from "../lib/supabase";
import type { PaymentScanRecord } from "../lib/supabase";
import { runDashboardImageOcr, validateImageFile } from "../utils/imageOcr";
import { AiInsightsPanel } from "./AiInsightsPanel";

interface PaymentVerificationProps {
  userId: string;
}

export const PaymentVerification: React.FC<PaymentVerificationProps> = ({ userId }) => {
  const [activeInputTab, setActiveInputTab] = useState<"upi_id" | "payment_url" | "qr_code" | "message" | "screenshot">("upi_id");
  const [inputValue, setInputValue] = useState("");
  const [screenshotFileName, setScreenshotFileName] = useState("");
  const [screenshotFileSize, setScreenshotFileSize] = useState("");
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [decodedQrUri, setDecodedQrUri] = useState<string | null>(null);
  const [ocrConfidence, setOcrConfidence] = useState<number | null>(null);
  const [ocrProgress, setOcrProgress] = useState<number>(0);
  const [ocrRunning, setOcrRunning] = useState(false);
  const [ocrStatus, setOcrStatus] = useState("");
  const [dragState, setDragState] = useState<"idle" | "accept" | "reject">("idle");
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [currentResult, setCurrentResult] = useState<PaymentScanRecord | null>(null);
  const [errorMsg, setErrorMsg] = useState("");

  const [paymentScans, setPaymentScans] = useState<PaymentScanRecord[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const storageKey = `scamshield_gemini_payment_verified_${userId || "anon"}`;
  const [geminiVerifiedById, setGeminiVerifiedById] = useState<Record<string, { status: string; summary: string }>>(() => {
    try {
      const raw = localStorage.getItem(`scamshield_gemini_payment_verified_${userId || "anon"}`);
      return raw ? (JSON.parse(raw) as Record<string, { status: string; summary: string }>) : {};
    } catch {
      return {};
    }
  });
  const [geminiVerifyingId, setGeminiVerifyingId] = useState<string | null>(null);
  const [geminiBatchRunning, setGeminiBatchRunning] = useState(false);

  useEffect(() => {
    try {
      const raw = localStorage.getItem(storageKey);
      setGeminiVerifiedById(raw ? (JSON.parse(raw) as Record<string, { status: string; summary: string }>) : {});
    } catch {
      setGeminiVerifiedById({});
    }
  }, [storageKey]);

  const updateGeminiVerified = (scanId: string, entry: { status: string; summary: string }) => {
    setGeminiVerifiedById((prev) => {
      const next = { ...prev, [scanId]: entry };
      try {
        localStorage.setItem(storageKey, JSON.stringify(next));
      } catch {
        // ignore storage quota errors
      }
      return next;
    });
  };

  const verifySettlementWithGemini = async (scan: PaymentScanRecord) => {
    setGeminiVerifyingId(scan.id);
    try {
      const { data, error } = await supabase.functions.invoke("generate-insights", {
        body: {
          module: scan.input_type === "screenshot" ? "ocr" : "payment",
          verdict: scan.risk_level,
          risk_score: scan.risk_score,
          context_label: scan.normalized_payee || scan.payment_domain || scan.input_type,
          evidence: {
            input_type: scan.input_type,
            normalized_payee: scan.normalized_payee,
            payment_domain: scan.payment_domain,
            payment_status: scan.payment_status,
            explanation: scan.explanation,
            indicators: scan.indicators,
          },
        },
      });
      if (error) throw error;
      const summary =
        (data as { summary?: string; insight?: string; message?: string } | null)?.summary ||
        (data as { insight?: string } | null)?.insight ||
        "Gemini AI verified payment risk indicators.";
      updateGeminiVerified(scan.id, { status: "VERIFIED BY GEMINI", summary });
    } catch (err) {
      updateGeminiVerified(scan.id, {
        status: "GEMINI CHECK FAILED",
        summary: err instanceof Error ? err.message : "Gemini verification unavailable",
      });
    } finally {
      setGeminiVerifyingId(null);
    }
  };

  const verifyAllWithGemini = async () => {
    const targets = paymentScans.filter((s) => !geminiVerifiedById[s.id]);
    if (targets.length === 0) return;
    setGeminiBatchRunning(true);
    for (const s of targets) {
      await verifySettlementWithGemini(s);
    }
    setGeminiBatchRunning(false);
  };

  useEffect(() => {
    loadPaymentScans();
  }, [userId]);

  const loadPaymentScans = async () => {
    setLoadingHistory(true);
    try {
      const { data } = await supabase
        .from("payment_scan_results")
        .select("*")
        .eq("user_id", userId)
        .order("created_at", { ascending: false });

      if (data) {
        setPaymentScans(data as PaymentScanRecord[]);
      }
    } catch (err) {
      console.warn("Failed to load payment scans:", err);
    } finally {
      setLoadingHistory(false);
    }
  };

  const handleVerifyPayment = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg("");
    const clean = inputValue.trim();

    if (!clean) {
      setErrorMsg("Please enter or paste the payment details to scan.");
      return;
    }

    setIsScanning(true);
    try {
      const res = await supabase.functions.invoke("verify-payment-risk", {
        body: {
          content: clean,
          input_type: activeInputTab,
          allow_ai: true,
          userId
        }
      });

      if (res.error) throw res.error;
      if (res.data?.error) throw new Error(res.data.error);

      setCurrentResult(res.data as PaymentScanRecord);
      await loadPaymentScans();
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : "Payment verification failed");
    } finally {
      setIsScanning(false);
    }
  };

  const handleDeleteScan = async (scanId: string) => {
    const { error } = await supabase.from("payment_scan_results").delete().eq("id", scanId);
    if (!error) {
      setPaymentScans((prev) => prev.filter((s) => s.id !== scanId));
      if (currentResult?.id === scanId) setCurrentResult(null);
    } else {
      alert("Error deleting scan record: " + error.message);
    }
  };

  const clearImageSelection = useCallback(() => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setPreviewUrl(null);
    setScreenshotFileName("");
    setScreenshotFileSize("");
    setDecodedQrUri(null);
    setOcrConfidence(null);
    setOcrProgress(0);
    setOcrStatus("");
    if (fileInputRef.current) fileInputRef.current.value = "";
  }, [previewUrl]);

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const processImageFile = useCallback(async (file: File) => {
    const validationErr = validateImageFile(file);
    if (validationErr) {
      setErrorMsg(validationErr);
      return;
    }

    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setScreenshotFileName(file.name || "pasted-screenshot.png");
    setScreenshotFileSize(`${(file.size / 1024).toFixed(1)} KB`);
    setErrorMsg("");
    setCurrentResult(null);
    setDecodedQrUri(null);
    setOcrConfidence(null);
    setOcrRunning(true);
    setOcrProgress(10);
    setOcrStatus("Preprocessing image & scanning QR/OCR…");
    setInputValue("");

    try {
      const res = await runDashboardImageOcr(file, (pct, status) => {
        setOcrProgress(pct);
        setOcrStatus(status);
      });

      setPreviewUrl(res.previewUrl);
      setDecodedQrUri(res.qrCode);
      setOcrConfidence(res.confidence);

      if (activeInputTab === "qr_code" && res.qrCode) {
        setInputValue(res.qrCode);
        setOcrStatus(`Decoded QR URI from ${file.name || "image"}`);
      } else if (res.qrCode && res.extractedText) {
        setInputValue(`[Decoded QR URI]: ${res.qrCode}\n${res.extractedText}`);
        setOcrStatus(`Decoded QR + ${res.extractedText.length} chars (OCR ${res.confidence}%)`);
      } else if (res.qrCode) {
        setInputValue(res.qrCode);
        setOcrStatus(`Decoded QR URI from ${file.name || "image"}`);
      } else if (res.extractedText) {
        setInputValue(res.extractedText);
        setOcrStatus(`Extracted ${res.extractedText.length} chars (OCR ${res.confidence}%)`);
      } else {
        setOcrStatus("No readable text or QR detected. Try a clearer crop or paste text below.");
      }
    } catch (ocrErr: unknown) {
      setOcrStatus("");
      setOcrProgress(0);
      setErrorMsg(
        `OCR extraction failed: ${ocrErr instanceof Error ? ocrErr.message : String(ocrErr)}. Please paste the visible text or URL below.`
      );
    } finally {
      setOcrRunning(false);
    }
  }, [activeInputTab, previewUrl]);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void processImageFile(file);
  };

  const handleDropzoneDragEnter = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    const items = Array.from(e.dataTransfer?.items || []);
    const hasImage = items.length === 0 || items.some((it) => it.type.startsWith("image/") || it.kind === "file");
    setDragState(hasImage ? "accept" : "reject");
  };

  const handleDropzoneDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (dragState === "idle") setDragState("accept");
  };

  const handleDropzoneDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
      setDragState("idle");
    }
  };

  const handleDropzoneDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragState("idle");
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      void processImageFile(file);
      return;
    }
    const imgItem = Array.from(e.dataTransfer?.items || []).find((it) => it.type.startsWith("image/"));
    const itemFile = imgItem?.getAsFile();
    if (itemFile) void processImageFile(itemFile);
  };

  // Support Ctrl+V image paste when QR or Screenshot tab is active
  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      if (activeInputTab !== "screenshot" && activeInputTab !== "qr_code") return;
      const item = Array.from(e.clipboardData?.items || []).find((it) => it.type.startsWith("image/"));
      const file = item?.getAsFile();
      if (file) {
        e.preventDefault();
        void processImageFile(file);
      }
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [activeInputTab, processImageFile]);

  const getScoreBadgeColor = (level: string) => {
    switch (level) {
      case "critical": return "badge-critical";
      case "high": return "badge-high";
      case "medium": return "badge-medium";
      case "low": return "badge-low";
      default: return "badge-safe";
    }
  };

  return (
    <div className="section-container" style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      {/* Header */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ fontSize: "22px", fontWeight: "700", color: "#f8fafc", margin: "0 0 6px 0", display: "flex", alignItems: "center", gap: "10px" }}>
            <span>💳</span> Payment Scam Verification
          </h2>
          <p style={{ color: "#94a3b8", fontSize: "14px", margin: 0, maxWidth: "700px" }}>
            Verify UPI IDs, payment links, QR codes, collect requests, and payment messages before authorizing transfers. ScamShield inspects deception indicators while keeping payment settlement status strictly separate.
          </p>
        </div>
      </div>

      {/* Input Type Tabs */}
      <div className="card" style={{ padding: "20px" }}>
        <div style={{ display: "flex", gap: "8px", borderBottom: "1px solid #334155", paddingBottom: "14px", marginBottom: "18px", overflowX: "auto" }}>
          <button
            type="button"
            className={`btn-subtab ${activeInputTab === "upi_id" ? "active" : ""}`}
            onClick={() => { setActiveInputTab("upi_id"); setInputValue(""); setCurrentResult(null); }}
          >
            🆔 UPI ID / VPA
          </button>
          <button
            type="button"
            className={`btn-subtab ${activeInputTab === "qr_code" ? "active" : ""}`}
            onClick={() => { setActiveInputTab("qr_code"); setInputValue(""); setCurrentResult(null); }}
          >
            🏁 QR Code / URI
          </button>
          <button
            type="button"
            className={`btn-subtab ${activeInputTab === "payment_url" ? "active" : ""}`}
            onClick={() => { setActiveInputTab("payment_url"); setInputValue(""); setCurrentResult(null); }}
          >
            🔗 Payment Link / URL
          </button>
          <button
            type="button"
            className={`btn-subtab ${activeInputTab === "message" ? "active" : ""}`}
            onClick={() => { setActiveInputTab("message"); setInputValue(""); setCurrentResult(null); }}
          >
            💬 SMS / WhatsApp Message
          </button>
          <button
            type="button"
            className={`btn-subtab ${activeInputTab === "screenshot" ? "active" : ""}`}
            onClick={() => { setActiveInputTab("screenshot"); setInputValue(""); setCurrentResult(null); }}
          >
            🖼️ Screenshot / Confirmation
          </button>
        </div>

        {/* Verification Form */}
        <form onSubmit={handleVerifyPayment}>
          {activeInputTab === "upi_id" && (
            <div>
              <label style={{ display: "block", fontSize: "13px", fontWeight: "600", color: "#cbd5e1", marginBottom: "6px" }}>
                Enter UPI Identifier (VPA):
              </label>
              <input
                type="text"
                className="input-field"
                placeholder="e.g. refund-desk-paytm@ybl or merchant@okhdfcbank"
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
              />
              <span style={{ fontSize: "12px", color: "#64748b", marginTop: "4px", display: "block" }}>
                Checks for fake refund handles, brand impersonation, deceptive bank suffixes, and known threat lists.
              </span>
            </div>
          )}

          {activeInputTab === "qr_code" && (
            <div>
              <label style={{ display: "block", fontSize: "13px", fontWeight: "600", color: "#cbd5e1", marginBottom: "6px" }}>
                Drop QR Code Image or Paste Scanned QR URI:
              </label>
              <div
                role="button"
                tabIndex={0}
                onClick={() => fileInputRef.current?.click()}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInputRef.current?.click(); } }}
                onDragEnter={handleDropzoneDragEnter}
                onDragOver={handleDropzoneDragOver}
                onDragLeave={handleDropzoneDragLeave}
                onDrop={handleDropzoneDrop}
                style={{
                  border: `2px dashed ${dragState === "accept" ? "#10b981" : dragState === "reject" ? "#ef4444" : "#334155"}`,
                  background: dragState === "accept" ? "rgba(16, 185, 129, 0.08)" : dragState === "reject" ? "rgba(239, 68, 68, 0.08)" : "rgba(15, 23, 42, 0.55)",
                  borderRadius: "8px",
                  padding: "14px 16px",
                  marginBottom: "10px",
                  textAlign: "center",
                  cursor: "pointer",
                  transition: "all 0.18s ease"
                }}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif,image/bmp"
                  onChange={handleFileUpload}
                  style={{ display: "none" }}
                />
                <div style={{ fontSize: "13px", color: "#cbd5e1", fontWeight: 500 }}>
                  🖼️ Drag &amp; drop a QR image here, <span style={{ color: "#38bdf8", textDecoration: "underline" }}>click to browse</span>, or press <strong>Ctrl+V</strong>
                </div>
                <div style={{ fontSize: "11px", color: "#64748b", marginTop: "3px" }}>
                  Decodes UPI QR codes locally (light &amp; dark mode) · PNG, JPEG, WebP · Max 12 MB
                </div>
              </div>
              {ocrRunning && (
                <div style={{ marginBottom: "10px" }}>
                  <div style={{ height: "4px", background: "#1e293b", borderRadius: "2px", overflow: "hidden" }}>
                    <div style={{ width: `${ocrProgress}%`, height: "100%", background: "#38bdf8", transition: "width 0.2s ease" }} />
                  </div>
                  <span style={{ fontSize: "11px", color: "#38bdf8" }}>{ocrStatus}</span>
                </div>
              )}
              <input
                type="text"
                className="input-field"
                placeholder="e.g. upi://pay?pa=merchant@ybl&pn=Store&am=500&tn=Refund..."
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
              />
              <span style={{ fontSize: "12px", color: "#64748b", marginTop: "4px", display: "block" }}>
                Detects deceptive collect requests, name mismatches, and fraudulent notes asking for UPI PIN entry.
              </span>
            </div>
          )}

          {activeInputTab === "payment_url" && (
            <div>
              <label style={{ display: "block", fontSize: "13px", fontWeight: "600", color: "#cbd5e1", marginBottom: "6px" }}>
                Payment Gateway or Link URL:
              </label>
              <input
                type="text"
                className="input-field"
                placeholder="https://paytm-security-claim.top/order/9482"
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
              />
              <span style={{ fontSize: "12px", color: "#64748b", marginTop: "4px", display: "block" }}>
                Screens for phishing payment gateways, throwaway domains, and fake cashback portals.
              </span>
            </div>
          )}

          {activeInputTab === "message" && (
            <div>
              <label style={{ display: "block", fontSize: "13px", fontWeight: "600", color: "#cbd5e1", marginBottom: "6px" }}>
                Paste SMS, WhatsApp, or Payment Instruction Message:
              </label>
              <textarea
                className="input-field"
                rows={4}
                placeholder="Paste suspicious payment request message (e.g. Electricity bill disconnect threat, lottery prize claim, AnyDesk KYC request)..."
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
              />
            </div>
          )}

          {activeInputTab === "screenshot" && (
            <div>
              <label style={{ display: "block", fontSize: "13px", fontWeight: "600", color: "#cbd5e1", marginBottom: "6px" }}>
                Drag &amp; Drop Payment Screenshot or Paste Confirmation Text:
              </label>
              <div
                role="button"
                tabIndex={0}
                onClick={() => fileInputRef.current?.click()}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInputRef.current?.click(); } }}
                onDragEnter={handleDropzoneDragEnter}
                onDragOver={handleDropzoneDragOver}
                onDragLeave={handleDropzoneDragLeave}
                onDrop={handleDropzoneDrop}
                style={{
                  border: `2px dashed ${dragState === "accept" ? "#10b981" : dragState === "reject" ? "#ef4444" : "#334155"}`,
                  background: dragState === "accept" ? "rgba(16, 185, 129, 0.08)" : dragState === "reject" ? "rgba(239, 68, 68, 0.08)" : "rgba(15, 23, 42, 0.55)",
                  boxShadow: dragState !== "idle" ? `0 0 0 3px ${dragState === "accept" ? "rgba(16, 185, 129, 0.18)" : "rgba(239, 68, 68, 0.18)"}` : "none",
                  borderRadius: "8px",
                  padding: "20px 16px",
                  marginBottom: "12px",
                  textAlign: "center",
                  cursor: "pointer",
                  transition: "all 0.18s ease"
                }}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif,image/bmp"
                  onChange={handleFileUpload}
                  style={{ display: "none" }}
                />
                <div style={{ fontSize: "24px", marginBottom: "6px" }}>📷</div>
                <div style={{ fontSize: "13.5px", color: "#e2e8f0", fontWeight: 600 }}>
                  Drop payment screenshot or QR photo here, or <span style={{ color: "#38bdf8", textDecoration: "underline" }}>click to browse</span>
                </div>
                <div style={{ fontSize: "11.5px", color: "#64748b", marginTop: "4px" }}>
                  PNG · JPEG · WebP · GIF · BMP &nbsp;|&nbsp; Max 12 MB &nbsp;|&nbsp; Press <strong>Ctrl+V</strong> to paste from clipboard
                </div>
              </div>

              {ocrRunning && (
                <div style={{ marginBottom: "10px" }}>
                  <div style={{ height: "4px", background: "#1e293b", borderRadius: "2px", overflow: "hidden" }}>
                    <div style={{ width: `${ocrProgress}%`, height: "100%", background: "#38bdf8", transition: "width 0.2s ease" }} />
                  </div>
                  <div style={{ fontSize: "11.5px", color: "#38bdf8", marginTop: "4px" }}>⏳ {ocrStatus}</div>
                </div>
              )}

              {(previewUrl || screenshotFileName) && !ocrRunning && (
                <div style={{ display: "flex", alignItems: "center", gap: "12px", padding: "10px 12px", background: "#0f172a", border: "1px solid #334155", borderRadius: "8px", marginBottom: "10px" }}>
                  {previewUrl && (
                    <img
                      src={previewUrl}
                      alt="Uploaded screenshot preview"
                      style={{ width: "48px", height: "48px", objectFit: "cover", borderRadius: "6px", border: "1px solid #334155", flexShrink: 0 }}
                    />
                  )}
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontSize: "12.5px", fontWeight: 600, color: "#f8fafc", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {screenshotFileName} {screenshotFileSize ? `(${screenshotFileSize})` : ""}
                    </div>
                    <div style={{ fontSize: "11.5px", color: "#38bdf8", marginTop: "2px" }}>
                      ✓ {ocrStatus || "Image processed"}
                      {decodedQrUri ? " · QR URI decoded" : ""}
                      {ocrConfidence !== null ? ` · Confidence ${ocrConfidence}%` : ""}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={clearImageSelection}
                    title="Remove image"
                    style={{ background: "none", border: "none", color: "#94a3b8", cursor: "pointer", fontSize: "14px", padding: "4px 6px" }}
                  >
                    ✕
                  </button>
                </div>
              )}

              <textarea
                className="input-field"
                rows={3}
                placeholder="Extracted screenshot text or QR URI (e.g., 'Paid ₹5,000 to Store Manager...')"
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
              />
            </div>
          )}

          {errorMsg && (
            <div style={{ marginTop: "12px", padding: "10px 14px", background: "rgba(239, 68, 68, 0.15)", border: "1px solid #ef4444", borderRadius: "6px", color: "#fca5a5", fontSize: "13px" }}>
              ⚠️ {errorMsg}
            </div>
          )}

          <div style={{ marginTop: "16px", display: "flex", justifyContent: "flex-end" }}>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={isScanning}
              style={{ padding: "8px 24px", display: "flex", alignItems: "center", gap: "8px" }}
            >
              {isScanning ? "Analyzing Payment Security..." : "🔍 Verify Payment Security"}
            </button>
          </div>
        </form>
      </div>

      {/* Live Scan Result Card */}
      {currentResult && (
        <div className="card" style={{ padding: "20px", borderLeft: `4px solid ${currentResult.risk_score > 60 ? "#ef4444" : currentResult.risk_score > 20 ? "#f59e0b" : "#10b981"}` }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "12px", marginBottom: "14px" }}>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <span className={`badge ${getScoreBadgeColor(currentResult.risk_level)}`} style={{ textTransform: "uppercase", fontSize: "12px", padding: "4px 10px" }}>
                  {currentResult.risk_level} RISK
                </span>
                <span style={{ fontSize: "18px", fontWeight: "700", color: "#f8fafc" }}>
                  Risk Score: {currentResult.risk_score} / 100
                </span>
                <span style={{ fontSize: "12px", background: "#1e293b", padding: "3px 8px", borderRadius: "4px", color: "#94a3b8" }}>
                  Engine: {currentResult.detection_method.toUpperCase()}
                </span>
              </div>
              {currentResult.normalized_payee && (
                <div style={{ marginTop: "6px", fontSize: "14px", color: "#cbd5e1" }}>
                  <strong>Payee Identifier:</strong> <code style={{ color: "#38bdf8" }}>{currentResult.normalized_payee}</code>
                </div>
              )}
              {currentResult.payment_domain && (
                <div style={{ marginTop: "4px", fontSize: "14px", color: "#cbd5e1" }}>
                  <strong>Domain:</strong> <code style={{ color: "#f59e0b" }}>{currentResult.payment_domain}</code>
                </div>
              )}
            </div>

            {/* Crucial separation between scam risk and payment settlement status */}
            <div style={{ background: "rgba(30, 41, 59, 0.8)", border: "1px solid #334155", borderRadius: "8px", padding: "10px 14px", maxWidth: "340px" }}>
              <div style={{ fontSize: "11px", fontWeight: "700", textTransform: "uppercase", color: "#94a3b8", marginBottom: "4px" }}>
                Settlement Status
              </div>
              <div style={{ fontSize: "13px", fontWeight: "600", color: geminiVerifiedById[currentResult.id]?.status === "VERIFIED BY GEMINI" ? "#34d399" : "#e2e8f0", display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                <span>
                  {geminiVerifiedById[currentResult.id]?.status === "VERIFIED BY GEMINI"
                    ? "✓ VERIFIED BY GEMINI"
                    : `🔒 ${currentResult.payment_status.toUpperCase()}`}
                </span>
                {!geminiVerifiedById[currentResult.id] && (
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ padding: "3px 8px", fontSize: "11px" }}
                    disabled={geminiVerifyingId === currentResult.id}
                    onClick={() => void verifySettlementWithGemini(currentResult)}
                  >
                    {geminiVerifyingId === currentResult.id ? "Verifying…" : "Verify with Gemini"}
                  </button>
                )}
              </div>
              <p style={{ margin: "4px 0 0 0", fontSize: "11px", color: "#94a3b8", lineHeight: "1.4" }}>
                {geminiVerifiedById[currentResult.id]
                  ? geminiVerifiedById[currentResult.id].summary
                  : "Click Verify with Gemini to run AI verification on this payment record."}
              </p>
            </div>
          </div>

          {/* Explanation */}
          <div style={{ background: "#0f172a", borderRadius: "6px", padding: "12px 16px", marginBottom: "14px" }}>
            <p style={{ margin: 0, fontSize: "13px", color: "#e2e8f0", lineHeight: "1.5" }}>
              {currentResult.explanation}
            </p>
          </div>

          {/* Indicators / Evidence */}
          {currentResult.indicators && currentResult.indicators.length > 0 && (
            <div style={{ marginBottom: "14px" }}>
              <h4 style={{ fontSize: "13px", fontWeight: "600", color: "#cbd5e1", margin: "0 0 8px 0" }}>
                Detection Evidence:
              </h4>
              <ul style={{ margin: 0, paddingLeft: "18px", color: "#94a3b8", fontSize: "13px" }}>
                {currentResult.indicators.map((ind, idx) => (
                  <li key={idx} style={{ marginBottom: "4px" }}>
                    <strong style={{ color: "#f8fafc" }}>[{ind.evidence_type}]:</strong> {ind.description}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Recommended Safety Actions */}
          {currentResult.recommended_actions && currentResult.recommended_actions.length > 0 && (
            <div style={{ background: "rgba(16, 185, 129, 0.08)", border: "1px solid rgba(16, 185, 129, 0.2)", borderRadius: "6px", padding: "12px 16px" }}>
              <h4 style={{ fontSize: "13px", fontWeight: "600", color: "#34d399", margin: "0 0 6px 0" }}>
                Recommended Safety Precautions:
              </h4>
              <ul style={{ margin: 0, paddingLeft: "18px", color: "#cbd5e1", fontSize: "13px" }}>
                {currentResult.recommended_actions.map((act, idx) => (
                  <li key={idx} style={{ marginBottom: "3px" }}>{act}</li>
                ))}
              </ul>
            </div>
          )}

          <AiInsightsPanel
            module={activeInputTab === "screenshot" ? "ocr" : "payment"}
            verdict={currentResult.risk_level}
            riskScore={currentResult.risk_score}
            contextLabel={currentResult.id || currentResult.normalized_payee || activeInputTab}
            evidence={{
              input_type: activeInputTab,
              normalized_payee: currentResult.normalized_payee,
              payment_domain: currentResult.payment_domain,
              payment_status: currentResult.payment_status,
              explanation: currentResult.explanation,
              indicators: currentResult.indicators,
              ocr_text: activeInputTab === "screenshot" ? inputValue : undefined,
            }}
          />
        </div>
      )}

      {/* Payment Scan History Table */}
      <div className="card" style={{ padding: "20px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px", marginBottom: "14px" }}>
          <h3 style={{ fontSize: "16px", fontWeight: "700", color: "var(--text-main)", margin: 0 }}>
            Recent Payment Scam Checks
          </h3>
          {paymentScans.length > 0 && (
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: "5px 12px", fontSize: "12px" }}
              disabled={geminiBatchRunning}
              onClick={() => void verifyAllWithGemini()}
            >
              {geminiBatchRunning ? "Verifying with Gemini…" : "Verify All with Gemini"}
            </button>
          )}
        </div>

        {loadingHistory ? (
          <div style={{ textAlign: "center", padding: "24px", color: "#94a3b8" }}>Loading scan records...</div>
        ) : paymentScans.length === 0 ? (
          <div style={{ textAlign: "center", padding: "24px", color: "#64748b", fontSize: "13px" }}>
            No payment scans recorded yet. Enter a UPI ID or payment link above to assess fraud risk.
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
              <thead>
                <tr style={{ borderBottom: "1px solid #334155", color: "#94a3b8", textAlign: "left" }}>
                  <th style={{ padding: "8px 12px" }}>Type</th>
                  <th style={{ padding: "8px 12px" }}>Target / Payee</th>
                  <th style={{ padding: "8px 12px" }}>Risk Score</th>
                  <th style={{ padding: "8px 12px" }}>Settlement Status</th>
                  <th style={{ padding: "8px 12px" }}>Scanned At</th>
                  <th style={{ padding: "8px 12px", textAlign: "right" }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {paymentScans.map((s) => (
                  <tr key={s.id} style={{ borderBottom: "1px solid #1e293b" }}>
                    <td style={{ padding: "10px 12px", textTransform: "uppercase", fontSize: "11px", fontWeight: "700", color: "#38bdf8" }}>
                      {s.input_type}
                    </td>
                    <td style={{ padding: "10px 12px", color: "#f8fafc", maxWidth: "240px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {s.normalized_payee || s.payment_domain || "Instruction payload"}
                    </td>
                    <td style={{ padding: "10px 12px" }}>
                      <span className={`badge ${getScoreBadgeColor(s.risk_level)}`} style={{ fontSize: "11px", padding: "2px 8px" }}>
                        {s.risk_score} / 100 ({s.risk_level.toUpperCase()})
                      </span>
                    </td>
                    <td style={{ padding: "10px 12px", color: "#94a3b8", fontSize: "12px" }}>
                      {geminiVerifiedById[s.id]?.status === "VERIFIED BY GEMINI" ? (
                        <span
                          className="badge badge-safe"
                          title={geminiVerifiedById[s.id].summary}
                          style={{ fontSize: "11px", padding: "2px 8px" }}
                        >
                          ✓ Verified by Gemini
                        </span>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ padding: "3px 9px", fontSize: "11px" }}
                          disabled={geminiVerifyingId === s.id || geminiBatchRunning}
                          onClick={() => void verifySettlementWithGemini(s)}
                        >
                          {geminiVerifyingId === s.id
                            ? "Verifying…"
                            : geminiVerifiedById[s.id]?.status === "GEMINI CHECK FAILED"
                              ? "Retry Gemini"
                              : "Verify with Gemini"}
                        </button>
                      )}
                    </td>
                    <td style={{ padding: "10px 12px", color: "#64748b", fontSize: "12px" }}>
                      {new Date(s.created_at).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                    </td>
                    <td style={{ padding: "10px 12px", textAlign: "right" }}>
                      <button
                        type="button"
                        onClick={() => handleDeleteScan(s.id)}
                        style={{ background: "none", border: "none", color: "#ef4444", cursor: "pointer", fontSize: "13px" }}
                        title="Delete record"
                      >
                        🗑️
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
