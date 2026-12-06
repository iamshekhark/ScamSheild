export interface DashboardOcrResult {
  extractedText: string;
  qrCode: string | null;
  confidence: number;
  previewUrl: string;
}

const ACCEPTED_IMAGE_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/webp",
  "image/gif",
  "image/bmp",
]);

const MAX_IMAGE_BYTES = 12 * 1024 * 1024;

export function validateImageFile(file: File | null | undefined): string | null {
  if (!file) return "No image file provided.";
  if (!file.type || (!file.type.startsWith("image/") && !ACCEPTED_IMAGE_TYPES.has(file.type))) {
    return `Unsupported file type '${file.type || "unknown"}'. Please drop a PNG, JPEG, WebP, GIF, or BMP image.`;
  }
  if (file.size > MAX_IMAGE_BYTES) {
    return "Image file exceeds maximum size limit (12 MB). Please choose a smaller screenshot.";
  }
  return null;
}

export function cleanOcrText(rawText: string): string {
  if (!rawText) return "";
  return rawText
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.replace(/[ \t]+/g, " ").trim())
    .filter((line) => line.length > 0)
    .join("\n")
    .trim();
}

function fileToCanvas(file: File): Promise<{ canvas: HTMLCanvasElement; previewUrl: string }> {
  const objectUrl = URL.createObjectURL(file);
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      try {
        const canvas = document.createElement("canvas");
        canvas.width = img.naturalWidth || img.width;
        canvas.height = img.naturalHeight || img.height;
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          URL.revokeObjectURL(objectUrl);
          reject(new Error("Canvas 2D context unavailable."));
          return;
        }
        ctx.drawImage(img, 0, 0);
        resolve({ canvas, previewUrl: objectUrl });
      } catch (err) {
        URL.revokeObjectURL(objectUrl);
        reject(err);
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error("Failed to decode image file."));
    };
    img.src = objectUrl;
  });
}

function preprocessCanvasForOcr(sourceCanvas: HTMLCanvasElement): HTMLCanvasElement {
  const srcW = sourceCanvas.width;
  const srcH = sourceCanvas.height;
  if (!srcW || !srcH) return sourceCanvas;

  let scale = 1;
  if (srcW < 1000) {
    scale = Math.min(2.5, 1200 / srcW);
  }
  const maxDim = 2400;
  if (srcW * scale > maxDim || srcH * scale > maxDim) {
    scale = Math.min(maxDim / srcW, maxDim / srcH);
  }

  const scaledW = Math.max(1, Math.round(srcW * scale));
  const scaledH = Math.max(1, Math.round(srcH * scale));
  const pad = 16;

  const outCanvas = document.createElement("canvas");
  outCanvas.width = scaledW + pad * 2;
  outCanvas.height = scaledH + pad * 2;
  const ctx = outCanvas.getContext("2d");
  if (!ctx) return sourceCanvas;

  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, outCanvas.width, outCanvas.height);
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = "high";
  ctx.drawImage(sourceCanvas, pad, pad, scaledW, scaledH);

  const imgData = ctx.getImageData(pad, pad, scaledW, scaledH);
  const data = imgData.data;
  const pixelCount = scaledW * scaledH;

  let lumSum = 0;
  const lums = new Uint8Array(pixelCount);
  for (let i = 0, p = 0; i < data.length; i += 4, p++) {
    const lum = Math.round(0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2]);
    lums[p] = lum;
    lumSum += lum;
  }

  const avgLum = lumSum / Math.max(1, pixelCount);
  const isDarkMode = avgLum < 110;
  const contrast = 1.45;

  for (let i = 0, p = 0; i < data.length; i += 4, p++) {
    let v = isDarkMode ? 255 - lums[p] : lums[p];
    v = Math.round((v - 128) * contrast + 128);
    if (v < 0) v = 0;
    if (v > 255) v = 255;
    data[i] = v;
    data[i + 1] = v;
    data[i + 2] = v;
    data[i + 3] = 255;
  }

  ctx.putImageData(imgData, pad, pad);
  return outCanvas;
}

export async function runDashboardImageOcr(
  file: File,
  onProgress?: (pct: number, status: string) => void
): Promise<DashboardOcrResult> {
  const validationError = validateImageFile(file);
  if (validationError) {
    throw new Error(validationError);
  }

  onProgress?.(10, "Decoding image…");
  const { canvas, previewUrl } = await fileToCanvas(file);

  // Step 1: QR code scan via jsQR (supports dark-mode / inverted QR codes)
  let qrCode: string | null = null;
  try {
    onProgress?.(20, "Scanning for QR codes…");
    const ctx = canvas.getContext("2d");
    if (ctx) {
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const jsqrMod = (await import("jsqr")) as unknown as {
        default?: (data: Uint8ClampedArray, w: number, h: number, opts?: { inversionAttempts?: string }) => { data: string } | null;
      };
      const jsQR = jsqrMod.default || (jsqrMod as unknown as (data: Uint8ClampedArray, w: number, h: number, opts?: { inversionAttempts?: string }) => { data: string } | null);
      if (typeof jsQR === "function") {
        const decoded = jsQR(imgData.data, imgData.width, imgData.height, {
          inversionAttempts: "attemptBoth",
        });
        if (decoded?.data) {
          qrCode = decoded.data;
        }
      }
    }
  } catch (err) {
    console.warn("[DashboardOCR] QR scan skipped:", err);
  }

  // Step 2: Preprocessed OCR via Tesseract.js
  onProgress?.(35, "Enhancing contrast & running OCR…");
  const preprocessedCanvas = preprocessCanvasForOcr(canvas);
  const tesseractMod = (await import("tesseract.js")) as unknown as {
    default?: {
      recognize: (
        image: HTMLCanvasElement | File,
        langs: string,
        opts?: { logger?: (m: { status?: string; progress?: number }) => void }
      ) => Promise<{ data?: { text?: string; confidence?: number } }>;
    };
    recognize?: (
      image: HTMLCanvasElement | File,
      langs: string,
      opts?: { logger?: (m: { status?: string; progress?: number }) => void }
    ) => Promise<{ data?: { text?: string; confidence?: number } }>;
  };
  const Tesseract = tesseractMod.default || tesseractMod;

  if (!Tesseract?.recognize) {
    throw new Error("Tesseract OCR engine failed to load.");
  }

  const primaryRes = await Tesseract.recognize(preprocessedCanvas, "eng", {
    logger: (m) => {
      if (m.status === "recognizing text" && typeof m.progress === "number") {
        onProgress?.(35 + Math.round(m.progress * 50), "Extracting text…");
      }
    },
  });

  let extractedText = cleanOcrText(primaryRes?.data?.text || "");
  let confidence = Math.round(primaryRes?.data?.confidence || 0);

  // Step 3: Fallback to raw canvas if preprocessed pass was weak
  if (confidence < 45 || extractedText.length < 6) {
    onProgress?.(88, "Retrying with original contrast…");
    const rawRes = await Tesseract.recognize(canvas, "eng");
    const rawText = cleanOcrText(rawRes?.data?.text || "");
    const rawConf = Math.round(rawRes?.data?.confidence || 0);
    if (rawText.length > extractedText.length || rawConf > confidence) {
      extractedText = rawText;
      confidence = rawConf;
    }
  }

  onProgress?.(100, "OCR complete");
  return {
    extractedText,
    qrCode,
    confidence,
    previewUrl,
  };
}
