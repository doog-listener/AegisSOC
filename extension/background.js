importScripts("policy.js", "media-inspector.js");

/**
 * AegisSOC Edge Interceptor v2.8 — Service Worker (background.js)
 * Features:
 * 1. Hybrid Inspection Pipeline:
 *    - Magic-byte format and extension-mismatch checks
 *    - Bounded visible-token PDF screening (PDFs remain review-only by default)
 *    - Local browser raster entropy/LSB heuristics (no upload when local image APIs are available)
 *    - Hosted ResNet-50 family triage + Grad-CAM for PE samples
 * 2. SHA-256 Verdict + Blob Cache so already-scanned attachments never scan twice.
 * 3. Direct Verified Download Fallback without opening extra tabs.
 */
const API_BASE = "https://teem5002-aegissoc-backend.hf.space";
const MAX_UPLOAD_BYTES = 4 * 1024 * 1024;
const SLICE_HEADER_BYTES = 256 * 1024;

const verdictCache = new Map();
const approvedDownloadUrls = new Map();
const APPROVAL_TTL_MS = 2 * 60 * 1000;

function approveDownloadUrl(url) {
  if (!url || !/^https?:\/\//i.test(url)) return;
  approvedDownloadUrls.set(url, Date.now() + APPROVAL_TTL_MS);
}

function isDownloadUrlApproved(url) {
  if (!url) return false;
  const expiresAt = approvedDownloadUrls.get(url);
  if (!expiresAt || expiresAt <= Date.now()) {
    approvedDownloadUrls.delete(url);
    return false;
  }
  // A user approval is single-use and short-lived.
  approvedDownloadUrls.delete(url);
  return true;
}

function sanitizeDownloadFilename(filename) {
  const safe = String(filename || "unverified.pdf").split(/[\\/]/).pop()
    .replace(/[<>:"|?*\\x00-\\x1F]/g, "_").slice(0, 180);
  return safe || "unverified.pdf";
}

function isSupportedAttachmentUrl(rawUrl) {
  try {
    const url = new URL(rawUrl);
    return url.protocol === "https:" &&
      (url.hostname === "mail.google.com" || url.hostname === "googleusercontent.com" ||
       url.hostname.endsWith(".googleusercontent.com"));
  } catch (error) {
    return false;
  }
}

function base64ToUint8Array(base64) {
  const binaryString = atob(base64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

function uint8ArrayToBase64(uint8Array) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < uint8Array.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, uint8Array.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

async function sha256Hex(uint8Array) {
  const hashBuffer = await crypto.subtle.digest("SHA-256", uint8Array);
  return Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function requiresReview(data) {
  return !globalThis.AegisPolicy || !globalThis.AegisPolicy.isAutoReleaseEligible(data);
}

function hasMagicBytes(bytes, sig) {
  if (!bytes || bytes.length < sig.length) return false;
  for (let i = 0; i < sig.length; i++) {
    if (bytes[i] !== sig[i]) return false;
  }
  return true;
}

/**
 * Deep PDF Structural & Active-Trigger Scanner
 * Inspects PDF documents for weaponized actions (/JavaScript, /OpenAction, /Launch, /EmbeddedFile)
 * and checks whether a Windows PE executable (MZ) is embedded inside the PDF stream.
 */
function inspectPdfBuffer(uint8Array, filename) {
  // Bounded visible-byte scan only; compressed object streams are not decoded.
  const scanLimit = 2 * 1024 * 1024;
  const scanLen = Math.min(uint8Array.length, scanLimit);
  let rawText = "";
  const chunk = 0x8000;
  for (let i = 0; i < scanLen; i += chunk) {
    rawText += String.fromCharCode.apply(null, uint8Array.subarray(i, Math.min(i + chunk, scanLen)));
  }
  const peMarkerIdx = rawText.indexOf("This program cannot be run");
  if (peMarkerIdx !== -1) {
    const mzSearchStart = Math.max(0, peMarkerIdx - 512);
    const mzIdx = rawText.lastIndexOf("MZ", peMarkerIdx);
    if (mzIdx >= mzSearchStart) return { hasEmbeddedExe: true, embeddedExeOffset: mzIdx };
  }
  const tokens = ["/Launch", "/JavaScript", "/JS", "/RichMedia", "/EmbeddedFile", "/SubmitForm", "/GoToR"];
  const autoActions = ["/OpenAction", "/AA"];
  const found = tokens.filter(token => rawText.includes(token));
  const foundAuto = autoActions.filter(token => rawText.includes(token));
  const pageMatches = rawText.match(/\/Type\s*\/Page\b/g);
  const pageCount = pageMatches ? pageMatches.length : 1;
  const severe = found.includes("/Launch") || (foundAuto.length > 0 &&
    (found.includes("/JavaScript") || found.includes("/JS") || found.includes("/EmbeddedFile")));
  let risk = "UNKNOWN";
  let verdict = "NO SELECTED PDF TOKENS FOUND — REVIEW REQUIRED";
  let summary = "No selected indicators were found in the visible PDF bytes. Compressed or obfuscated object streams are not decoded, so this document remains unverified.";
  let action = "HOLD: Complete full-object PDF analysis or independent review before release.";
  if (severe) {
    risk = "CRITICAL";
    verdict = "HIGH-RISK PDF STRUCTURAL INDICATORS";
    summary = "The PDF contains a high-risk combination of selected active-content indicators. This is a structural signal, not proof that an exploit executed.";
    action = "HOLD: Do not open; escalate for full PDF object analysis in an isolated workflow.";
  } else if (found.length > 0 || foundAuto.length > 0) {
    risk = "MEDIUM";
    verdict = "PDF STRUCTURAL INDICATORS — REVIEW";
    summary = "The PDF contains selected structural indicators: " + found.concat(foundAuto).join(", ") + ".";
    action = "HOLD: Verify sender and inspect the document with a full-object PDF parser.";
  }
  return {
    hasEmbeddedExe: false,
    result: {
      filename: filename,
      detected_format: "PDF Document",
      extension_spoofed: false,
      threat_vector: "Vector C (PDF Structural Inspection)",
      verdict: verdict,
      risk_level: risk,
      confidence: null,
      automatic_release_eligible: false,
      triage_status: "REVIEW_REQUIRED",
      inspection_coverage: { original_size_bytes: uint8Array.length, inspected_bytes: scanLen, complete: uint8Array.length <= scanLimit, method: "bounded visible-byte token scan" },
      document_metrics: { page_count_estimate: pageCount, indicators: found.concat(foundAuto), full_object_scan: false, inspection_scope: "Visible PDF bytes only; compressed/obfuscated object streams are not decoded." },
      ai_analysis: { executive_summary: summary, recommended_action: action, threat_severity: risk }
    }
  };
}
async function sendBytesToNeuralBackend(uint8Array, filename, mimeType) {
  const uploadBytes = uint8Array.length > MAX_UPLOAD_BYTES
    ? uint8Array.subarray(0, SLICE_HEADER_BYTES)
    : uint8Array;

  const blob = new Blob([uploadBytes], { type: mimeType || "application/octet-stream" });
  const formData = new FormData();
  formData.append("file", blob, filename || "intercepted_target.bin");
  formData.append("analysis_mode", "auto");

  const response = await fetch(`${API_BASE}/api/analyze`, {
    method: "POST",
    body: formData
  });

  if (!response.ok) {
    const errBody = await response.json().catch(() => ({}));
    throw new Error(errBody.detail || `Backend returned HTTP ${response.status}`);
  }
  return await response.json();
}

async function analyzeBufferWithBackend(uint8Array, filename, mimeType, originalSize = uint8Array.length) {
  const fileHash = await sha256Hex(uint8Array);
  if (verdictCache.has(fileHash)) {
    return verdictCache.get(fileHash);
  }

  const isPdfMagic = hasMagicBytes(uint8Array, [0x25, 0x50, 0x44, 0x46]); // %PDF
  const isPeMagic = hasMagicBytes(uint8Array, [0x4D, 0x5A]); // MZ
  const isPngMagic = hasMagicBytes(uint8Array, [0x89, 0x50, 0x4E, 0x47]); // PNG
  const isJpgMagic = hasMagicBytes(uint8Array, [0xFF, 0xD8, 0xFF]); // JPG
  const isGifMagic = hasMagicBytes(uint8Array, [0x47, 0x49, 0x46, 0x38]); // GIF
  const isBmpMagic = hasMagicBytes(uint8Array, [0x42, 0x4D]); // BMP
  const isWebpMagic = uint8Array.length >= 12 && hasMagicBytes(uint8Array, [0x52, 0x49, 0x46, 0x46]) && hasMagicBytes(uint8Array.subarray(8), [0x57, 0x45, 0x42, 0x50]); // WebP

  let result;

  if (isPdfMagic) {
    // 1. Genuine PDF document -> Run deep PDF structural + embedded-PE inspection
    const pdfInspection = inspectPdfBuffer(uint8Array, filename);
    if (pdfInspection.hasEmbeddedExe) {
      // Extract the hidden Windows PE executable inside the PDF and run ResNet-50 + Grad-CAM!
      const extractedExe = uint8Array.subarray(pdfInspection.embeddedExeOffset);
      result = await sendBytesToNeuralBackend(extractedExe, `${filename}_embedded.exe`, "application/x-msdownload");
      result.extension_spoofed = true;
      result.detected_format = "PDF with Embedded PE Executable";
    } else {
      result = pdfInspection.result;
    }
  } else if (isPeMagic) {
    // PE-family inference requires the hosted ResNet-50 model.
    result = await sendBytesToNeuralBackend(uint8Array, filename, mimeType);
  } else if (isPngMagic || isJpgMagic || isGifMagic || isBmpMagic || isWebpMagic) {
    // Raster images use local browser heuristics; their bytes are not uploaded when supported.
    const detectedFormat = isPngMagic ? "PNG Image" :
      isJpgMagic ? "JPEG Image" :
      isGifMagic ? "GIF Image" :
      isBmpMagic ? "BMP Image" : "WebP Image";
    if (globalThis.AegisMediaInspector) {
      result = await globalThis.AegisMediaInspector.inspectRasterBytes(uint8Array, {
        filename,
        mimeType,
        detectedFormat
      });
    }
    // Fallback only for older worker implementations without OffscreenCanvas support.
    if (!result) result = await sendBytesToNeuralBackend(uint8Array, filename, mimeType);
  } else {
    // Unknown formats are not implicitly safe: hold them for analyst review.
    const fileExt = (filename || "").toLowerCase().split(".").pop();
    const knownButUnsupported = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "js", "ps1", "bat", "zip", "rar", "7z"].includes(fileExt);
    result = {
      filename: filename,
      detected_format: mimeType || "Unknown / Unsupported Format",
      extension_spoofed: knownButUnsupported,
      threat_vector: "Magic-Byte Header Verification",
      verdict: "SUSPICIOUS / UNSUPPORTED FORMAT",
      risk_level: "MEDIUM",
      confidence: null,
      ai_analysis: {
        executive_summary: "The attachment format is not supported by the current inspection engines. It is not marked clean.",
        recommended_action: "Hold the attachment. Add a dedicated parser or inspect it in an isolated environment before release."
      }
    };
  }

  const isLocallyCompleteMedia = result.analysis_source === "local-browser" &&
    result.inspection_coverage && result.inspection_coverage.complete === true &&
    originalSize <= uint8Array.length;
  const isPartialInspection = isPdfMagic
    ? originalSize > 2 * 1024 * 1024
    : (!isLocallyCompleteMedia && (originalSize > MAX_UPLOAD_BYTES || originalSize > uint8Array.length));
  const inspectedBytes = isLocallyCompleteMedia
    ? originalSize
    : isPdfMagic
      ? Math.min(originalSize, 2 * 1024 * 1024)
      : Math.min(originalSize, originalSize > MAX_UPLOAD_BYTES ? SLICE_HEADER_BYTES : uint8Array.length);
  result.inspection_coverage = {
    original_size_bytes: originalSize,
    inspected_bytes: inspectedBytes,
    complete: !isPartialInspection
  };
  if (isPartialInspection && String(result.risk_level || "").toUpperCase() === "LOW") {
    result.risk_level = "UNKNOWN";
    result.verdict = "UNKNOWN / PARTIAL CONTENT INSPECTION";
    result.automatic_release_eligible = false;
    result.triage_status = "REVIEW_REQUIRED";
    result.ai_analysis = result.ai_analysis || {};
    result.ai_analysis.executive_summary = (result.ai_analysis.executive_summary || "Inspection completed.") +
      " Only a bounded portion of this attachment was inspected; the full file is not verified."; 
    result.ai_analysis.recommended_action = "HOLD: Do not release automatically. Re-scan the complete file through a supported full-content path."; 
  }
  verdictCache.set(fileHash, result);
  return result;
}

// 1. Handle IPC requests from content.js
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "AEGIS_ANALYZE_FILE") {
    (async () => {
      try {
        const bytes = base64ToUint8Array(message.base64Data);
        const data = await analyzeBufferWithBackend(bytes, message.filename, message.mimeType, message.originalSize || bytes.length);
        sendResponse({ data });
      } catch (err) {
        sendResponse({ error: err.message });
      }
    })();
    return true;
  }

  if (message.type === "AEGIS_USER_RELEASE_URL") {
    if (!isSupportedAttachmentUrl(message.url)) {
      sendResponse({ error: "Only a held Gmail/Google attachment can be manually released." });
      return false;
    }
    const senderUrl = String(sender && sender.url || "");
    if (!senderUrl.startsWith("https://mail.google.com/")) {
      sendResponse({ error: "Manual PDF release must be requested from the supported Gmail page." });
      return false;
    }
    approveDownloadUrl(message.url);
    chrome.downloads.download({
      url: message.url,
      filename: sanitizeDownloadFilename(message.filename),
      conflictAction: "uniquify",
      saveAs: true
    }, (downloadId) => {
      const error = chrome.runtime.lastError;
      if (error) sendResponse({ error: error.message });
      else sendResponse({ ok: true, downloadId });
    });
    return true;
  }

  if (message.type === "AEGIS_ANALYZE_URL") {
    (async () => {
      try {
        const res = await fetch(message.url, { credentials: "include" });
        if (!res.ok) throw new Error(`Attachment fetch returned HTTP ${res.status}`);
        const arrayBuffer = await res.arrayBuffer();
        const bytes = new Uint8Array(arrayBuffer);
        const contentType = res.headers.get("content-type") || "application/octet-stream";

        // Extract true filename from Content-Disposition header if available
        let resolvedFilename = message.filename;
        const disp = res.headers.get("content-disposition") || "";
        const fnameMatch = disp.match(/filename\*?=(?:UTF-8''|")?([^";\r\n]+)/i);
        if (fnameMatch && fnameMatch[1]) {
          try {
            resolvedFilename = decodeURIComponent(fnameMatch[1].replace(/"/g, "").trim());
          } catch (e) {
            resolvedFilename = fnameMatch[1].replace(/"/g, "").trim();
          }
        }

        const data = await analyzeBufferWithBackend(bytes, resolvedFilename, contentType);
        if (globalThis.AegisPolicy && globalThis.AegisPolicy.isAutoReleaseEligible(data)) {
          approveDownloadUrl(message.url);
          if (res.url) approveDownloadUrl(res.url);
        }

        const base64Data = bytes.length <= 25 * 1024 * 1024 ? uint8ArrayToBase64(bytes) : null;
        sendResponse({ data, base64Data, mimeType: contentType, resolvedFilename });
      } catch (err) {
        sendResponse({ error: err.message });
      }
    })();
    return true;
  }
});

// 2. Browser Download Gate Backstop (Catches any unverified Gmail stream)
chrome.downloads.onDeterminingFilename.addListener((downloadItem) => {
  const url = downloadItem.url || "";
  const finalUrl = downloadItem.finalUrl || "";
  const ref = (downloadItem.referrer || "").toLowerCase();
  const fname = downloadItem.filename || "downloaded_attachment";

  if (url.startsWith("blob:") || finalUrl.startsWith("blob:")) {
    return;
  }

  const isGmailDownload =
    url.includes("mail.google.com") ||
    finalUrl.includes("mail.google.com") ||
    url.includes("googleusercontent.com") ||
    finalUrl.includes("googleusercontent.com") ||
    ref.includes("mail.google.com");

  if (!isGmailDownload) {
    return;
  }

  if (
    isDownloadUrlApproved(url) ||
    isDownloadUrlApproved(finalUrl)
  ) {
    return;
  }

  chrome.downloads.cancel(downloadItem.id, () => {
    chrome.downloads.removeFile(downloadItem.id, () => {
      const _ = chrome.runtime.lastError;
    });
    chrome.downloads.erase({ id: downloadItem.id });
  });

  const targetUrl = finalUrl || url;

  chrome.tabs.query({ url: "https://mail.google.com/*" }, async (tabs) => {
    const activeTab = tabs && tabs[0];
    if (activeTab) {
      chrome.tabs.sendMessage(activeTab.id, {
        type: "AEGIS_BG_SCAN_START",
        filename: fname,
        mimeType: downloadItem.mime || "",
        sizeBytes: downloadItem.totalBytes || 0
      });
    }

    try {
      const res = await fetch(targetUrl, { credentials: "include" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const buf = await res.arrayBuffer();
      const bytes = new Uint8Array(buf);
      const mimeType = res.headers.get("content-type") || downloadItem.mime || "application/octet-stream";

      const verdictData = await analyzeBufferWithBackend(bytes, fname, mimeType);
      if (!requiresReview(verdictData)) {
        approveDownloadUrl(url);
        approveDownloadUrl(finalUrl);
      }

      if (activeTab) {
        const base64Data = globalThis.AegisPolicy && globalThis.AegisPolicy.isAutoReleaseEligible(verdictData) && bytes.length <= 25 * 1024 * 1024
          ? uint8ArrayToBase64(bytes)
          : null;
        chrome.tabs.sendMessage(activeTab.id, {
          type: "AEGIS_BG_SCAN_RESULT",
          filename: fname,
          data: verdictData,
          base64Data: base64Data,
          mimeType: mimeType,
          sourceUrl: targetUrl
        });
      }
    } catch (err) {
      if (activeTab) {
        chrome.tabs.sendMessage(activeTab.id, {
          type: "AEGIS_BG_SCAN_ERROR",
          filename: fname,
          error: err.message
        });
      }
    }
  });
});
