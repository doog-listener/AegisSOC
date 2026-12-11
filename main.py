import io
import os
import re
import threading
from typing import List

from PIL import Image, UnidentifiedImageError
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from starlette.concurrency import run_in_threadpool

from modules.router import inspect_magic_bytes, detect_extension_spoofing
from modules.converter import bytes_to_matrix_image
from modules.classifier import MalwareClassifier
from modules.explainability import generate_gradcam_base64, image_to_base64
from modules.media_inspector import calculate_shannon_entropy, extract_lsb_text


APP_VERSION = "2.7.0"
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_BATCH_FILES = 12
MAX_BATCH_TOTAL_BYTES = 40 * 1024 * 1024
MODEL_LOCK = threading.RLock()

app = FastAPI(
    title="AegisSOC Multi-Vector Threat Detection Engine",
    version=APP_VERSION,
    description=(
        "Execution-free static triage for PE binaries, raster media, and PDF "
        "structural indicators. Confidence bands are triage heuristics, not "
        "a substitute for endpoint quarantine or dynamic analysis."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://aegis-soc-security.vercel.app",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)

classifier = MalwareClassifier(
    model_path="models/resnet50_malware_model.pth",
    classes_path="models/class_names.json",
    confidence_threshold=0.70,
)


def _pdf_structural_scan(file_bytes: bytes, filename: str, spoofed: bool) -> dict:
    """Inspect visible PDF object tokens without executing or rendering the PDF.

    This is a conservative string-level triage heuristic. Compressed object
    streams and obfuscated structures can evade it; a match is not proof that
    a PDF exploit executed.
    """
    if not file_bytes.startswith(b"%PDF-"):
        raise ValueError("The selected document does not contain a valid PDF header.")

    raw = file_bytes.decode("latin-1", errors="ignore")
    tokens = {
        "javascript": bool(re.search(r"/JavaScript\b|/JS\b", raw)),
        "open_action": bool(re.search(r"/OpenAction\b", raw)),
        "additional_action": bool(re.search(r"/AA\b", raw)),
        "launch": bool(re.search(r"/Launch\b", raw)),
        "embedded_file": bool(re.search(r"/EmbeddedFile\b", raw)),
        "rich_media": bool(re.search(r"/RichMedia\b", raw)),
        "submit_form": bool(re.search(r"/SubmitForm\b", raw)),
        "remote_goto": bool(re.search(r"/GoToR\b", raw)),
    }

    markers = [name.replace("_", " ") for name, found in tokens.items() if found]
    auto_open = tokens["open_action"] or tokens["additional_action"]

    embedded_exe = False
    marker_index = raw.find("This program cannot be run")
    if marker_index >= 0:
        embedded_exe = raw.rfind("MZ", max(0, marker_index - 512), marker_index) >= 0

    page_count = len(re.findall(r"/Type\s*/Page\b", raw)) or 1
    severe_combination = (
        tokens["launch"]
        or embedded_exe
        or (auto_open and (tokens["javascript"] or tokens["embedded_file"]))
    )

    if severe_combination:
        risk, verdict = "CRITICAL", "SUSPICIOUS PDF — ACTIVE PAYLOAD INDICATORS"
    elif markers:
        risk, verdict = "MEDIUM", "SUSPICIOUS PDF — STRUCTURAL INDICATORS"
    else:
        risk, verdict = "LOW", "NO HIGH-RISK PDF TOKENS FOUND"

    result = {
        "threat_vector": "Vector C (PDF Structural Inspection)",
        "filename": filename,
        "detected_format": "PDF Document",
        "extension_spoofed": spoofed,
        "verdict": verdict,
        "risk_level": risk,
        "malware_family": None,
        "closest_match_family": None,
        "confidence": None,
        "binary_matrix_base64": None,
        "gradcam_heatmap_base64": None,
        "media_metrics": None,
        "document_metrics": {
            "page_count_estimate": page_count,
            "indicators": markers,
            "embedded_executable_marker": embedded_exe,
            "inspection_scope": "Visible PDF tokens only; compressed/obfuscated objects may not be inspected.",
        },
    }
    result["ai_analysis"] = generate_ai_soc_briefing(result)
    return result


def generate_ai_soc_briefing(triage_data: dict) -> dict:
    vector = triage_data.get("threat_vector", "")
    risk = triage_data.get("risk_level", "LOW")
    spoofed = triage_data.get("extension_spoofed", False)
    points = []
    action = "Hold for analyst review."

    if "Executable" in vector:
        family = triage_data.get("malware_family") or "unknown family"
        confidence = triage_data.get("confidence")
        confidence_text = f"{confidence}% top-family confidence" if confidence is not None else "no model confidence available"

        if risk == "CRITICAL":
            points.append(
                f"The ResNet-50 family classifier produced a high-confidence match to '{family}' ({confidence_text})."
            )
            points.append(
                "Grad-CAM highlights image regions that contributed to the model's family score; it is an attribution map, not proof of malicious code."
            )
            action = (
                "RECOMMENDED: Isolate the sample in a controlled analysis environment, preserve its hash, "
                "and escalate for independent endpoint and sandbox verification."
            )
        elif risk == "MEDIUM":
            points.append(
                f"The executable is in the manual-review band with a top-family score of {confidence_text}."
            )
            action = "RECOMMENDED: Do not execute; verify provenance and obtain a second detection signal."
        else:
            points.append(
                f"The model did not exceed its 70% family-confidence triage threshold ({confidence_text})."
            )
            points.append(
                "This is BENIGN / UNKNOWN triage, not a cryptographic guarantee that the executable is safe."
            )
            action = "RECOMMENDED: Treat as unclassified; verify source and use standard endpoint protection."
    elif "PDF" in vector:
        metrics = triage_data.get("document_metrics") or {}
        indicators = metrics.get("indicators") or []
        if risk == "CRITICAL":
            points.append("The PDF contains high-risk active-content or embedded-executable indicators.")
            action = "RECOMMENDED: Hold the document, do not open it, and escalate for isolated PDF analysis."
        elif risk == "MEDIUM":
            points.append("The PDF contains potentially active or externally linked structural indicators: " + ", ".join(indicators) + ".")
            action = "RECOMMENDED: Hold for analyst review and verify the sender before opening."
        else:
            points.append("No high-risk PDF tokens were found in the visible document bytes.")
            points.append("This limited string-level scan cannot rule out compressed or obfuscated PDF content.")
            action = "RECOMMENDED: Use normal document security controls; this scan alone is not a safety guarantee."
    else:
        metrics = triage_data.get("media_metrics") or {}
        entropy = metrics.get("shannon_entropy", 0.0)
        lsb = metrics.get("lsb_extracted_sample", "")
        if risk == "HIGH":
            points.append(
                f"The image's grayscale pixel entropy is unusually high ({entropy} bits/pixel). "
                "This can occur in compressed, noisy, encrypted, or steganographic content."
            )
            action = "RECOMMENDED: Hold the image for manual inspection and corroborate with a steganalysis tool."
        elif risk == "MEDIUM":
            points.append(
                f"The image's grayscale pixel entropy is elevated ({entropy} bits/pixel); this is a heuristic signal, not a malware verdict."
            )
            action = "RECOMMENDED: Inspect the source and review the LSB sample before release."
        else:
            points.append(
                f"The image's grayscale pixel entropy is {entropy} bits/pixel, below the configured inspection threshold."
            )
            action = "RECOMMENDED: No high-entropy indicator was detected; retain standard attachment precautions."
        if lsb and lsb != "No readable LSB text in sampled pixels.":
            points.append(f"Sampled red-channel LSB output (not validated as a payload): '{lsb[:60]}'.")
    
    if spoofed:
        points.insert(0, "ALERT: The file extension does not agree with its detected content type.")

    return {
        "executive_summary": " ".join(points),
        "recommended_action": action,
        "threat_severity": risk,
    }


def apply_spoofing_severity(result: dict) -> dict:
    """A content/extension mismatch must never remain a benign verdict."""
    if result.get("extension_spoofed") and result.get("risk_level") == "LOW":
        result["risk_level"] = "MEDIUM"
        result["verdict"] = "SUSPICIOUS / EXTENSION SPOOFING"
    result["ai_analysis"] = generate_ai_soc_briefing(result)
    return result

@app.get("/")
async def serve_index():
    if os.path.exists("index.html"):
        return FileResponse("index.html")
    return {
        "status": "online",
        "service": "AegisSOC Multi-Vector Threat Detection Engine",
        "version": APP_VERSION,
        "docs": "/docs",
    }


@app.get("/health")
async def health():
    return {"status": "ok", "service": "AegisSOC", "version": APP_VERSION}


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(status_code=204)


def evaluate_single_file(file_bytes: bytes, filename: str, analysis_mode: str = "auto") -> dict:
    """Run one bounded, zero-execution triage operation."""
    if not file_bytes:
        raise ValueError("Empty file uploaded.")

    route = inspect_magic_bytes(file_bytes)
    spoofed = detect_extension_spoofing(filename, route["type"])

    malimg_hint = any(
        family in (filename or "").lower()
        for family in ("allaple", "yuner", "instantaccess", "vb.at", "lolyda", "fakerean", "c2lop")
    )

    if analysis_mode == "auto":
        selected_type = route["type"]
    elif analysis_mode == "executable":
        if route["type"] == "media" and malimg_hint:
            selected_type = "malimg"
        elif route["type"] == "executable":
            selected_type = "executable"
        else:
            raise ValueError("Vector A requires a valid PE file (MZ + PE header). Use Auto-Detect for this file.")
    elif analysis_mode == "media":
        if route["type"] != "media":
            raise ValueError("Vector B requires a supported PNG, JPEG, GIF, BMP, or WebP image.")
        selected_type = "media"
    elif analysis_mode == "document":
        if route["type"] != "pdf":
            raise ValueError("Vector C requires a PDF document with a %PDF header.")
        selected_type = "pdf"
    else:
        raise ValueError("Unsupported analysis mode. Choose auto, executable, media, or document.")

    if selected_type == "pdf":
        return apply_spoofing_severity(_pdf_structural_scan(file_bytes, filename, spoofed))

    if selected_type == "media":
        entropy, entropy_risk = calculate_shannon_entropy(file_bytes)
        lsb_sample = extract_lsb_text(file_bytes)
        with Image.open(io.BytesIO(file_bytes)) as source:
            source.load()
            media_image = source.convert("RGB")
        media_image = media_image.resize((224, 224))
        media_b64 = image_to_base64(media_image)

        if entropy_risk.startswith("HIGH"):
            risk, verdict = "HIGH", "HIGH-ENTROPY MEDIA — INSPECT"
        elif entropy_risk.startswith("MEDIUM"):
            risk, verdict = "MEDIUM", "SUSPICIOUS MEDIA — REVIEW"
        else:
            risk, verdict = "LOW", "BENIGN MEDIA — NO HIGH-ENTROPY INDICATOR"

        result = {
            "threat_vector": "Vector B (Auxiliary Media Inspection)",
            "filename": filename,
            "detected_format": route["format"],
            "extension_spoofed": spoofed,
            "verdict": verdict,
            "risk_level": risk,
            "malware_family": None,
            "closest_match_family": None,
            "confidence": None,
            "binary_matrix_base64": f"data:image/png;base64,{media_b64}",
            "gradcam_heatmap_base64": None,
            "media_metrics": {
                "shannon_entropy": round(entropy, 4),
                "entropy_risk": entropy_risk,
                "lsb_extracted_sample": lsb_sample,
            },
        }
        return apply_spoofing_severity(result)

    if selected_type in ("executable", "malimg"):
        try:
            if selected_type == "malimg":
                with Image.open(io.BytesIO(file_bytes)) as source:
                    source.load()
                    matrix_image = source.convert("RGB")
            else:
                matrix_image = bytes_to_matrix_image(file_bytes)
        except (UnidentifiedImageError, OSError) as exc:
            raise ValueError(f"Unable to construct a binary texture image: {exc}") from exc

        matrix_b64 = image_to_base64(matrix_image.resize((224, 224)))
        try:
            # Model forward/backward hooks share a single model instance. Lock both
            # calls as one unit so concurrent requests cannot cross-contaminate CAMs.
            with MODEL_LOCK:
                prediction = classifier.predict(matrix_image)
                heatmap_b64 = generate_gradcam_base64(
                    classifier, prediction["tensor"], prediction["pred_idx"], matrix_image
                )
        except Exception as exc:
            raise RuntimeError(f"Model inference or Grad-CAM failed: {type(exc).__name__}: {exc}") from exc

        detected_family = prediction["family"]
        result = {
            "threat_vector": "Executable Binary Analysis",
            "filename": filename,
            "detected_format": route["format"] if selected_type != "malimg" else "MalImg Raster Sample",
            "extension_spoofed": spoofed,
            "verdict": prediction["verdict"],
            "risk_level": prediction["risk_level"],
            "malware_family": detected_family,
            "closest_match_family": detected_family,
            "confidence": round(prediction["confidence"], 2),
            "binary_matrix_base64": f"data:image/png;base64,{matrix_b64}",
            "gradcam_heatmap_base64": f"data:image/png;base64,{heatmap_b64}",
            "media_metrics": None,
            "triage_note": (
                "The score is the model's top softmax family confidence. "
                "The 70%/80% bands are heuristic triage thresholds and are not calibrated malware probabilities."
            ),
        }
        return apply_spoofing_severity(result)

    raise ValueError(
        f"Unsupported file content ({route['format']}). Supported formats: PE, PNG, JPEG, GIF, BMP, WebP, and PDF."
    )


async def read_limited_upload(upload: UploadFile, limit: int = MAX_UPLOAD_BYTES) -> bytes:
    content = await upload.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {limit // (1024 * 1024)} MB upload limit.",
        )
    return content


@app.post("/api/analyze")
async def analyze_file(
    file: UploadFile = File(...),
    analysis_mode: str = Form("auto"),
):
    file_bytes = await read_limited_upload(file)
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Empty file uploaded.")

    try:
        return await run_in_threadpool(
            evaluate_single_file,
            file_bytes,
            file.filename or "unknown_file",
            analysis_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=415, detail=str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {type(exc).__name__}: {exc}")


@app.post("/api/analyze/batch")
async def analyze_batch(
    files: List[UploadFile] = File(...),
    analysis_mode: str = Form("auto"),
):
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded.")
    if len(files) > MAX_BATCH_FILES:
        raise HTTPException(status_code=413, detail=f"Batch limit is {MAX_BATCH_FILES} files.")

    batch_data = []
    total_bytes = 0
    for uploaded_file in files:
        filename = uploaded_file.filename or "unknown_target"
        try:
            file_bytes = await read_limited_upload(uploaded_file)
            total_bytes += len(file_bytes)
            if total_bytes > MAX_BATCH_TOTAL_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"Combined batch size exceeds {MAX_BATCH_TOTAL_BYTES // (1024 * 1024)} MB.",
                )
            if not file_bytes:
                raise ValueError("Empty file uploaded.")

            result = await run_in_threadpool(
                evaluate_single_file, file_bytes, filename, analysis_mode
            )
            metrics = result.get("media_metrics") or {}
            batch_data.append(
                {
                    "filename": result["filename"],
                    "status": "PROCESSED",
                    "threat_vector": result["threat_vector"],
                    "detected_format": result["detected_format"],
                    "extension_spoofed": result["extension_spoofed"],
                    "verdict": result["verdict"],
                    "risk_level": result["risk_level"],
                    "malware_family": result["malware_family"],
                    "confidence": result["confidence"],
                    "shannon_entropy": metrics.get("shannon_entropy"),
                    "error": None,
                }
            )
        except HTTPException:
            raise
        except Exception as exc:
            batch_data.append(
                {
                    "filename": filename,
                    "status": "FAILED",
                    "detected_format": "Not analyzed",
                    "extension_spoofed": False,
                    "verdict": "NOT ANALYZED",
                    "risk_level": "UNKNOWN",
                    "malware_family": None,
                    "confidence": None,
                    "shannon_entropy": None,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )

    return {
        "total_files_analyzed": len(batch_data),
        "processed_files": sum(1 for item in batch_data if item["status"] == "PROCESSED"),
        "failed_files": sum(1 for item in batch_data if item["status"] == "FAILED"),
        "batch_triage_results": batch_data,
    }
