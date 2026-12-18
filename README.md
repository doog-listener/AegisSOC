# AegisSOC — Multi-Vector File Inspection Prototype

AegisSOC is a research prototype for static triage of Windows PE binaries, raster images, and PDF documents, with a Manifest V3 browser extension for supported Gmail and WhatsApp Web attachment flows.

> **Important:** AegisSOC is not a production endpoint-protection product. It does not detonate malware, quarantine files at operating-system level, isolate endpoints, or guarantee that a file is safe. A low-risk/no-indicator result means only that the configured checks did not raise an alert in the inspected content.

## What is implemented

### Vector A — PE binary-family triage
- Validates the DOS MZ header, PE signature, and PE32 / PE32+ Optional Header magic.
- Projects up to the first 256 KiB of ordered bytes into a fixed-width 256-pixel grayscale image and resizes it for inference.
- Runs a fine-tuned ResNet-50 classifier over 25 closed-set MalImg family labels.
- Generates Grad-CAM attribution over the final residual block.
- Uses the model's top softmax family score as a triage signal, not as a calibrated probability of maliciousness.
- PE-family outputs are never eligible for automatic browser release; unknown and partial projections require analyst review.

### Vector B — Raster media inspection
- Supports PNG, JPEG, GIF, BMP, and WebP signatures.
- Calculates Shannon entropy over the decoded grayscale pixel distribution.
- Samples up to 2,048 red-channel LSBs for printable text.
- Entropy and readable LSB samples are heuristic indicators, not proof of malware or steganography.
- Edge v2.8.1 decodes supported raster images locally in the browser and computes entropy plus a bounded red-channel LSB sample; image bytes are not sent to the hosted API when the local browser APIs are available.
- The dashboard/API media path decodes each image once and reuses the decoded pixels for entropy, LSB sampling and the preview.
- Only a complete low-risk media inspection with no extension mismatch and no readable LSB sample is eligible for the prototype's low-risk release policy. That is not a guarantee of safety.

### Vector C — PDF structural triage
- Inspects visible PDF bytes for selected tokens such as /JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, /RichMedia, /SubmitForm, and /GoToR.
- The scanner does not decode every filter, parse all compressed object streams, render the document, or emulate a PDF viewer.
- PDF results remain on hold for further review, including when no selected tokens are found. A clean string scan is not proof that a PDF is safe.

### Browser extension
- Manifest V3 source is in the extension directory.
- Targets supported attachment flows on Gmail and WhatsApp Web.
- Uses a shared fail-closed policy: only a backend result explicitly marked eligible, low risk, complete, and without a content/extension mismatch can be automatically released.
- Unsupported, unknown, spoofed, partial, PE-classifier, and PDF string-scan outcomes are held for review.
- Non-critical/unknown PDFs expose a deliberate one-file "Download PDF anyway (unverified)" action after a warning and user confirmation. Complete medium-risk, non-spoofed raster images also expose "Download image anyway (unverified)" because bounded LSB heuristics can flag ordinary images. These are one-file unverified overrides, not clean verdicts; high-risk, spoofed, incomplete and unsupported files remain held.
- Browser DOM changes, permissions, attachment delivery method, service-worker lifecycle, and file-size caps can affect coverage. The extension does not catch every download path.

## Architecture
- Dashboard: static HTML/CSS/JavaScript in index.html.
- API: FastAPI in main.py, with /api/analyze, /api/analyze/batch, and /health.
- Model: PyTorch / Torchvision ResNet-50 and checkpoint under models/.
- Inspection modules: modules/.
- Edge extension: extension/.
- Tests: tests/; CI validates Python syntax/tests, extension syntax/policy, dashboard inline JavaScript, and packages a versioned Edge extension artifact.

## Run locally
1. Clone the repository and enter the project directory.
2. Create and activate a Python virtual environment.
3. Install dependencies with python -m pip install -r requirements.txt.
4. Start the API and dashboard with uvicorn main:app --reload --port 8000.
5. Open http://127.0.0.1:8000, API docs at /docs, or health at /health.

Run tests with python -m pytest -q and node --test tests/extension-policy.test.cjs.
The extension can be loaded unpacked from the extension directory in Edge developer mode for local testing. Do not submit or publish a candidate until the browser integration matrix has passed.

## Controlled demonstration samples
Generate deterministic fixtures with python create_test_samples.py.
- clean_reference.png: low-entropy image fixture.
- malicious_stego.png: synthetic high-entropy image containing a known demo marker in red-channel LSBs; not real malware.
- clean_reference.pdf: minimal PDF fixture with no selected tokens; not proof of safety.
- suspicious_pdf_demo.pdf: synthetic PDF containing selected active-content strings; not an exploit.
- malicious_simulated.exe: inert PE-shaped synthetic fixture; not executable malware and not a measured malware-detection result.

Use these samples to demonstrate what each inspection vector reports. Clearly identify synthetic samples during investor or customer demonstrations.

## Evaluation before performance claims
Before publishing detection-rate or accuracy claims, evaluate on a held-out dataset containing benign files, known malware families, unseen families, packed binaries, and representative formats. Report macro-F1, weighted-F1, per-family precision/recall, confusion matrix, false-positive/false-negative rates, calibration, and p50/p95 inference latency. Do not infer these metrics from synthetic fixtures.

## Production-readiness requirements
The prototype still needs a verified deployment configuration for API authentication, abuse controls, upload retention/logging, monitoring, dependency/model provenance, browser compatibility, and formal security testing. CORS restrictions are not API authentication. An in-process concurrency cap is not a production rate-limit or identity layer. Review hosting-provider logs and retention settings before making zero-retention or confidentiality claims.

## Edge package release
The GitHub Actions quality workflow creates a ZIP as a workflow artifact named aegissoc-edge-v2.8.1. Download and manually inspect that artifact before submitting it to Microsoft Partner Center. The currently published Store release must not be described as version 2.8.0 until Partner Center confirms publication.

## License and third-party materials
No license file or verified license grant for all model weights and datasets was found in the repository during this review. Confirm source-code, model-checkpoint, and dataset redistribution rights before adding a license badge or distributing the weights.

## Project links
- Dashboard: https://aegis-soc-security.vercel.app/
- Repository: https://github.com/doog-listener/AegisSOC
- Microsoft Edge Add-ons listing: https://microsoftedge.microsoft.com/addons/detail/dkkddhfhppmokijklebaipfbpofeidce
