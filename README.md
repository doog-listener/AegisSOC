# AegisSOC — Multi-Vector Threat Detection Engine

AegisSOC is a research prototype for execution-free static triage of Windows PE binaries, raster images, and PDF documents. It combines a ResNet-50 malware-family classifier with Grad-CAM attribution, image entropy and red-channel LSB sampling, PDF token inspection, and a browser attachment gate for Gmail and WhatsApp Web.

> Research prototype notice: AegisSOC is not a replacement for commercial endpoint protection, sandbox detonation, or a production SOC response platform. A LOW result is not a guarantee that a file is safe. The project does not remotely isolate a host or quarantine files on an endpoint.

## Inspection vectors

### Vector A — PE binary family triage

- The router validates the DOS MZ header, PE signature, and PE32 / PE32+ Optional Header magic.
- The first 256 KiB of the ordered byte stream is projected to a grayscale image using a fixed width of 256 pixels, zero-padding only the last row, then resized to 224 × 224 for model inference.
- A fine-tuned ResNet-50 predicts one of the 25 MalImg family labels.
- Grad-CAM over the final residual block provides a spatial attribution overlay for the predicted family.
- Operational confidence bands: 80% or higher = high-confidence family match / critical triage; 70% to below 80% = suspicious / manual review; below 70% = benign / unknown triage.

The displayed percentage is the model's top softmax family confidence. It is not a calibrated probability that the file is malicious. The thresholds are triage heuristics and should be calibrated on a representative benign and malicious validation set before operational use.

### Vector B — Raster media inspection

- PNG, JPEG, GIF, BMP, and WebP files are identified using content signatures.
- Shannon entropy is calculated over the uncompressed grayscale pixel distribution.
- Configured heuristic bands: below 6.8 = low; 6.8–7.5 = moderate; above 7.5 = high entropy.
- The first 2,048 red-channel least-significant bits are sampled and reconstructed as printable ASCII where possible.

High entropy and readable LSB text are indicators for analyst review, not proof of steganography or malware. Normal compressed images can also have high entropy.

### Vector C — PDF structural triage

The web API and browser extension inspect visible PDF bytes for selected indicators such as /JavaScript, /OpenAction, /AA, /Launch, /EmbeddedFile, /RichMedia, /SubmitForm, and /GoToR.

Important limitation: This is a bounded string-level scan. It does not unpack or interpret all compressed PDF object streams, decode every filter, render the document, or emulate a PDF viewer. A clean result means no selected indicator was found in the inspected visible bytes; it does not prove the PDF is safe.

## Browser attachment extension

The Manifest V3 extension targets Gmail and WhatsApp Web. It checks attachment magic bytes, requests supported scans from the AegisSOC API, holds unsupported or partially inspected attachments for review, and exposes an analyst status pill.

The extension is a browser-level prototype. It does not provide operating-system quarantine, endpoint isolation, or enterprise-wide SIEM enforcement. Files larger than the configured scan caps may be only partially inspected and are marked for manual review rather than automatically trusted.

## Architecture

- Frontend: static HTML, CSS, and JavaScript dashboard in index.html, deployable on Vercel.
- API: FastAPI application in main.py with /api/analyze, /api/analyze/batch, and /health.
- Model: PyTorch / Torchvision ResNet-50 and the trained checkpoint under models/.
- Forensics: Pillow, NumPy, byte-signature router, entropy and LSB sampler.
- Extension: Manifest V3 source under extension/.

## Run locally

1. Clone the repository: git clone https://github.com/doog-listener/AegisSOC.git
2. Change to the project directory: cd AegisSOC
3. Create and activate a virtual environment:
   - Windows PowerShell: python -m venv .venv and .venv\Scripts\Activate.ps1
   - macOS / Linux: python3 -m venv .venv and source .venv/bin/activate
4. Install dependencies: python -m pip install --upgrade pip and pip install -r requirements.txt
5. Start the API and dashboard: uvicorn main:app --reload --port 8000

Open the dashboard at http://127.0.0.1:8000, the Swagger docs at http://127.0.0.1:8000/docs, or the API health endpoint at http://127.0.0.1:8000/health.

### API routes

- POST /api/analyze — one upload; form fields: file and analysis_mode (auto, executable, media, or document).
- POST /api/analyze/batch — multiple uploads under the files field.
- Maximum single file size: 20 MiB.
- Batch cap: 12 files and 40 MiB combined.

## Controlled demo samples

Generate deterministic local samples with: python create_test_samples.py

- clean_reference.png — low-entropy image fixture.
- malicious_stego.png — high-entropy image fixture with a known demonstration marker encoded in red-channel LSBs. This is a synthetic test fixture, not a real-world malware sample.
- clean_reference.pdf — a minimal PDF fixture with no selected active-content tokens.
- suspicious_pdf_demo.pdf — a minimal synthetic PDF containing /OpenAction and /JavaScript indicator strings; it is a static test fixture, not an exploit.
- malicious_simulated.exe — an inert PE-shaped fixture with a valid basic PE header and synthetic data. It is not an executable malware sample and must not be described as real malware.

For a repeatable live demo, scan the clean image and LSB image separately, then scan the clean and suspicious PDF fixtures to demonstrate Vector C. Finally scan the inert PE fixture to show the PE route, family score, and Grad-CAM visualization. A model output on a synthetic PE-shaped fixture is illustrative only; it is not a measured malware-detection result.

## Run tests

Install pytest with python -m pip install pytest, then run pytest -q.

The GitHub Actions quality workflow checks Python compilation, unit tests, extension JavaScript syntax, and the dashboard inline JavaScript.

## Security and evaluation notes

- Files are inspected as data; this application does not intentionally execute uploaded binaries.
- A PE-family prediction is not a malware verdict by itself. The family classifier was trained on a closed set and may not generalize to unknown families, benign PE files, or packed binaries.
- Softmax confidence is not calibrated; the 70% / 80% policy requires validation and threshold tuning on an appropriate benign and malicious corpus.
- Report macro-F1, weighted-F1, per-family precision / recall, confusion matrix, ROC / false-positive rates, and inference latency before making performance claims.
- PDF scanning is limited to selected visible tokens; compressed or obfuscated structures may evade it.
- Entropy and LSB sampling are heuristic indicators and can produce false positives / false negatives.
- Browser attachment interception depends on site DOM behavior and browser permissions; it is not a guarantee that every download path can be intercepted.
- Unsupported formats and partial scans are held for manual review instead of automatically marked clean.

## Live deployment

- Frontend: https://aegis-soc-security.vercel.app
- Repository: https://github.com/doog-listener/AegisSOC

The deployed frontend and API must be version-aligned. Confirm the dashboard API status indicator and run a test upload after every deployment.

## License

MIT License. See LICENSE if present in the repository.