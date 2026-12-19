<div align="center">

<a href="https://aegis-soc-security.vercel.app/">
  <img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:020617,38:0F766E,72:2563EB,100:7C3AED&height=235&section=header&text=AegisSOC&fontSize=78&fontColor=E2E8F0&animation=twinkling&fontAlignY=37&desc=Multi-Vector%20Static%20Threat%20Triage&descAlignY=59&descSize=18" alt="AegisSOC animated gradient banner"/>
</a>

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=16&duration=2600&pause=900&color=22D3EE&center=true&vCenter=true&width=850&lines=PE+%E2%80%A2+Raster+Image+%E2%80%A2+PDF+Inspection;Explainable+ResNet-50+%2B+Grad-CAM;Edge+attachment+review+for+Gmail+%26+WhatsApp+Web" alt="Animated project tagline"/>

<p>
  <a href="https://aegis-soc-security.vercel.app/"><img src="https://img.shields.io/badge/OPEN%20DASHBOARD-0F766E?style=for-the-badge&logo=vercel&logoColor=white" alt="Open dashboard"/></a>
  <a href="https://teem5002-aegissoc-backend.hf.space/docs"><img src="https://img.shields.io/badge/EXPLORE%20API-2563EB?style=for-the-badge&logo=fastapi&logoColor=white" alt="Explore API"/></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/VIEW%20ARCHITECTURE-7C3AED?style=for-the-badge&logo=mermaid&logoColor=white" alt="View architecture"/></a>
</p>

<p>
  <img src="https://img.shields.io/github/stars/doog-listener/AegisSOC?style=for-the-badge&logo=github&label=STARS&color=7C3AED" alt="GitHub stars"/>
  <img src="https://img.shields.io/github/forks/doog-listener/AegisSOC?style=for-the-badge&logo=git&label=FORKS&color=2563EB" alt="GitHub forks"/>
  <img src="https://img.shields.io/github/last-commit/doog-listener/AegisSOC?style=for-the-badge&logo=github&color=0F766E" alt="Last commit"/>
  <img src="https://img.shields.io/github/actions/workflow/status/doog-listener/AegisSOC/quality.yml?branch=main&style=for-the-badge&logo=githubactions&label=CI" alt="CI status"/>
</p>

</div>

---



> [!IMPORTANT]
> **AegisSOC is a research prototype, not a production antivirus or endpoint-protection product.** It performs static triage only. It does not execute or detonate files, provide operating-system quarantine, isolate devices, or guarantee that a file is safe. Treat every result as one signal in a wider security workflow.

## The idea, in 30 seconds

Files arrive through everyday channels. Their names and extensions do not always tell the truth, and different file types need different inspection techniques.

AegisSOC brings three focused checks into one workflow:

| Inspection path | What it looks at | Main technique |
| --- | --- | --- |
| **Vector A · PE files** | Windows executable structure and known family patterns | Byte-to-image projection, ResNet-50 family classification, Grad-CAM attribution |
| **Vector B · Images** | Raster image pixel statistics and a small hidden-bit sample | Shannon entropy and red-channel LSB heuristic |
| **Vector C · PDFs** | Selected PDF active-content and embedded-file markers | Visible-byte token inspection |

The goal is simple: **show what was inspected, explain what raised attention, and make uncertainty visible.**

## What AegisSOC includes

### 01 — PE binary-family triage

For supported Windows PE files, the backend checks the DOS MZ header, PE signature, and PE32/PE32+ optional-header magic. It converts the first **256 KiB** of ordered bytes into a fixed-width grayscale projection, runs a fine-tuned **ResNet-50** classifier over **25 MalImg family labels**, and generates a **Grad-CAM attribution map**.

The model's top softmax score is a family-match signal, **not a calibrated probability that a file is malicious**. Current confidence bands are heuristic: below 70% is UNKNOWN, 70–79.99% is a review candidate, and 80% or above is a high-confidence family match that still requires review. PE results are not automatically released by the browser policy.

### 02 — Raster image inspection

For supported PNG, JPEG, GIF, BMP, and WebP images, AegisSOC calculates Shannon entropy from the decoded grayscale pixel distribution, samples up to 2,048 red-channel least-significant bits (LSBs), looks for printable text in that bounded sample, and checks whether the file extension agrees with its detected content type.

The Edge extension performs this raster inspection locally when the browser provides the required image APIs. It can use the hosted analysis path as a fallback in browsers that do not. The dashboard/API performs the corresponding inspection on the backend.

**Important:** High entropy and readable LSB text are heuristics. Ordinary photographs, screenshots, gradients, and compressed images can trigger them. They are not proof of malware or steganography.

### 03 — PDF structural triage

The PDF scanner looks for selected visible-byte markers, including /JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, /RichMedia, /SubmitForm, and /GoToR.

This is a bounded string-level check, not a full PDF parser. It does not decode every compressed object stream, emulate a PDF reader, or prove that a document is safe. A PDF with no selected visible markers remains **unverified** and requires review.

### 04 — Browser attachment review

The Manifest V3 Edge extension targets supported attachment flows on **Gmail** and **WhatsApp Web**. It can inspect supported attachment bytes, show a verdict panel, and hold files that do not meet the explicit low-risk release policy.

For transparency, the extension offers a user-confirmed, one-file **unverified download** action for eligible non-critical PDF findings and complete, non-spoofed medium-risk raster-image findings. This action does not change the verdict to clean and does not approve future files. High-risk, spoofed, incomplete, and unsupported cases remain held.

Browser site changes, attachment delivery paths, service-worker lifecycle, file-size limits, and permissions can affect coverage. The extension does not inspect every message or every browser download.

## How the pieces connect

~~~mermaid
flowchart TD
    A["File or browser attachment"] --> B["Content signature + extension check"]
    B --> C{"Detected content"}
    C -->|Windows PE| D["Vector A: byte projection"]
    D --> E["ResNet-50 family score"]
    E --> F["Grad-CAM attribution"]
    C -->|PNG / JPEG / GIF / BMP / WebP| G["Vector B: raster pixels"]
    G --> H["Entropy + bounded LSB sample"]
    C -->|PDF| I["Vector C: visible PDF tokens"]
    F --> J["Evidence + coverage + review status"]
    H --> J
    I --> J
    J --> K["Shared browser release policy"]
    K --> L["Dashboard / Edge review panel"]
~~~
The dashboard sends supported uploads to the FastAPI backend. The Edge extension performs some checks locally and calls the backend for PE-family inference or fallback analysis where required. See [the architecture guide](docs/ARCHITECTURE.md) for the component-by-component flow.

## Understand the result before acting

| Result | Meaning | Suggested next step |
| --- | --- | --- |
| HIGH / CRITICAL | A high-risk configured signal or combination was found | Keep the file held and investigate independently |
| MEDIUM | A heuristic or family-match signal needs review | Review the evidence and source before deciding |
| UNKNOWN | The scanner did not have enough evidence to classify the file | Do not interpret this as benign; use another analysis path |
| LOW / no configured indicator | The configured checks did not raise an indicator in the inspected content | This is not a safety guarantee; retain normal security controls |

A result can also include inspection coverage, extension mismatch, model confidence, Grad-CAM attribution, and automatic-release eligibility. A low risk label alone is not enough. More detail: [Result interpretation and limitations](docs/RESULTS_AND_LIMITATIONS.md).

## Run it locally

Requirements: Python 3.11 (used by CI), Node.js 20 (extension tests), Git, and the model checkpoint/class list already present in models/.

    git clone https://github.com/doog-listener/AegisSOC.git
    cd AegisSOC
    python -m venv .venv

Activate the environment:

    # Windows PowerShell
    .venv\Scripts\Activate.ps1

    # macOS / Linux
    source .venv/bin/activate

Install dependencies and start FastAPI:

    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    uvicorn main:app --reload --port 8000

Open the dashboard/API root at http://127.0.0.1:8000, interactive API docs at http://127.0.0.1:8000/docs, or the health check at http://127.0.0.1:8000/health.

The Hugging Face Space uses app.py as its Gradio/FastAPI launcher. The local command above starts the FastAPI app directly.

### Load the Edge extension locally

1. Open edge://extensions in Microsoft Edge.
2. Enable **Developer mode**.
3. Select **Load unpacked**.
4. Choose the repository's extension/ folder (the one containing manifest.json).
5. Reload Gmail or WhatsApp Web.

For a release package, use the validated ZIP generated by GitHub Actions rather than zipping the parent folder yourself. See [Development and testing](docs/DEVELOPMENT.md).

## Try the controlled demo files

Generate deterministic fixtures by running:

    python create_test_samples.py

Files are written to samples/generated/:

| Fixture | What it demonstrates |
| --- | --- |
| clean_reference.png | Low-entropy reference image |
| malicious_stego.png | Synthetic high-entropy carrier with a known LSB marker |
| clean_reference.pdf | Minimal PDF fixture with no selected visible markers; still unverified |
| suspicious_pdf_demo.pdf | Synthetic /OpenAction + /JavaScript marker combination |
| synthetic_pe_fixture.bin | Inert PE-shaped binary fixture for format-routing/model-pipeline demonstrations; not malware |

The PE-shaped fixture is not a real malware sample and must not be presented as proof of model detection performance. See the [demo walkthrough](docs/DEMO_GUIDE.md) for expected outputs and safe presentation wording.

## API at a glance

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | /health | Service/version health check |
| GET | /docs | Interactive Swagger documentation |
| POST | /api/analyze | Inspect one file |
| POST | /api/analyze/batch | Inspect a batch of files |

Single-file uploads use multipart form fields file and optional analysis_mode (auto, executable, media, or document). Current limits are **20 MiB per file**, **12 files per batch**, and **40 MiB total per batch**. Full examples are in the [API reference](docs/API_REFERENCE.md).

## Repository map

    AegisSOC/
    ├── app.py                      # Hugging Face Spaces launcher
    ├── main.py                     # FastAPI routes and inspection orchestration
    ├── index.html                  # Web analyst dashboard
    ├── privacy.html                # Data-handling notice
    ├── extension/                  # Edge Manifest V3 extension
    ├── modules/                    # API routing, model, media, and Grad-CAM
    ├── models/                     # Model checkpoint and class labels
    ├── samples/generated/          # Controlled demo fixtures
    ├── docs/                       # Architecture, API, demo and development guides
    ├── tests/                      # Python and JavaScript tests
    └── .github/workflows/           # CI and release-package workflows

## Deployments and source versions

- **Web dashboard:** https://aegis-soc-security.vercel.app/
- **API / Hugging Face Space:** https://teem5002-aegissoc-backend.hf.space/
- **API docs:** https://teem5002-aegissoc-backend.hf.space/docs
- **Backend source version:** 2.8.0
- **Edge extension source version:** 2.8.1 release candidate

Source versions and the version currently published in Microsoft Edge Add-ons are separate release tracks. Check Partner Center for the live Store version; do not assume a source-branch version is already published.

## What's not claimed

AegisSOC is not a replacement for antivirus, EDR, sandboxing, endpoint isolation, or a SIEM. The repository does not publish validated detection-rate metrics. The public API still needs production-grade authentication, distributed rate limiting, monitoring, and a verified retention policy. Model and dataset redistribution rights also need review before a software license or redistribution promise is added.

See [Security and limitations](docs/RESULTS_AND_LIMITATIONS.md) and [SECURITY.md](SECURITY.md).

## Contributing

Bug reports, reproducible test cases, and focused improvements are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Never upload real malware, private attachments, credentials, or personal data as examples.

## License

No repository license is currently provided. Until licensing and the model/dataset rights are reviewed, do not assume that the source, checkpoint, or training data may be reused or redistributed.

---

<div align="center">

**Built to make file triage easier to understand — not to replace security judgment.**

[Open the dashboard](https://aegis-soc-security.vercel.app/) · [Read the docs](docs/PROJECT_OVERVIEW.md) · [View the source](https://github.com/doog-listener/AegisSOC)

</div>
