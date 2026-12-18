# Architecture

## System view

    flowchart TB
        subgraph Browser["User surfaces"]
          G["Gmail attachment flow"]
          W["WhatsApp Web attachment flow"]
          D["Analyst dashboard"]
        end
        subgraph Edge["Edge Manifest V3 extension"]
          I["injector.js - main-world hooks"]
          C["content.js - review panel + site workflow"]
          P["policy.js - fail-closed decision"]
          M["media-inspector.js - local raster checks"]
          B["background.js - service worker + download gate"]
        end
        subgraph API["FastAPI backend"]
          R["modules/router.py - magic bytes + extension check"]
          A["Vector A - PE projection + ResNet-50 + Grad-CAM"]
          V["Vector B - entropy + LSB"]
          F["Vector C - visible PDF tokens"]
        end
        G --> I
        W --> I
        I --> C
        C <--> B
        B --> M
        B -->|PE inference or supported fallback| R
        D -->|multipart upload| R
        R --> A
        R --> V
        R --> F
        A --> B
        V --> B
        F --> B
        B --> P
        P --> C

The diagram shows the major paths, not every browser-specific event or fallback. The extension can inspect supported raster images locally with createImageBitmap and OffscreenCanvas; PE-family inference uses the hosted ResNet-50 backend. PDF checks in the extension are bounded visible-byte heuristics. Dashboard uploads use the FastAPI endpoints.

## Components

### Web dashboard — index.html

The static analyst interface provides file upload, a result panel, evidence visualizations, and batch results. The production static site is deployed separately from the API.

### API — main.py

The FastAPI application exposes /health, /docs, /api/analyze, and /api/analyze/batch. It applies upload-size and batch limits, routes files using content signatures, and returns vector-specific JSON with risk, coverage, and recommended-action fields.

The Hugging Face Space launcher is app.py, which mounts the FastAPI app into a minimal Gradio interface.

### Format router — modules/router.py

Recognizes supported PDF, PNG, JPEG, GIF, BMP, WebP, and valid PE signatures. It also compares known filename suffixes against detected content type to flag extension mismatch.

### Vector A — PE pipeline

modules/converter.py projects the first 256 KiB of ordered bytes into a 256-pixel-wide grayscale byte image, then resizes it to the classifier input size. modules/classifier.py loads the ResNet-50 checkpoint and maps its output to one of 25 configured family labels. modules/explainability.py computes Grad-CAM attribution over the final residual stage.

The top softmax score is not calibrated malware probability. It is treated as a family-match triage signal.

### Vector B — raster pipeline

modules/media_inspector.py decodes the image, calculates grayscale Shannon entropy, samples up to 2,048 red-channel LSBs, and returns a preview. The Edge extension has a browser-side counterpart in extension/media-inspector.js.

### Vector C — PDF pipeline

The backend helper _pdf_structural_scan and the Edge helper inspectPdfBuffer search bounded visible bytes for selected tokens. Neither is a full structural PDF parser. Compressed or obfuscated object streams can evade these checks.

### Browser extension

| File | Responsibility |
| --- | --- |
| manifest.json | Manifest V3 version, host access, permissions, and content-script registration |
| injector.js | Main-world hooks for supported site attachment flows |
| content.js | Shadow-DOM review panel, Gmail/WhatsApp workflows, user actions |
| background.js | Service worker, content inspection, download gate and short-lived approvals |
| policy.js | Shared automatic-release eligibility and image-override policy |
| media-inspector.js | Local pixel entropy and bounded LSB sampling |

The extension is designed for supported Gmail and WhatsApp Web flows; site DOM changes and delivery paths can affect coverage.

## Data flow

1. A supported file or attachment is observed.
2. The system reads file content and checks its signature; the extension suffix is checked separately.
3. The content is routed to the corresponding inspection vector.
4. Vector evidence, inspection coverage, risk label, and recommended action are assembled.
5. The extension policy determines whether a complete, low-risk result is eligible for automatic release.
6. Ambiguous or unsupported results remain held. Narrow, explicit user-confirmed unverified download options are available only for eligible non-critical PDF and medium-risk raster cases.

## Hosting map

| Service | What runs there |
| --- | --- |
| Vercel | Static index.html dashboard and privacy.html |
| Hugging Face Spaces | app.py launcher + FastAPI app in main.py, model and modules |
| Microsoft Edge Add-ons | Separately certified extension package |

A Vercel deployment does not deploy the Hugging Face backend, and a source-branch update does not publish an Edge Store update.
