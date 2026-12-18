# Development & testing

## Toolchain

- Python 3.11 (the CI workflow version).
- Node.js 20 (extension tests and JavaScript syntax).
- Git.
- The model checkpoint and class mapping in models/.

Python dependencies are listed in requirements.txt. They are currently not version-pinned, so separate environments can resolve different dependency versions. For repeatable research runs, record installed versions and consider adding a lock file.

## Local setup

    git clone https://github.com/doog-listener/AegisSOC.git
    cd AegisSOC
    python -m venv .venv

Activate:

    # Windows PowerShell
    .venv\Scripts\Activate.ps1

    # macOS / Linux
    source .venv/bin/activate

Install and run:

    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    uvicorn main:app --reload --port 8000

The API and static dashboard are available at http://127.0.0.1:8000; the API schema is at /docs.

## Generate test fixtures

    python create_test_samples.py

The generator writes synthetic fixtures to samples/generated/. They are safe demonstration inputs and not a real malware corpus.

## Run automated checks

Python tests:

    python -m pytest -q

Extension policy and local media tests:

    node --test tests/extension-policy.test.cjs tests/extension-media-inspector.test.cjs

Validate extension JavaScript:

    node --check extension/policy.js
    node --check extension/media-inspector.js
    node --check extension/background.js
    node --check extension/content.js
    node --check extension/injector.js

Validate dashboard inline JavaScript:

    python scripts/check_inline_js.py
    node --check /tmp/aegissoc-inline-0.js
    node --check /tmp/aegissoc-inline-1.js

The GitHub Actions quality workflow runs these checks and packages the Edge extension and backend update bundle.

## Load the Edge extension

1. Open edge://extensions.
2. Enable Developer mode.
3. Choose Load unpacked.
4. Select the extension/ directory containing manifest.json.
5. Reload Gmail or WhatsApp Web.

After changing extension code, use the extension's Reload control and refresh the target site. A service-worker restart may also clear in-memory cache state.

## Project layout

| Path | Purpose |
| --- | --- |
| main.py | FastAPI app, routes, routing, orchestration, response policy |
| app.py | Hugging Face Spaces Gradio/FastAPI launcher |
| index.html | Static analyst dashboard |
| privacy.html | Data-handling notice |
| extension/ | Edge Manifest V3 source |
| modules/ | Router, PE projection, classifier, Grad-CAM, media checks |
| models/ | ResNet-50 checkpoint and class labels |
| samples/generated/ | Controlled synthetic demo files |
| tests/ | Python and Node tests |
| scripts/ | CI helper scripts |
| .github/workflows/ | CI and release artifact workflows |

## Deployment surfaces

- Hugging Face Spaces runs the FastAPI app through app.py and the existing Space configuration.
- Vercel serves index.html and privacy.html.
- Microsoft Edge Add-ons certification/publication is separate from GitHub source updates.

Do not assume a GitHub merge updates all three services. Verify each deployment separately.
