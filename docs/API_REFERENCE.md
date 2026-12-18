# API reference

Base URL: https://teem5002-aegissoc-backend.hf.space

Interactive schema: https://teem5002-aegissoc-backend.hf.space/docs

## Health

### GET /health

Returns service status and backend source version.

    curl https://teem5002-aegissoc-backend.hf.space/health

Example response:

    {
      "status": "ok",
      "service": "AegisSOC",
      "version": "2.8.0"
    }

## Analyze one file

### POST /api/analyze

Content type: multipart/form-data

| Field | Required | Values | Description |
| --- | --- | --- | --- |
| file | Yes | File upload | File bytes to inspect |
| analysis_mode | No | auto, executable, media, document | Select automatic routing or require a specific vector; defaults to auto |

Example:

    curl -X POST \
      -F "file=@samples/generated/clean_reference.png" \
      -F "analysis_mode=auto" \
      https://teem5002-aegissoc-backend.hf.space/api/analyze

Mode behavior:
- auto: route using the content signature.
- executable: require a valid PE file, with the configured MalImg raster-family path available for known family-name hints.
- media: require a supported raster image.
- document: require a PDF signature.

The API returns JSON with fields such as threat_vector, filename, detected_format, extension_spoofed, verdict, risk_level, malware_family, confidence, inspection_coverage, automatic_release_eligible, triage_status, vector-specific metrics, and ai_analysis. Vector-specific fields can be null when they do not apply.

## Analyze a batch

### POST /api/analyze/batch

Content type: multipart/form-data

Provide one or more files fields. analysis_mode is optional and uses the same values as the single-file endpoint.

    curl -X POST \
      -F "files=@samples/generated/clean_reference.png" \
      -F "files=@samples/generated/suspicious_pdf_demo.pdf" \
      -F "analysis_mode=auto" \
      https://teem5002-aegissoc-backend.hf.space/api/analyze/batch

The response includes total_files_analyzed, processed_files, failed_files, and batch_triage_results. The current implementation processes submitted files sequentially; it is not a distributed job queue.

## Limits

| Limit | Current value |
| --- | ---: |
| Single file | 20 MiB |
| Files per batch | 12 |
| Combined batch size | 40 MiB |
| Decoded image dimensions | 40 million pixels |
| PE byte projection | First 256 KiB |

The Edge extension has its own content-capture and PDF visible-byte limits; browser-side coverage can differ from dashboard/API coverage.

## Error behavior

- 400: empty upload or missing batch input.
- 413: upload or batch size limit exceeded.
- 415: unsupported content or invalid requested analysis mode.
- 500: unexpected analysis failure. The API returns a generic message; operational details are written to server logs.

Always check inspection_coverage.complete. A partial or failed scan must not be interpreted as a clean result.

## Security note

The public API currently does not provide a complete production authentication and abuse-control layer. CORS is not authentication. Do not upload confidential or regulated files until API access, hosting logs, retention, and provider terms have been reviewed.
