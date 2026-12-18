# Changelog

Notable project changes are recorded here. This changelog describes source changes and does not imply that a corresponding Microsoft Edge Store package has been published.

## Unreleased

- Repository documentation refresh: project overview, architecture, API reference, demo guide, development guide, result limitations, release checklist, contribution guide, and security policy.
- Move generated demo fixtures into samples/generated/ and correct synthetic PDF fixture line endings.

## 2.8.1 — source candidate

- Add an explicit, one-file unverified image-download option for complete, non-spoofed, medium-risk raster reviews.
- Keep high-risk, spoofed, incomplete, and unsupported image results held.
- Add local browser raster inspection and dedicated policy/media-inspector tests.
- Add the explicit one-file PDF unverified-download option for eligible non-critical findings.
- Improve Edge scan messages and align the extension package version to 2.8.1.

## 2.8.0 — backend source

- Treat low-confidence PE family results as unknown rather than benign.
- Add inspection-coverage and explicit release-eligibility metadata.
- Keep PDF visible-token results review-required when no selected markers are found.
- Bound analysis concurrency and decoded image dimensions.
- Update privacy, release packaging, and analyst-dashboard wording.

## Historical versions

Earlier versions are represented in repository history and Microsoft Partner Center. Check the Store listing for the currently published package.
