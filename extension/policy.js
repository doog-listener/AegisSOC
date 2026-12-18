(function (root) {
  "use strict";

  function isAutoReleaseEligible(result) {
    if (!result || typeof result !== "object") return false;
    if (result.automatic_release_eligible !== true) return false;
    if (result.triage_status !== "NO_CONFIGURED_INDICATORS") return false;
    if (String(result.risk_level || "UNKNOWN").toUpperCase() !== "LOW") return false;
    if (result.extension_spoofed === true) return false;
    if (!result.inspection_coverage || result.inspection_coverage.complete !== true) return false;
    return true;
  }

  var policy = Object.freeze({ isAutoReleaseEligible: isAutoReleaseEligible });
  root.AegisPolicy = policy;
  if (typeof module !== "undefined" && module.exports) module.exports = policy;
})(typeof globalThis !== "undefined" ? globalThis : this);
