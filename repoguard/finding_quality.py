"""Conservative, local triage of observations; never verify or expose values."""
from collections import Counter
import re

LABELS = {
    "likely-exposure": "Likely exposure (unverified)",
    "needs-review": "Needs review",
    "known-placeholder": "Recognized example or reference",
    "informational": "Informational identity",
}
PRIORITY = {name: rank for rank, name in enumerate(LABELS)}
PLACEHOLDERS = frozenset({
    "test-key", "test-token", "test-password", "placeholder", "placeholder-value",
    "fixture-placeholder", "your-api-key", "your-api-key-here", "your_api_key_here",
    "your-token-here", "your_token_here", "example-key", "example-token", "changeme",
})
# Only classify an entire simple assignment; concatenations, expressions and mixed lines
# remain review candidates. Never treat a path or an arbitrary prefix as an allowlist.
ASSIGNMENT = re.compile(r"""(?:api[_-]?key|password|secret|token)\s*[:=]\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s"'#;,]+))\s*[,;]?\s*$""", re.I)
REFERENCE = re.compile(r"(?:google_secret_manager_secret(?:_version)?|var|local|data\.google_secret_manager_secret(?:_version)?)\.[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*")
ENV_REF = re.compile(r"(?:process\.env\.[A-Z_][A-Z0-9_]*|\$\{[A-Z_][A-Z0-9_]*\}|\$[A-Z_][A-Z0-9_]*)")


def email_disposition(address):
    domain = address.rsplit("@", 1)[-1].casefold()
    if domain in {"example.com", "example.net", "example.org"} or domain.endswith(".invalid") or domain.endswith(".example") or domain.endswith(".test"):
        return "known-placeholder", "reserved-example-domain"
    if domain == "users.noreply.github.com" or domain.endswith(".iam.gserviceaccount.com") or domain == "developer.gserviceaccount.com":
        return "informational", "recognized-service-identity"
    return "needs-review", "email-shaped-value"


def text_disposition(category, line, matches):
    if category == "possible-email":
        dispositions = [email_disposition(m.group()) for m in matches]
        return min(dispositions, key=lambda pair: PRIORITY[pair[0]])
    if category == "private-key-marker":
        return "likely-exposure", "private-key-marker"
    if category == "possible-secret" and len(matches) == 1:
        match = ASSIGNMENT.fullmatch(line[matches[0].start():])
        if match:
            value = next(x for x in match.groups() if x is not None)
            if value.casefold() in PLACEHOLDERS:
                return "known-placeholder", "exact-placeholder-value"
            if match.group(3) is not None and (REFERENCE.fullmatch(value) or ENV_REF.fullmatch(value)):
                return "known-placeholder", "static-reference-not-literal"
    return "needs-review", "unverified-pattern"


def disposition(item):
    value = item.get("disposition")
    if value in LABELS:
        return value
    if item.get("category") in {"gitleaks-secret", "historical-gitleaks-secret", "private-key-marker"}:
        return "likely-exposure"
    return "needs-review"


def disposition_counts(findings):
    totals = Counter(disposition(item) for item in findings)
    return {name: totals[name] for name in LABELS}


def annotate_report(report):
    for item in report["findings"]:
        item.setdefault("disposition", disposition(item))
    report["dispositions"] = disposition_counts(report["findings"])
