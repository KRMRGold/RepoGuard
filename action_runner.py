"""Trusted composite-action adapter. No target code or remediation is run."""
import json
from collections import Counter
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ACTION_ROOT = Path(__file__).resolve().parent
# -I omits the script directory; import only from the trusted Action checkout.
sys.path.insert(0, str(ACTION_ROOT))
from repoguard.finding_quality import LABELS, annotate_report, disposition, disposition_counts
from security_checks import add_history_gitleaks, add_trivy
from repoguard.report_triage import build_finding_groups


def boolean(value):
    if value not in ("true", "false"):
        raise ValueError("Invalid boolean input")
    return value == "true"


TEXT_RULES = ("possible-email", "local-home-path", "possible-secret", "private-key-marker")
SURFACE_LABELS = {
    "working_tree": "Tracked text", "file_history": "Historical blobs",
    "commit_emails": "Git identity metadata", "embedded_metadata": "Embedded metadata",
    "tracked_generated_files": "Generated paths", "staged_gitleaks": "Gitleaks (staged blobs)",
    "historical_gitleaks": "Gitleaks (reachable commits)",
    "dependency_vulnerabilities": "Trivy dependencies (packages)",
    "configuration_findings": "Trivy configurations (files)",
}
SAFE_STATUSES = {"found", "no-matches", "empty", "outside-scope", "partial", "failed"}
SKIP_REASONS = {
    "binary file": "Binary file (not text)",
    "invalid UTF-8 or unsupported text encoding": "Unsupported text encoding",
    "Git LFS pointer; referenced file was not inspected": "LFS content unavailable",
    "symlink or filesystem reparse point": "Symbolic link or reparse point",
    "unsafe or unsupported path": "Unsupported path",
    "not a regular file inside this checkout": "Not a regular in-scope file",
    "tracked file missing from working tree": "Tracked file missing",
    "could not read file": "File could not be read",
    "historical Git object unavailable": "Git object unavailable",
    "embedded metadata inspection incomplete": "Metadata inspection incomplete",
    "Metadata inspection incomplete": "Metadata inspection incomplete",
    "Binary or invalid UTF-8": "Binary or unsupported text encoding",
    "Blob exceeds size limit": "Size limit",
    "Unsupported or unresolved index entry": "Unsupported index entry",
    "Detector finding could not be mapped to an index entry": "Detector mapping incomplete",
    "file changed while being opened": "File changed during scan",
    "file changed while being read": "File changed during scan",
    "file exceeds the 2000000-byte limit": "Size limit",
    "historical blob exceeds the 2000000-byte limit": "Size limit",
}
SAFE_ERRORS = {"Gitleaks unavailable", "Gitleaks did not complete", "ExifTool unavailable",
               "Git timed out", "Git index changed during verification",
               "Historical Gitleaks unavailable", "Historical Gitleaks did not complete",
               "Trivy unavailable", "Trivy did not complete"}


def categories(value):
    if value == "all":
        return TEXT_RULES
    result = tuple(part.strip() for part in value.split(","))
    if not result or any(part not in TEXT_RULES for part in result) or len(set(result)) != len(result):
        raise ValueError("Invalid text categories")
    return result


CATEGORY_LABELS = {
    "gitleaks-secret": "Gitleaks credential matches",
    "historical-gitleaks-secret": "Historical Gitleaks credential matches",
    "dependency-vulnerability": "Dependency vulnerability matches",
    "configuration-finding": "Configuration security findings",
    "private-key-marker": "Private key markers",
    "possible-secret": "Credential-like text (heuristic)",
    "possible-email": "Email-shaped text (privacy)",
    "local-home-path": "Machine-specific path patterns",
    "embedded metadata": "Embedded metadata",
    "Other observation": "Other observations",
}
CATEGORY_ORDER = tuple(CATEGORY_LABELS)


def job_summary(report, status, count, shallow):
    # Do not insert paths, evidence, repository-controlled strings or raw error text.
    groups = Counter()
    triage = disposition_counts(report["findings"])
    breakdown = Counter()
    for item in report["findings"]:
        name = item.get("category", "")
        label = name if name in CATEGORY_LABELS else (
            "embedded metadata" if name.startswith("embedded-") else "Other observation")
        groups[label] += 1
        breakdown[label, disposition(item)] += 1
    lines = ["## RepoGuard", "", f"**Status:** {status} | **Observations:** {count}", "",
             "Potential observations, not confirmed exposures. No matches does not establish safety.", "",
             "### Finding triage (file and detector observations)", "",
             "| Review disposition | Count |", "| --- | ---: |",
             *(f"| {LABELS[name]} | {value} |" for name, value in triage.items()), "",
             "Raw category totals include all recognized examples and references; current/history/detector observations may overlap.", "",
             "| Finding category | Count | Likely exposure | Needs review | Example / reference | Informational |", "| --- | ---: | ---: | ---: | ---: | ---: |"]
    lines.extend(f"| {CATEGORY_LABELS[label]} | {groups[label]} | " + " | ".join(str(breakdown[label, name]) for name in LABELS) + " |" for label in CATEGORY_ORDER if label in groups)
    if not groups:
        lines.append("| No reported text or detector matches | 0 | 0 | 0 | 0 | 0 |")
    identity = report["commit_emails"]["with_non_noreply_address"]
    if report["surfaces"].get("commit_emails", {}).get("status") != "outside-scope":
        lines.extend(["", f"Git identity metadata (informational): {identity} commits with non-noreply addresses. Public attribution may be intentional; this is not a credential finding."])
        info = report["commit_emails"]
        if "example_only_commits" in info:
            lines.append(f"Reserved example identities: {int(info['example_only_commits'])}; recognized service identities: {int(info['service_identity_commits'])}; other identities: {int(info['other_identity_commits'])}.")
    if groups["gitleaks-secret"] or groups["historical-gitleaks-secret"] or groups["private-key-marker"]:
        lines.extend(["", "Review credential matches first. Revoke or rotate confirmed exposed credentials before cleanup."])
    for category, label in (("dependency-vulnerability", "Dependency severity"), ("configuration-finding", "Configuration severity")):
        levels = Counter(f.get("severity") if f.get("severity") in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} else "UNKNOWN"
                         for f in report["findings"] if f.get("category") == category)
        if levels:
            lines.extend(["", label + ": " + ", ".join(f"{level}: {levels[level]}" for level in
                          ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") if levels[level])])
    generated = report["surfaces"].get("tracked_generated_files", {})
    if generated.get("findings"):
        lines.extend(["", f"Tracked generated paths: {int(generated['findings'])}. Review whether they belong in version control."])
    lines.extend(["", "| Inspection | Status | Checked | Matches | Skipped |",
                  "| --- | --- | ---: | ---: | ---: |"])
    for key, label in SURFACE_LABELS.items():
        info = report["surfaces"].get(key)
        if info is None:
            continue
        state = info["status"] if info["status"] in SAFE_STATUSES else "unknown"
        lines.append(f"| {label} | {state} | {int(info['checked'])} | {int(info['findings'])} | {int(info['skipped'])} |")
    diagnostics = [f"- {label}: {report['surfaces'][key]['reason']}"
                   for key, label in SURFACE_LABELS.items() if key in report["surfaces"]
                   and report["surfaces"][key].get("reason") in SAFE_ERRORS]
    skipped = Counter(SKIP_REASONS.get(item.get("reason"), "Other scan limitation")
                      for item in report["skipped"])
    lines.extend(["", "### Skipped objects"])
    if skipped:
        lines.extend(f"- {label}: {n}" for label, n in sorted(skipped.items()))
    else:
        lines.append("- None reported.")
    if diagnostics:
        lines.extend(["", "### Detector diagnostics", *diagnostics])
    if shallow:
        lines.extend(["", "Requested history is shallow; use a full checkout for broader coverage."])
    lines.extend(["", "Review locations, detector rule IDs and historical commit references in the optional redacted report; the public log contains aggregate counts only.",
                  "Detailed report download is optional; masked reports may still be public.",
                  "The report can still contain sensitive filenames and identifiers."])
    return "\n".join(lines) + "\n"


def checkout(workspace, relative):
    workspace = Path(workspace).resolve(strict=True)
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("Checkout path must be relative")
    root = (workspace / path).resolve(strict=True)
    if not root.is_relative_to(workspace) or not root.is_dir():
        raise ValueError("Checkout outside workspace")
    marker = root / ".git"
    if not marker.is_dir() or marker.is_symlink():
        raise ValueError("Expected an ordinary Git checkout")
    return root


def classify(report, shallow):
    surfaces = report["surfaces"]
    count = len(report["findings"]) + report["commit_emails"]["with_non_noreply_address"]
    failed = any(item["status"] == "failed" for item in surfaces.values())
    partial = any(item["status"] == "partial" for item in surfaces.values())
    # A binary file is not a coverage failure for text rules: it is expected
    # in most repositories, and the metadata/credential detectors cover
    # their own surfaces.  Gating review on it would fail every repository
    # with an image in its history.  Every other skip reason (oversized,
    # unreadable, LFS, unsupported encoding, unmapped detector finding) and
    # any unexplained partial surface still counts as incomplete.
    benign_skips = sum(1 for item in report.get("skipped", [])
                       if item.get("reason") == "binary file")
    total_skips = sum(int(item.get("skipped", 0)) for item in surfaces.values())
    incomplete = shallow or total_skips > benign_skips or (
        partial and not total_skips)
    status = "failed" if failed else "incomplete" if (partial or shallow) else "findings" if count else "no-matches"
    return status, count, incomplete


def failure(policy, status, count, incomplete, review_count=0):
    if policy not in ("never", "findings", "incomplete", "any", "review"):
        raise ValueError("Invalid failure policy")
    return status == "failed" or (policy == "review" and (review_count > 0 or incomplete)) or (count > 0 and policy in ("findings", "any")) or (incomplete and policy in ("incomplete", "any"))


def main():
    try:
        if sys.version_info < (3, 12):
            raise ValueError("Python 3.12 or newer required")
        history = boolean(os.environ["RG_HISTORY"])
        emails = boolean(os.environ["RG_COMMIT_EMAILS"])
        policy = os.environ["RG_FAIL_ON"]
        selected = categories(os.environ.get("RG_CATEGORIES", "all"))
        gitleaks = boolean(os.environ.get("RG_GITLEAKS", "true"))
        exiftool = boolean(os.environ.get("RG_EXIFTOOL", "true"))
        trivy = boolean(os.environ.get("RG_TRIVY", "false"))
        summary = boolean(os.environ.get("RG_SUMMARY", "true"))
        boolean(os.environ.get("RG_UPLOAD_REPORT", "false"))
        failure(policy, "no-matches", 0, False)
        root = checkout(os.environ["GITHUB_WORKSPACE"], os.environ["RG_PATH"])
        # Strip inherited Git overrides and avoid importing code from the target.
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0",
                   GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")
        shallow = False
        if history or emails:
            result = subprocess.run(["git", "--no-pager", "-c", "core.fsmonitor=false",
                                     "-C", str(root), "rev-parse", "--is-shallow-repository"],
                                    env=env, capture_output=True, check=True, timeout=30)
            if result.stdout.strip() not in (b"true", b"false"):
                raise ValueError("Unknown history coverage")
            shallow = result.stdout.strip() == b"true"
        args = [sys.executable, "-I", "-c",
                "import sys, runpy; sys.path.insert(0, sys.argv.pop(1)); runpy.run_module('repoguard', run_name='__main__')",
                str(ACTION_ROOT), "scan", str(root), "--json"]
        if history:
            args.append("--history")
        if emails:
            args.append("--commit-emails")
        for category in selected:
            args.extend(["--category", category])
        if gitleaks:
            args.append("--gitleaks")
        if exiftool:
            args.append("--exiftool")
        result = subprocess.run(args, cwd=ACTION_ROOT, env=env, capture_output=True, timeout=900)
        report = json.loads(result.stdout)
        if result.returncode not in (0, 1, 2):
            raise ValueError("Unexpected scanner exit")
        if result.returncode == 2 and "surfaces" not in report:
            raise ValueError("Scanner failed")
        if history and gitleaks:
            add_history_gitleaks(report, root)
        if trivy:
            add_trivy(report, root)
        annotate_report(report)
        report["groups"] = build_finding_groups(report["findings"])
        status, count, incomplete = classify(report, shallow)
        review_count = report["dispositions"]["likely-exposure"] + report["dispositions"]["needs-review"]
        if result.returncode == 2:
            status = "failed"
        report["action"] = {"status": status, "shallow_history": shallow,
                            "history_requested": history, "commit_emails_requested": history or emails,
                            "finding_count": count, "review_count": review_count, "text_categories": list(selected),
                            "gitleaks_requested": gitleaks, "exiftool_requested": exiftool,
                            "historical_gitleaks_requested": history and gitleaks, "trivy_requested": trivy}
        # Private temporary report, no raw report content in workflow logs.
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="repoguard-",
                                         suffix=".json", dir=os.environ["RUNNER_TEMP"], delete=False) as file:
            json.dump(report, file, ensure_ascii=True, indent=2)
            file.write("\n")
            report_path = file.name
        if "\n" in report_path or "\r" in report_path:
            raise ValueError("Unsafe output path")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"report-path={report_path}\nstatus={status}\nfinding-count={count}\nreview-count={review_count}\n")
        if summary:
            aggregate = job_summary(report, status, count, shallow)
            if os.environ.get("GITHUB_STEP_SUMMARY"):
                with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
                    file.write(aggregate)
            # Only the allowlisted aggregate summary is safe for public logs.
            print(aggregate)
        print(f"RepoGuard: {status}; {count} observations. Report retained locally on runner.")
        if shallow:
            print("Requested history is shallow; use a full checkout for broader coverage.")
        return int(failure(policy, status, count, incomplete, review_count))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("RepoGuard Action failed; check inputs, Python, checkout and scan coverage.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
