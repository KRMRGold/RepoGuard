"""Opt-in, local ScanCode evidence adapter. No permission/compliance verdicts."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from repoguard.__main__ import safe_path
from security_checks import stage_index

MAX_REPORT = 64 * 1024 * 1024
EXPRESSION = re.compile(r"[A-Za-z0-9 .+()\-:]{1,512}")
LIMITATIONS = [
    "Staged regular Git blobs only; no history, unstaged files, installed dependencies, or build artifacts outside the index.",
    "File and package evidence only; no dependency resolution, legal compatibility verdict, or permission to redistribute.",
    "Missing per-file evidence may be covered by a project license; review provenance, notices, assets and distributed artifacts separately.",
]
def expression(value):
    if not value:
        return None
    return value if isinstance(value, str) and EXPRESSION.fullmatch(value) else "[unrecognized expression]"


def normalize(raw, expected):
    """Match ScanCode's stripped relative paths to the staged manifest."""
    if not isinstance(raw, dict) or not isinstance(raw.get("headers"), list) or not raw["headers"]:
        raise ValueError("Unexpected ScanCode report")
    header = raw["headers"][0]
    version = header.get("tool_version")
    if header.get("tool_name") != "scancode-toolkit" or not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z.+-]{1,80}", version):
        raise ValueError("Unexpected ScanCode header")
    if not isinstance(raw.get("files"), list):
        raise ValueError("Missing ScanCode files")
    seen = set()
    rows = []
    for item in raw["files"]:
        if item.get("type") != "file":
            continue
        name = item.get("path")
        if name not in expected or name in seen:
            raise ValueError("Unexpected or duplicate ScanCode path")
        seen.add(name)
        detected = expression(item.get("detected_license_expression_spdx"))
        packages = []
        for pkg in item.get("package_data") or []:
            packages.append({
                "name": safe_path(str(pkg.get("name") or "")[:200]),
                "version": safe_path(str(pkg.get("version") or "")[:100]),
                "declared_license": expression(pkg.get("declared_license_expression_spdx")),
            })
        matches = []
        for detection in item.get("license_detections") or []:
            for match in detection.get("matches") or []:
                start, end = match.get("start_line"), match.get("end_line")
                if type(start) is int and type(end) is int and 1 <= start <= end:
                    matches.append({"start_line": start, "end_line": end})
        matches = [dict(pair) for pair in sorted({tuple(sorted(x.items())) for x in matches})]
        rows.append({
            "path": safe_path(name), "detected_license": detected,
            "copyright_count": len(item.get("copyrights") or []),
            "license_locations": matches, "package_declarations": packages,
            "scan_error": bool(item.get("scan_errors")),
        })
    rows.sort(key=lambda x: x["path"])
    return version, rows, len(expected - seen), bool(header.get("errors"))


def audit_licenses(root):
    report = {"scope": "staged", "scanner": "ScanCode Toolkit", "version": None,
              "status": "failed", "staged": 0, "skipped": 0, "unreported": 0,
              "files": [], "limitations": LIMITATIONS, "reason": ""}
    executable = shutil.which("scancode")
    if not executable:
        report["reason"] = "ScanCode unavailable; install the trusted toolkit separately"
        return report
    try:
        with tempfile.TemporaryDirectory(prefix="repoguard-license-") as folder:
            base = Path(folder)
            stage = base / "input"
            stage.mkdir()
            count, skipped = stage_index(root, stage, all_regular=True)
            report.update(staged=count, skipped=skipped)
            if not count:
                report.update(status="partial", reason="No eligible staged regular files")
                return report
            expected = {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()}
            if len(expected) != count:
                raise ValueError("Snapshot coverage mismatch")
            output = base / "report.json"
            # Trusted installed executable only; no project scripts, checkout filters or dependency installs.
            env = {k: v for k, v in os.environ.items() if k.upper() in
                   {"PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL", "TEMP", "TMP", "TMPDIR"}}
            env["HOME"] = folder
            env["USERPROFILE"] = folder
            result = subprocess.run([executable, "--license", "--copyright", "--package",
                                     "--strip-root", "--processes", "2", "--timeout", "60",
                                     "--json", str(output), str(stage)], cwd=base, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=600, check=False)
            if output.stat().st_size > MAX_REPORT:
                raise ValueError("ScanCode report exceeds limit")
            version, rows, missing, header_errors = normalize(
                json.loads(output.read_text(encoding="utf-8")), expected)
            report.update(version=version, files=rows, unreported=missing)
            if result.returncode != 0 or header_errors or any(x["scan_error"] for x in rows):
                report.update(status="failed", reason="ScanCode reported errors")
            elif skipped or missing:
                report.update(status="partial", reason="Some staged objects were not inspected")
            else:
                report["status"] = "complete"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        report["reason"] = "License scan could not complete; no clean result inferred"
    return report


def print_license_report(report):
    print(f'License evidence: {report["status"]} | Scanner: {report["scanner"]} {report["version"] or "(unverified)"}')
    print(f'Staged: {report["staged"]} | Skipped: {report["skipped"]} | Unreported: {report["unreported"]}')
    for row in report["files"]:
        if row["detected_license"] or row["package_declarations"] or row["scan_error"]:
            print(f'{row["path"]} | {row["detected_license"] or "no file license detected"} | package declarations: {len(row["package_declarations"])}')
    if report["reason"]:
        print(report["reason"])
    for limit in report["limitations"]:
        print("Limit: " + limit)
    print("Use --json for normalized evidence. A complete scan is not a compliance pass.")
