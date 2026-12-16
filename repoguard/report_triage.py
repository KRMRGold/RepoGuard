"""Group and present findings using redacted report data."""

from collections import Counter
import hashlib
import json
from .finding_quality import disposition, PRIORITY, LABELS


CONTEXT_HINTS = {
    "environment-reference-candidate": "possible environment-variable reference",
    "cancellation-token-candidate": "possible cancellation-token variable",
}


def generated_kind(name):
    parts = name.casefold().split("/")
    if parts[-1].endswith((".pyc", ".pyo")):
        return "Python bytecode"
    for dirname, label in (("__pycache__", "Python cache"), (".pytest_cache", "pytest cache"),
                           ("node_modules", "installed JavaScript dependency"), (".venv", "Python virtual environment")):
        if dirname in parts:
            return label
    return None


def finding_hints(item):
    hints = ["test or fixture path"] if item.get("location_hint") else []
    if item.get("context") in CONTEXT_HINTS:
        hints.append(CONTEXT_HINTS[item["context"]])
    return hints


def build_finding_groups(findings):
    buckets = {}
    for index, item in enumerate(findings):
        hints = finding_hints(item)
        kind = disposition(item)
        key = (item["path"], item["category"], tuple(hints), kind)
        if key not in buckets:
            digest = hashlib.sha256(json.dumps(key, ensure_ascii=True).encode("ascii")).hexdigest()
            buckets[key] = {"id": "g-" + digest[:12], "path": item["path"], "category": item["category"],
                            "hints": hints, "disposition": kind, "counts": {"current": 0, "history": 0, "staged": 0},
                            "finding_indexes": []}
        group = buckets[key]
        scope = {"history": "history", "index": "staged", "staged": "staged"}.get(item["origin"], "current")
        group["counts"][scope] += 1
        group["counts"]["history"] += len(item.get("historical_blobs", ()))
        group["finding_indexes"].append(index)

    return sorted(buckets.values(), key=lambda group: (
        PRIORITY[group["disposition"]], group["category"] != "gitleaks-secret", bool(group["hints"]),
        not group["counts"]["current"], -sum(group["counts"].values()), group["path"], group["category"], group["id"],
    ))


def print_finding_line(item, *, show_history=False):
    hints = finding_hints(item)
    if item.get("blob"):
        hints.append("blob " + item["blob"])
    if "match_count" in item:
        hints.append(f"exact occurrences: {item['match_count']}")
    suffix = " | " + ", ".join(hints) if hints else ""
    location = f"{item['path']}:{item['line']}" if item["line"] else item["path"]
    print(f"{location} | {item['origin']} | {item['category']}{suffix} | {LABELS[disposition(item)]}")
    if show_history:
        for oid in item.get("historical_blobs", ()):
            print(f"  Same flagged line in historical blob {oid}")


def print_grouped_findings(report, limit, *, details=False, expand=()):
    groups = report["groups"]
    if not groups:
        return
    counts = Counter()
    for group in groups:
        counts.update({hint: sum(group["counts"].values()) for hint in group["hints"]})
    if counts:
        print("Triage hints | " + " | ".join(f"{label}: {count}" for label, count in counts.most_common()))
    selected = set(expand)
    if selected:
        shown = [group for group in groups if group["id"] in selected]
    else:
        shown = groups if details else groups[:limit]
    print(f"Finding groups | {len(shown)} shown of {len(groups)} | grouped by redacted path, rule, and hints")
    for group in shown:
        first = report["findings"][group["finding_indexes"][0]]
        example = f"{group['path']}:{first['line']}" if first["line"] else group["path"]
        counts_text = " | ".join(f"{name}: {count}" for name, count in group["counts"].items() if count)
        hints = " | " + ", ".join(group["hints"]) if group["hints"] else ""
        print(f"{group['id']} | {example} | {group['category']} | {LABELS[group["disposition"]]} | {counts_text}{hints}")
        if details or selected:
            for index in group["finding_indexes"]:
                print_finding_line(report["findings"][index], show_history=True)
    if not details and not selected:
        print("Use --expand GROUP for its locations or --details for all groups and skipped paths.")


def print_generated_files(files, *, details=False):
    if not files:
        return
    counts = Counter(item["kind"] for item in files)
    print("Generated file cleanup | " + " | ".join(f"{kind}: {count}" for kind, count in counts.most_common()))
    for item in files if details else files[:5]:
        print(f"{item['path']} | {item['kind']}")
    if not details and len(files) > 5:
        print(f"Use --details for all {len(files)} tracked generated paths.")


def print_skipped_paths(skipped, *, details):
    if details:
        for item in skipped:
            print(f"SKIPPED {item['path']} | {item['reason']}")
        return
    labels = {"history": "history", "index": "staged index", "metadata": "metadata"}
    counts = Counter((labels.get(item.get("scope", item.get("origin")), "working tree"), item["reason"])
                     for item in skipped)
    for (scope, reason), count in counts.most_common():
        print(f"Skipped | {scope} | {count} | {reason}")
