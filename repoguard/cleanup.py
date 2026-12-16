"""Translate redacted scan evidence into a ranked local cleanup review."""


def classify_group(group):
    category, counts, hints = group["category"], group["counts"], group["hints"]
    if group.get("disposition") in {"known-placeholder", "informational"} and category != "possible-email" and "test or fixture path" not in hints:
        return ("later", "review-recognized-example", "Recognized example or non-secret reference.",
                "No removal is suggested unless local review identifies an unintended disclosure.")
    if category == "gitleaks-secret":
        return ("first", "inspect-credential", "Gitleaks matched eligible staged content.",
                "Inspect locally. If the credential is real, revoke or rotate it, then remove the tracked value and verify the index.")
    if not counts["current"]:
        return ("later", "review-history", "The scanner reported this in file history.",
                "Check whether the affected history is public and preview its scope before deciding on a rewrite.")
    if "test or fixture path" in hints:
        return ("later", "check-fixture", "The finding is in a test or fixture path.",
                "Keep clearly synthetic values. Review real credentials and private details even in tests.")
    if category == "possible-secret" and hints:
        return ("later", "check-code-context", "The scanner found a code-context hint.",
                "Confirm whether the line is an ordinary variable or a real credential before editing it.")
    if category in {"possible-secret", "private-key-marker"}:
        priority = "first" if category == "private-key-marker" else "review"
        return (priority, "inspect-credential", "The current file contains a credential-shaped pattern.",
                "Check locally whether this is a real credential. Revoke or rotate any confirmed exposed credential, then remove it from the file.")
    if category == "possible-email":
        return ("review", "review-email", "A current tracked file contains email-shaped text.",
                "Use review-addresses to see which address it is. Keep intentional public contacts and preview a replacement for private addresses.")
    if category == "local-home-path":
        return ("review", "generalize-path", "A current tracked file includes a machine-specific home path.",
                "Use an example path, relative path, or configuration setting that preserves the file's purpose.")
    return ("review", "inspect-finding", "The scanner reported this in a current file.",
            "Inspect the location and decide whether the value belongs in a public file.")


def cleanup_plan(report):
    actions = []
    for group in report["groups"]:
        priority, action, reason, next_step = classify_group(group)
        locations = []
        for index in group["finding_indexes"]:
            finding = report["findings"][index]
            location = {"path": finding["path"], "line": finding["line"], "origin": finding["origin"]}
            if finding.get("blob"):
                location["blob"] = finding["blob"]
            if finding.get("historical_blobs"):
                location["historical_blobs"] = finding["historical_blobs"]
            locations.append(location)
        actions.append({"id": group["id"], "priority": priority, "action": action,
                        "category": group["category"], "reason": reason, "next_step": next_step,
                        "hints": group["hints"], "counts": group["counts"], "locations": locations})

    if report["generated_files"]:
        actions.append({"id": "generated-files", "priority": "review", "action": "review-generated-paths",
                        "reason": "Git tracks paths associated with generated files or installed dependencies.",
                        "next_step": "Check what the project needs to ship. Review ignore rules and any proposed Git tracking changes.",
                        "locations": report["generated_files"]})
    identity = report["commit_emails"]
    if identity["with_non_noreply_address"]:
        actions.append({"id": "commit-email", "priority": "later", "action": "review-commit-emails",
                        "reason": f"{identity['with_non_noreply_address']} reachable commits use an address outside GitHub noreply.",
                        "next_step": "Use review-addresses --history to identify the addresses. Set the intended identity for future commits and preview any history cleanup separately.",
                        "locations": []})
    priorities = {"first": 0, "review": 1, "later": 2}
    action_order = {"review-email": 0, "generalize-path": 1}
    return {"schema_version": 1, "coverage": report["surfaces"], "coverage_gaps": report["skipped"],
            "actions": sorted(actions, key=lambda action: (priorities[action["priority"]], action_order.get(action["action"], 2))),
            "limitations": report["limitations"]}


def print_cleanup_plan(plan, limit):
    for scope, coverage in plan["coverage"].items():
        reason = " | " + coverage["reason"] if coverage["reason"] else ""
        print(f"{scope.replace('_', ' ')} | {coverage['status']} | checked: {coverage['checked']} | skipped: {coverage['skipped']}{reason}")
    for action in plan["actions"][:limit]:
        print(f"{action['priority'].upper()} | {action['id']} | {action['action']} | {action['reason']}")
        if action["locations"]:
            location = action["locations"][0]
            line = f":{location['line']}" if location.get("line") else ""
            print(f"  {location['path']}{line} | locations: {len(action['locations'])}")
        print(f"  {action['next_step']}")
    count = len(plan["actions"])
    print(f"Cleanup actions | {min(count, limit)} shown of {count}")
    for limitation in plan["limitations"]:
        print("Scope limit | " + limitation)
