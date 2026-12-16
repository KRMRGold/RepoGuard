"""Local exact-email matching and byte-preserving edits to approved text lines."""

import getpass
from collections import Counter
from .finding_quality import email_disposition
import re
import warnings


ADDRESS = re.compile(r"[\w.!#$%&'*+/=?^`{|}~-]+@[\w-]+(?:\.[\w-]+)+")


def email_pattern(address):
    if not ADDRESS.fullmatch(address):
        raise ValueError("Enter a single email address in name@domain form.")
    return re.compile(r"(?<![\w.+@-])" + re.escape(address)
                      + r"(?![\w@-]|\.[\w-])", re.IGNORECASE)


def read_email(prompt, *, allow_empty=False):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(prompt).strip()
        except getpass.GetPassWarning as error:
            raise ValueError("Use an interactive terminal for private email entry.") from error
    if value or not allow_empty:
        email_pattern(value)
    return value


def exact_email_findings(text, pattern):
    findings = []
    for line, content in enumerate(text.splitlines(), 1):
        matches = len(pattern.findall(content))
        if matches:
            findings.append({"category": "exact-email", "line": line, "match_count": matches,
                             "evidence": "[REDACTED]"})
    return findings


def commit_email_report(raw, pattern=None, on_email=None):
    fields = raw.split(b"\0")
    if fields[-1:] == [b""]:
        fields.pop()
    if len(fields) % 3:
        raise ValueError("Git returned incomplete commit email fields.")
    commits_with_other = 0
    example_only = service_only = other_identity = 0
    matches = []
    for offset in range(0, len(fields), 3):
        oid, author, committer = fields[offset:offset + 3]
        addresses = (("author", author.decode("utf-8")), ("committer", committer.decode("utf-8")))
        if on_email:
            if not re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", oid):
                raise ValueError("Git returned an invalid commit identifier.")
            for role, address in addresses:
                on_email(address, oid.decode("ascii"), role)
        if any(address and not address.casefold().endswith("@users.noreply.github.com")
               for _, address in addresses):
            commits_with_other += 1
            kinds = {email_disposition(address)[0] for _, address in addresses
                     if address and not address.casefold().endswith("@users.noreply.github.com")}
            if kinds == {"known-placeholder"}:
                example_only += 1
            elif kinds <= {"known-placeholder", "informational"}:
                service_only += 1
            else:
                other_identity += 1
        if pattern:
            roles = [role for role, address in addresses if pattern.fullmatch(address)]
            if roles:
                if not re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", oid):
                    raise ValueError("Git returned an invalid commit identifier.")
                matches.append({"commit": oid.decode("ascii"), "roles": roles})
    return {"checked": len(fields) // 3, "with_non_noreply_address": commits_with_other,
            "matches": matches, "example_only_commits": example_only,
            "service_identity_commits": service_only, "other_identity_commits": other_identity}


class AddressInventory:
    def __init__(self, text_pattern):
        self.text_pattern = text_pattern
        self.items = {}

    def add(self, address, scope, path):
        if not ADDRESS.fullmatch(address):
            return
        item = self.items.setdefault(address.casefold(), {"value": address, "counts": Counter(), "examples": []})
        item["counts"][scope] += 1
        if len(item["examples"]) < 4 and path not in item["examples"]:
            item["examples"].append(path)

    def add_text(self, text, item):
        scope = "historical file lines" if item["origin"] == "history" else "current file lines"
        if scope == "current file lines" and item.get("location_hint"):
            scope = "test or fixture lines"
        for number, line in enumerate(text.splitlines(), 1):
            matches = {match.group().casefold(): match.group() for match in self.text_pattern.finditer(line)}
            for address in matches.values():
                self.add(address, scope, f"{item['path']}:{number}")

    def add_commit(self, address, oid, role):
        self.add(address, f"commit {role} fields", f"{oid} | {role}")

    def sorted_entries(self):
        return sorted(self.items.values(), key=lambda item: (
            -item["counts"]["current file lines"],
            item["value"].casefold().endswith("@users.noreply.github.com"),
            -sum(item["counts"].values()), item["value"].casefold(),
        ))


def replace_email_lines(text, pattern, replacement, selected):
    lines = text.splitlines(keepends=True)
    changes = []
    for line in sorted(set(selected)):
        if not 1 <= line <= len(lines):
            raise ValueError("Choose a 1-based line that exists in the tracked file.")
        index = line - 1
        original = lines[index]
        lines[index], count = pattern.subn(lambda _: replacement, original)
        if not count:
            raise ValueError("The exact email does not occur on that line.")
        changes.append((line, original.rstrip("\r\n"), count))
    return "".join(lines), changes
