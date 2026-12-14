"""Read-only estimate of the local commit IDs and refs affected by an email cleanup."""

import os
import re


OID = re.compile(rb"[0-9a-f]{40}|[0-9a-f]{64}")


def preview_history(root, report, git, display):
    blob_hits = {item["blob"].encode("ascii") for item in report["findings"] if item.get("blob")}
    identity_hits = {item["commit"]: item["roles"] for item in report["commit_emails"]["matches"]}
    tree_cache, affected, commits = {}, set(), []
    rows = git(root, "log", "--all", "--topo-order", "--reverse", "--no-show-signature",
               "--no-notes", "--no-decorate", "--format=%H %T %P").splitlines()
    for row in rows:
        identifiers = row.split()
        if len(identifiers) < 2 or any(not OID.fullmatch(value) for value in identifiers):
            raise ValueError("Git returned invalid history identifiers.")
        oid, tree, *parents = identifiers
        if blob_hits and tree not in tree_cache:
            listing = git(root, "ls-tree", "-r", "-z", "--full-tree", tree.decode("ascii"))
            tree_cache[tree] = any(entry.split(b"\t", 1)[0].split()[-1] in blob_hits
                                   for entry in listing.split(b"\0") if entry)
        oid_text = oid.decode("ascii")
        roles = identity_hits.get(oid_text, [])
        file_match = tree_cache.get(tree, False)
        if roles or file_match or any(parent in affected for parent in parents):
            affected.add(oid)
            commits.append({"commit": oid_text, "file_match": file_match, "identity_roles": roles,
                            "descendant_only": not (file_match or roles)})

    refs = []
    for raw in git(root, "for-each-ref", "--format=%(refname)%00%(objecttype)%00%(objectname)%00%(*objectname)").splitlines():
        name, kind, oid, peeled = raw.split(b"\0")
        if kind == b"tag" and peeled not in affected:
            # Peel nested annotated tags as well. A tag can also point at a tree or blob.
            target = git(root, "rev-list", "-1", os.fsdecode(name), "--").strip()
        else:
            target = peeled if kind == b"tag" else oid
        if target in affected:
            refs.append({"ref": display(os.fsdecode(name)), "tip_commit": target.decode("ascii")})

    shallow = git(root, "rev-parse", "--is-shallow-repository").strip() == b"true"
    history = report["surfaces"]["file_history"]
    identities = report["surfaces"]["commit_emails"]
    partial = shallow or any(item["status"] in {"failed", "partial"} for item in (history, identities))
    return {"status": "partial" if partial else "complete", "shallow": shallow,
            "commits_checked": len(rows), "commits": commits, "refs": refs,
            "coverage": {"file_history": history, "commit_emails": identities}}
