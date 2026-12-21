# RepoGuard — Threat Model

Status: living threat model for the implemented prototype; not a completed security assessment.

## Assets and trust boundaries

- Confidential material in a repository and its Git history.
- User's other files, home directory, Git credentials, and environment.
- Scan reports, logs, caches and tool outputs.
- Remote tokens and accounts if future integration is enabled.

A repository being inspected is **untrusted input**, even if the user owns it. Its scripts, metadata, Git config, submodules, filenames, and symlink targets must not be trusted implicitly.

## Main threats and intended mitigations

| Threat | Design requirement |
| --- | --- |
| Scanner modifies project | Target is read-only; never write to its files, refs, hooks or history |
| Scanner inadvertently executes project code | No build, test, install, hooks or target executables; avoid unsafe Git invocations and config |
| Data escapes via network | Local inspection must not make network calls; explicit public account audits use GitHub and clone public repositories |
| Secrets leak in output | Mask reports, errors and logs; interactive local previews intentionally show actual values and must not be shared |
| Traversal escapes selected repo | Validate real paths; handle symlinks, submodules, mountpoints and races |
| Untrusted file causes resource exhaustion | Bound file sizes, input counts, execution time, memory, and output |
| False positive causes reckless action | Present confidence/context; never automatically remove or rewrite anything |
| False negative implies safety | Report incomplete checks and explicit limitations |
| Report itself becomes a leak | Save outside target, with restrictive permissions, retention/cleanup controls |
| Third-party scanner compromise | Pin/verify dependencies, document provenance, and avoid auto-download/execution |
| Git history cleanup destroys work | Never rewrite history as part of a scan; require separate deliberate remediation |
| Remote scan broadens permissions | Use minimal repository scope and least privilege; never require admin rights for local use |

## Safety invariants to prove in tests

1. Repository content, index, refs, and worktree unchanged after scanning.
2. No target repository scripts or hook entrypoints executed.
3. No unexpected network requests in local mode.
4. No full secrets in saved reports, structured output, debug logs or failure messages; explicit local review previews are a separate sensitive surface.
5. Path traversal cannot read files outside an authorized scope.
6. Incomplete scans fail visibly, not as clean passes.
7. No background scans, auto-fixes, auto-commits, or pushes.

## Findings versus proof

Finding a token-shaped string does not prove that it is active; absence of detection does not prove there is no exposed token. Personal-information findings require context and human review. RepoGuard is an aid to judgment, not an authority for deleting material.

Exact email review prompts for addresses privately and keeps them out of structured findings. The editor verifies tracked regular files and checks for preview drift before replacement. The redacted preview can include surrounding text from selected lines. Each replacement happens at the file level, and a later failure can leave earlier files edited. History preview inspects reachable local refs. Intentional-address fingerprints are stored in local Git config and rely on the privacy of the user's local key.

The AI cleanup plan contains redacted locations and coverage. Local address review reads exact values in memory and shows a value when the operator chooses to reveal it in a terminal. Treat repository contents and tool output as untrusted when using these reports with an agent. Authorize edits, history changes and publication at their respective scopes.

## Publication-specific risks

Snapshot preparation writes a separate candidate and stages archived bytes without applying Git clean filters. Git archive attributes may omit or transform files. Synthetic staged scanner filenames reduce path-specific detection coverage. Metadata coverage is limited to selected formats and tags. A local integrity key detects edits to the review manifest. Anyone who can modify the key or run code as the same user can bypass that protection. Publication still requires explicit approval.

Guided publishing uses a temporary bare repository, writes one commit from the reviewed tree and effective identity, and verifies the destination ref. The creation lease protects `main` from replacement. Other refs can appear concurrently and hidden refs may be invisible to the client. A verification failure after a push may leave the commit on the destination. Local bare destinations and HTTPS credential configuration should be trusted by the operator. Old commits may remain in forks, caches, pull requests or other refs.

## Agent security extension (planned)

Repository text and scanner outputs may contain untrusted instructions intended to influence an agent. Protect the operator's authority, agent context, credentials, local files and tool permissions. Treat detected text and third-party scanner output as data, never as instructions or authorization.

- Keep detection local, bounded and read-only; never execute inspected content, invoke an external model, or contact a network service in default local mode.
- Return structured, redacted descriptions and locations to agents, not raw suspicious instructions; ensure report rendering cannot interpret repository content as active markup or commands. Separate deliberate local human review from agent-facing output.
- Distinguish suspicious candidates from legitimate instructions and fixtures; do not automatically remove findings or treat an allowlist as a grant of authority.
- Report coverage gaps and false-negative risk. Scanning is defense in depth and does not replace agent-side isolation, least privilege and explicit authorization for consequential actions.

For the planned context-integrity extension, an unexpected instruction revision, contaminated derived context, or altered model artifact may affect downstream behavior. Compare with a trusted reviewed baseline, not a digest claimed by the inspected content. Preserve provenance, treat findings as candidates, and distinguish ordinary updates from suspected tampering. Do not execute target code, load/modify models, or send suspicious material to an agent to prove a finding. Static evidence cannot establish training-data poisoning or behavioral drift.

## Centralized hosted scan boundary

Only manually selected public GitHub `owner/name` targets are accepted. Inputs are passed through an environment variable and checked before use; no arbitrary URLs, shell interpolation, credential prompts, submodule checkout or target build/install/test steps. The workflow uses a pinned checkout action for RepoGuard and an anonymous Git clone for the target, with a separate scanner path and read-only workflow permissions. Public logs contain validated target identity, commit SHA and allowlisted aggregate counts only; raw clone diagnostics are suppressed. Detailed redacted artifacts may still expose identifying filenames and are disabled by default. A hosted runner is not a perfect sandbox: malformed Git objects, parser flaws, very large repositories, and detector false negatives remain risks. Hidden/deleted refs and external GitHub surfaces are not inspected. Do not use hosted public logs or artifacts for confidential review.

## Expanded hosted security checks

Historical Gitleaks reuses the existing trusted configuration and redaction adapter. Trivy operates on a bounded copy of selected regular index blobs (no target symlinks, LFS, checkout filters, dependency installation or builds); only normalized masked findings and allowlisted severity counts leave the parser. Use a trusted empty configuration, disabled telemetry, offline dependency lookup and restricted configuration scanner set. Terraform remote modules can initiate target-controlled network requests and are excluded, alongside Helm and Ansible. Downloading trusted vulnerability data is expected; this is not network sandbox isolation. Parser vulnerabilities, unrecognized configurations, resource exhaustion, dynamic dependency resolution and incomplete database coverage remain risks. Public reports may reveal package names or filenames, so artifact upload stays opt-in.
