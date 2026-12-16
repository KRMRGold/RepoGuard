# RepoGuard

**Local-first, manually initiated repository privacy and security inspection.**

RepoGuard is a standalone Python prototype for understanding what a software repository exposes and previewing local email fixes.

**Status:** Working local inspection and an initial guided publishing workflow for independent snapshots and empty destinations.

## Purpose

Answer questions such as:

- Does this project contain accidentally committed secrets, credentials, or personal information?
- Does Git history reveal information no longer present in the current files?
- Do documentation, screenshots, artifacts, or metadata expose private details?
- Are there obvious security hygiene issues worth reviewing before publication?
- Which findings are real issues, and what could be done about them?

RepoGuard reports and explains. The user can separately preview and approve a local file edit.

## Non-negotiable operating principles

1. **Manual initiation:** No background watchers, self-installed triggers, auto-fixers, or surprise operations. Consumers may explicitly invoke the read-only Action in their own workflows.
2. **Read-only targets by default:** Scans must not modify the inspected repository, its Git metadata, or its history. No automatic commits, pushes, deletes, branch changes, or credential rotation.
3. **No execution of target code:** Never run scripts, dependency-install hooks, tests, builds, or executables from a repository simply to inspect it.
4. **Local first:** Process files on the user's computer where feasible. Never upload files, findings, or secrets to external services without separate informed consent.
5. **Redaction by default:** Report the type, location, and minimal masked evidence; avoid reproducing complete secret values or unnecessary personal data.
6. **Explain uncertainty:** Distinguish confirmed issues, likely exposures, false positives, and unsupported or incomplete checks. Never equate “no findings” with “safe.”
7. **Explicit consent for consequential actions:** Proposed remediation is a separate stage with previews and individual approval. No silent edits, especially to Git history.
8. **Controlled scope:** The operator explicitly selects the repository and scan categories. Traversal must stay within allowed paths, treating symlinks and submodules cautiously.
9. **No automatic remote access:** Local scans do not call GitHub or other services unless the operator deliberately enables a clearly described remote inspection.
10. **Minimal and reversible configuration:** Prefer simple defaults, no permanent credentials, and an understandable interface.

## Planned inspection categories

| Category | Examples |
| --- | --- |
| Secrets | API tokens, passwords, private keys, committed environment files |
| Personal information | Private emails, phone numbers, usernames, machine paths, accidental personal notes |
| Git history | Sensitive content deleted from current files but still present in reachable history |
| Metadata and media | EXIF, screenshots, document metadata, embedded text |
| Repository surfaces | Docs, CI configuration, public assets, releases, packages, workflow logs |
| Security hygiene | Overly broad permissions, exposed config, risky dependency versions (optional) |

These are different checks: privacy findings should not be buried under generic dependency warnings.

## Initial workflow

1. Select an existing local Git repository and opt into specific checks.
2. Preview scan scope and any limitations (e.g., incomplete history, unavailable utilities).
3. Run a read-only inspection upon explicit command.
4. Review a **locally generated, redacted report** with severity, confidence, path, finding type, and rationale.
5. Decide on remediation separately. Preview an exact email replacement or removal in a tracked text file when needed.
6. Optionally rerun checks to verify a change.

## Project documentation

- [Design](docs/DESIGN.md): scope, user experience, architecture, and phased delivery.
- [Threat model](docs/THREAT-MODEL.md): privacy hazards and scanner-specific risks.
- [Prior art](docs/PRIOR-ART.md): established tools worth integrating rather than rebuilding.
- [Verification plan](docs/VERIFICATION.md): acceptance requirements and test strategy.

## Implementation status

Local scanning, public account audits, optional historical inspection, identity preflight, independent snapshot preparation, staged verification, interactive publication review and guided publishing are implemented. A reusable GitHub Action adapter is available as a candidate; no automatic workflows are configured.

### Scan any public GitHub repository without installing RepoGuard

1. Open [Actions → Scan public repository](https://github.com/KRMRGold/RepoGuard/actions/workflows/scan-public-repository.yml).
2. Select **Run workflow**, use the default `main` branch, and enter a public repository as `owner/name` (for example, `KRMRGold/Chess-The-Infinity`) or its HTTPS GitHub repository URL.
3. Choose **Full inspection** (default), **Secrets and credentials**, or **Privacy and file metadata**. Leave **Include reachable Git history** enabled for the broadest available coverage. Leave **Download detailed report** unchecked unless you explicitly want a potentially public one-day artifact. Click **Run workflow**.
4. Open the completed run to see its target commit, scan status, category counts, coverage and skipped objects in the job summary and logs. Share the run link with an assistant that can read GitHub Actions results if desired.

The workflow anonymously clones the selected public repository into an isolated checkout, then invokes RepoGuard's existing Action with the selected preset. Full inspection enables reachable history, Gitleaks and ExifTool by default. Secrets and credentials selects credential-shaped text and Gitleaks; Privacy and file metadata selects email/path text and ExifTool. History also inspects Git identity metadata regardless of preset, reported as informational context, not proof of a leak. Generated paths and coverage are shown separately. Credential findings are prioritized in the summary. No workflow, credential, installation, push or other modification is required in the target repository. It uses the default branch working tree and the reachable history of cloned refs; hidden/deleted refs, GitHub cached objects, submodule contents and LFS objects are not guaranteed coverage. When history and Gitleaks are enabled, the Action additionally scans reachable Git history; current and historical matches may overlap. Built-in historical text rules and supported historical metadata inspection run separately. No target code is executed. Only aggregate findings appear by default; the detailed report stays on the ephemeral runner unless explicitly uploaded. Public run inputs, summaries, logs and artifacts may be visible to others; use local inspection for sensitive work. The hosted job is manually triggered only. Private repositories, arbitrary external URLs, automatic scans and remote remediation are outside scope.


### Expanded security coverage (candidate)

Full inspection now enables Trivy dependency vulnerability and configuration checks, and both Full inspection and Secrets and credentials run historical Gitleaks when history is checked. Historical Gitleaks uses the existing account-audit adapter and scans Git changes across reachable refs; it is separate from staged Gitleaks, so observations can overlap. Trivy 0.77.0 is provisioned on hosted Ubuntu using pinned official release asset digests. It inspects supported current staged dependency manifests/lockfiles and Dockerfile, Kubernetes, CloudFormation and Azure ARM configuration formats from a bounded independent index-blob snapshot. No dependency installation, build, target scripts, external custom policies or Terraform/Helm/Ansible scanning. The offline dependency-resolution flag is enabled and telemetry is disabled; vulnerability database downloads still require network access. Missing package versions, unsupported formats, vendored code, skipped files and absent manifests limit coverage. This is not a comprehensive dependency or configuration audit. Severity totals and separate coverage appear in the aggregate summary; detailed artifacts retain masked normalized findings, never raw Trivy output. The reusable Action offers an explicit `security-checks: 'true'` opt-in for Trivy; local CLI defaults and existing scan modes remain unchanged. The hosted implementation is a candidate pending end-to-end verification.

### Use as a GitHub Action (candidate)

From a caller workflow on GitHub-hosted Ubuntu, check out the target with Git first and invoke RepoGuard. Python 3.12+ must be available (as on current hosted Ubuntu images). Gitleaks and ExifTool are enabled and automatically provisioned by default.

```yaml
- name: RepoGuard
  id: repoguard
  uses: KRMRGold/RepoGuard@main
```

For full reachable history, use a full checkout and add `history: 'true'` under `with`.

Use a reviewed full commit SHA instead of the moving `main` ref in production. For history inspection use checkout with `fetch-depth: 0`; the Action reports shallow history as incomplete. Use minimal caller permissions (`contents: read`), avoid passing secrets, and do not use privileged triggers to inspect untrusted checkout content.

| Input | Default | Purpose |
| --- | --- | --- |
| `path` | `.` | Checkout relative to workspace |
| `history` | false | Reachable historical text and commit emails; full checkout recommended |
| `commit-emails` | false | Inspect commit email metadata without historical text |
| `categories` | all | Comma-separated built-in text rules: `possible-email`, `local-home-path`, `possible-secret`, `private-key-marker` |
| `gitleaks` | true | Run Gitleaks on eligible staged blobs; automatically provisioned on hosted Ubuntu |
| `exiftool` | true | Inspect supported embedded metadata; automatically provisioned on hosted Ubuntu |
| `summary` | true | Aggregate job summary with coverage and skipped reasons |
| `upload-report` | false | Opt in to uploading the detailed redacted JSON (one-day retention) |
| `artifact-name` | repoguard-report | Unique artifact name when uploading more than one report in a run |
| `fail-on` | never | `never`, `findings`, `incomplete`, `any`, or `review`; scanner errors always fail. `review` gates on unreviewed/likely exposures or material incomplete coverage (shallow history, oversized/unreadable/LFS/unsupported-encoding skips, detector gaps), not recognized examples, routine commit identities, or binary files the text rules cannot read |

All boolean values are strings `'true'` or `'false'`. Category selection applies only to built-in text rules; separately enabled detectors retain their own scope. For local CLI category selection, repeat `--category RULE` with `scan`. On GitHub-hosted Ubuntu (x64/arm64), the Action provisions Gitleaks 8.30.1 using pinned upstream archive SHA-256 digests and installs ExifTool from the runner's signed Ubuntu package repositories if absent. Network access and standard hosted-runner package installation permissions are required. Other runners must provide trusted tools on PATH or explicitly opt out with `gitleaks: 'false'` or `exiftool: 'false'`. Missing or failed requested detectors fail the scan. Gitleaks checks staged blobs with synthetic filenames and, when history is enabled, reachable Git changes as a separate surface. ExifTool checks supported current media when history is off, or reachable committed media when history is on; unsupported formats and skipped text remain coverage gaps. Local CLI detector defaults are unchanged.

Outputs: `report-path` (runner-local JSON), `status`, `finding-count` (all observations, not confirmed exposures), `review-count` (likely exposure and needs-review file/detector observations), and `artifact-url` when uploading. The default job summary and log contain aggregate counts only; filenames, raw findings and untrusted diagnostic text are not printed. For a detailed download, opt in with `upload-report: 'true'`. Even redacted reports may contain sensitive filenames or identifiers; public-repository artifacts may be accessible to others. Review visibility before enabling upload; use a private runner/local scan for sensitive material. GitHub-hosted runner test of the original adapter succeeded on Chess-The-Infinity; the expanded adapter passed a synthetic category-selection, report-contract and artifact-upload smoke test ([run](https://github.com/KRMRGold/RepoGuard/actions/runs/49467943804)). Automatic detector provisioning and live detector execution passed a hosted Ubuntu synthetic-fixture test ([run](https://github.com/KRMRGold/RepoGuard/actions/runs/49470073086)) with Gitleaks 8.30.1 and ExifTool 13.50. Agent execution, remote audit and remediation remain outside the Action.

### Finding triage and optional pre-commit protection (candidate)

Reports distinguish likely exposure (unverified), needs review, recognized examples/non-secret references, and informational identities. Placeholder values (`your-api-key-here`, `REPLACE_ME`, `xxxx`, `<your-secret>`, published example keys), references to values stored elsewhere (environment variables, `${{ secrets.* }}`, secret-manager and config-object references, function calls, type annotations, Ansible Vault/SOPS ciphertext), reserved example addresses, role/no-reply/VCS-remote addresses, copyright attribution, generic CI/cloud home paths (`/home/runner`, `/home/ubuntu`), and isolated private-key headers without key material retain their original observations and receive a disposition and reason instead of gating review. Ambiguous shapes — concatenations, mixed lines, bare literals, non-placeholder shell fallbacks, credential-shaped call arguments — stay in review, and a real value beside a placeholder on the same line still gates. Test directories are never blanket-excluded. Gitleaks matches remain high priority, except a `generic-api-key` match on a line the built-in rules already recognized as an example or reference, which inherits that disposition; specific detector rules are never downgraded. Detector and history observations may overlap. The optional masked detailed report contains file/line, rule ID and historical commit when the scanner supplies them. Public logs remain aggregate only.

For prevention, merge the supplied [pre-commit example](examples/pre-commit-config.yaml) into a repository's existing `.pre-commit-config.yaml`. It reuses the official Gitleaks system hook (pinned to v8.30.1); install trusted Gitleaks and [pre-commit](https://pre-commit.com/) separately. Run `pre-commit install` from that repository only when you choose to enable it. Preserve existing hooks; `pre-commit uninstall` removes the pre-commit-installed hook. The hook checks staged changes and can stop a commit; Gitleaks' own findings and configuration apply independently of RepoGuard's triage. RepoGuard never installs hooks automatically. Keep CI scanning as a separate layer; local hooks are not guaranteed to run on every commit.

### Clean a checkout with Codex

Open the RepoGuard checkout in Codex and ask `$repoguard-cleanup` to scan a specific local checkout and propose fixes before sharing it on GitHub. The [repo-local skill](.agents/skills/repoguard-cleanup/SKILL.md) runs the same local CLI, uses the findings to propose targeted changes, and verifies approved edits with another scan.

```bash
python -m repoguard plan-cleanup ../my-repo --history --gitleaks --json
python -m repoguard review-addresses ../my-repo --history
```

`plan-cleanup` ranks redacted findings by evidence and scope and includes skipped or failed checks. Omit `--json` for a terminal summary. `review-addresses` runs in an interactive terminal. Choose `reveal N` to view one exact address or `fix N` to preview replacing or removing it from selected lines in current tracked files. Use a contact address you intend to make public. Address review shows older file versions and commit identities when `--history` is supplied.

Work through current-file fixes first and review the resulting diff. An existing GitHub repository can receive a normal cleanup commit in the user's approved Git workflow. A new empty repository can use the verified snapshot flow below. Prior exposures in commits can be investigated locally with `preview-email-history`.

### Inspect local coverage and clean up an email

Run these commands from the RepoGuard checkout with Python 3.12 or newer and Git. Pass the root of each local checkout you want to inspect.

```bash
python -m repoguard scan ../my-repo
python -m repoguard scan ../my-repo --history
python -m repoguard scan ../my-repo --history --gitleaks
python -m repoguard scan ../my-repo --commit-emails --json
python -m repoguard find-email ../my-repo --also ../another-repo
python -m repoguard review-email ../my-repo --also ../another-repo
python -m repoguard mark-email ../my-repo
python -m repoguard unmark-email ../my-repo
python -m repoguard preview-email-history ../my-repo --also ../another-repo
python -m repoguard edit-email ../my-repo --file README.md --line 12
```

The scan report shows a status and counts for tracked text, historical file contents, commit emails, and historical embedded metadata. It explains why a file was skipped or why Git failed. Test and fixture paths and credential context appear alongside the relevant matches. `--history` includes commit email fields and reachable file versions. Use `--commit-emails` to check commit identities without scanning historical blobs, or `--history --exiftool` to also check supported embedded metadata in historical files when ExifTool is on the PATH.

The text report shows triage hints first and groups related flags by redacted path, detector rule, and context. Groups show current, historical, and staged counts. Use `--expand GROUP` with the ID from a scan using the same repository and options, or `--details` for every group and skipped path. `--limit` sets the number of collapsed groups displayed. The JSON report includes all redacted findings, plus groups with zero-based `finding_indexes` into the `findings` array. A group can include several different values that triggered the same rule.

The generated-file section uses Git-tracked paths to flag known file types and directories, including Python bytecode, caches, virtual environments, and installed JavaScript dependencies. A generated path can also appear in the skipped-content counts. With `--gitleaks`, RepoGuard checks eligible staged index blobs and reports this scope alongside the built-in working-tree and history checks. Gitleaks receives synthetic filenames, which limits filename-specific rules.

`find-email` prompts for one address without echoing it. It searches current tracked text, reachable historical blobs, and author and committer email fields. `--current-only` limits the search to current tracked text. Add destinations with `--also` and use `--json` for a redacted report. History lists a representative path and blob for file matches and a commit ID and role for identity matches.

`review-email` numbers matches in current tracked files. Pick numbers separated by commas or type `all`, enter a replacement or leave it blank to remove the address, and check the redacted previews. Type `apply` to save the selected lines and rescan the edited files. Each batch can edit up to 25 files across the selected checkouts. RepoGuard checks all selected files before writing and reports any files written if a later write fails.

`mark-email` records an intentional address for one local repository. It remains visible in reports and becomes unavailable for selection in `review-email`. Use `unmark-email` to make it selectable again. The repository's local Git config stores a keyed fingerprint. The key lives in `~/.repoguard/email-review.key`.

`preview-email-history` shows local commits with a text or identity match, descendant commit IDs that would also change, and affected local refs. Shallow history and skipped blobs are reported as coverage gaps. Use `--json` for automation. The preview reads local history and refs. Remote visibility, commit messages, and unreachable objects are outside its scope.

`edit-email` prompts for the old and replacement addresses. A blank replacement removes the old address. It previews the chosen line with email values masked and requires you to type `apply`. The command changes only exact occurrences on that line, checks for a changed file before saving, and rescans the edited file. Git stages, commits, and remotes are outside this operation.

### Local publication preparation

Run from the RepoGuard checkout with Python 3.12 or newer and Git. Install Gitleaks and ExifTool separately for full staged verification.

```bash
python -m repoguard preflight .
python -m repoguard prepare . --snapshot --output ../candidate
python -m repoguard verify ../candidate
python -m repoguard review-publication ../candidate --manifest ../candidate-review.json
python -m repoguard revalidate ../candidate --manifest ../candidate-review.json
python -m unittest discover -s tests
```

The snapshot is a new local repository with staged files and no commits or remote. The source must be clean. Preparation records the source commit, lists omitted paths, and stages the exact archived bytes, including Git `export-subst` replacements. It rejects path collisions, configured external clean filters, and oversized snapshots. The source and extracted archive each have a 64 MiB content limit and 10,000-entry limit. The tar stream is limited to 80 MiB. After archiving, RepoGuard checks that the source is still clean and at the same commit before creating the destination.

Review previews display actual staged source and supported metadata locally. Saved manifests are redacted, use a local integrity key in `~/.repoguard/publication-review.key`, and must stay outside the candidate. Older unsigned manifests require a fresh review. External scanners use temporary staged blob copies with synthetic filenames, which limits filename-based rules. Git LFS pointers, binary files and oversized blobs are reported as coverage gaps. The commands above leave network publication to the separate `publish` command.

### Publish a reviewed snapshot

```bash
python -m repoguard publish ../candidate --manifest ../candidate-review.json --remote https://github.com/OWNER/REPOSITORY.git
```

Create an empty destination first. The destination can be a plain HTTPS Git URL using your existing credentials or the absolute path to an empty local bare repository. RepoGuard previews the destination, `refs/heads/main`, and the exact author and committer names and emails. Type `publish` to approve the operation. RepoGuard revalidates the review and identity, creates one commit in temporary storage, checks that it matches the reviewed tree, and verifies the destination ref after pushing. The candidate remains available for inspection. Only the `main` ref has a creation lease. Git cannot atomically reserve an entire repository or see hidden refs, so RepoGuard checks advertised refs both before and after pushing.

## License

Not yet selected. No license is granted by default; choose a license before inviting reuse or contributions.
