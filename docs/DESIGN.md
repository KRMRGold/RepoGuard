# RepoGuard — Design

Status: working Python CLI prototype; publication preparation implemented.

## Problem

Repositories can accidentally expose private data through tracked files, past commits, screenshots, CI logs, packages, and related public surfaces. Existing scanners are useful but fragmented. RepoGuard should make the results interpretable for someone who wants to decide what information they publish.

## Primary user journey

**Select → preview scope → scan → review → decide.**

The first release is a local CLI with a legible report. A future interactive desktop interface may present findings as browsable, filterable objects, with context and remediation previews. Favor direct inspection and understandable explanations over a dashboard of arbitrary scores.

## MVP

- Operator explicitly supplies an absolute local repository path.
- Show scan scope and status before starting.
- Read tracked working-tree files and, when explicitly selected, reachable Git history.
- Detect likely credentials using an established local scanner when installed, with a clearly documented fallback or an explicit **not checked** state.
- Detect candidate personal-information exposures conservatively (e.g., email addresses and absolute home-directory paths), allowing a local allowlist.
- Produce a machine-readable and human-readable **redacted** report outside the target repository by default.
- Include file/commit reference, category, severity, confidence, and review action; never silently copy raw evidence into reports.
- Do not alter or execute target content. Do not perform remote requests during local scans.
- Report unscanned objects, unsupported file types, and incomplete history explicitly.
- A no-findings outcome means only “no findings from completed checks within this scope.”

## Deferred

- Remote GitHub releases, issues, PRs, Actions logs, packages, and deployment audits.
- Dependency vulnerability scanning and metadata parsers, unless safely isolated.
- Authenticated and non-GitHub account discovery (public GitHub batch auditing is implemented).
- AI-powered contextual classification. Any model handoff is opt-in with a precise data preview; local processing is preferable.
- Remediation assistant, patch preview, desktop application, cloud-hosted service.

## Architecture direction

1. **Scope manager:** validates a user-selected repository and enumerates intended objects without traversing outside its boundary.
2. **Read-only collectors:** obtain selected working-tree or Git-history data; no installation/build/execution of repo code.
3. **Adapters:** invoke trusted preinstalled security tools in a constrained subprocess with explicit arguments, not shell interpolation.
4. **Finding normalizer:** groups and de-duplicates evidence, preserves traceable paths, labels confidence and scan limitations.
5. **Redacting reporter:** defaults to safe excerpts and stores outputs separately, using restrictive local permissions where supported.
6. **Review interface:** explains what was detected and leaves action under human control.

Design must explicitly address symlinks, submodules, Git LFS pointers, binary files, huge repositories, malformed data, text encoding, unexpected process output, and filesystem races. Do not claim these are solved before implementation.

## Automation boundary

There are **no self-installed scheduled jobs, repository hooks, auto-fixes, or default remote connections**. The tool runs only when asked directly or invoked by a consumer's explicitly configured workflow. Even a read-only scan should show its scope and any local output it will create. Adding a CI workflow to RepoGuard itself would require an explicit later design decision; CI must never be assumed to scan or modify a user's other projects.

## Milestones

**M0 — documented design:** constraints, threat model, prior art, and verification requirements.

**M1 — local CLI proof of concept:** manually scan a small fixture repository, emit a redacted report, with unit and integration tests.

**M2 — history, privacy and metadata:** robust history scanning, cautiously selected personal-information and metadata inspections.

**M3 — exploratory review UI:** navigate findings and evidence safely; show remediation as preview only.

**M4 — optional integrations:** authenticated remote-surface review and optional additional analyzers, each opt-in and separately documented.

## Explicitly undecided

Python and Git are the current implementation foundation. Packaging, desktop framework, broader platform support, licensing and scanner version policies remain undecided.

## Success criteria

A user can identify likely accidental exposures, understand scan coverage and the risk of each finding, and independently decide next steps without the inspection altering source material or exposing the very data it seeks to protect.

## Current implementation and continuation

The [usage reference](USAGE.md) is the canonical command reference. The implementation resides in repoguard/__main__.py; tests are in tests/. Current features include tracked and reachable-history scanning, public GitHub account audits, commit identity inspection, local review state, Gitleaks and ExifTool integration, identity preflight, independent snapshot preparation, staged verification, resumable publication review and manifest revalidation.

The first guided `publish` command reuses staged verification and Git transport. Its supported case is an independent snapshot and an empty HTTPS or local bare destination. It checks a locally authenticated review, previews the effective identity and destination, and requires confirmation before contacting the destination. It builds a root commit from the reviewed index in temporary storage and uses a creation lease on `refs/heads/main`. The command verifies the destination after the push and leaves the source and candidate checkout unchanged.

Local scan results show a status for current files, file history, commit identities, and historical embedded metadata. Exact email review uses a locally entered address to distinguish text locations from commit author and committer fields. The reviewer previews and applies selected working-tree lines after approval. Its scope is ordinary tracked UTF-8 text files. Intentional-address labels are locally keyed and scoped to one repository. A history preview estimates affected local commit IDs and refs from matches in reachable commit trees and identity fields.

Scan triage groups redacted findings by path, rule, and context hint. The report retains individual locations and their scope. A path-only check surfaces tracked generated files even when content checks skip them. Optional staged Gitleaks uses the existing index collector and reports its own coverage.

`plan-cleanup` adds a versioned action plan over that redacted evidence. The repo-local Codex skill uses it to propose, apply and verify authorized file edits. Interactive address review reveals exact values locally by selection and reuses the existing confirmation-gated editor.

Remaining work includes broader fixture and platform coverage, optional retained-history publishing, nonempty remotes, and optional git-filter-repo-based history sanitization. Each history replacement needs its own preview, approval, remote-state checks, and recovery plan.

## Planned extension — Clean Repository Migration

**Status: proposed; not implemented as a migration workflow.** Independent snapshot preparation, identity preflight, staged review and guided publishing already exist. Reuse those commands rather than create a second publication engine.

**Goal:** replace an existing repository with a reviewed, independent repository that retains intended current project files but does not import historical Git objects or private commit identities. Start with one repository; later support an explicitly selected batch with per-repository review and no bulk destructive actions.

### Proposed workflow

1. Inventory the source, its local state, intended destination and known external dependencies. Show a redacted migration plan without changing anything. Remote inventory is separately opt-in; distinguish uninspected surfaces.
2. Confirm a recoverable private local backup of the source, including history, refs and any intended uncommitted/untracked work. Keep the backup outside the publication candidate and outside public/cloud-synced paths unless explicitly authorized. Verify recoverability before suggesting retirement; do not silently discard work or modify the source.
3. Triage current and historical findings using existing scans and cleanup review. Treat genuinely exposed credentials as requiring revocation or rotation, not merely file removal. Review intended author/committer identity and GitHub noreply settings. Keep identity and secret evidence redacted in reports.
4. Prepare a separate candidate from an explicitly selected clean source commit using the existing snapshot workflow. Review omissions and transformations, licenses and attribution, LFS, submodules, ignored files, build inputs and required assets. Never copy source Git metadata, old refs, remote credentials, local review keys, or unrelated working files into the candidate. Unsupported content and unresolved coverage must be visible.
5. Verify exact staged bytes, metadata, effective identities and approved findings using existing scanners and the publication manifest. Review required build/test checks separately in an authorized environment; RepoGuard does not execute inspected project code. Any candidate change invalidates the prior review.
6. Have the operator create and confirm a new empty private destination, then reuse guided publishing with its own explicit approval. Verify the resulting root commit, expected tree and identity, and destination visibility separately; Git transport alone cannot prove privacy or absence of hidden refs.
7. Keep a local, redacted migration checklist for dependency cutover: repository links and remotes, GitHub integrations and permissions, releases/tags and assets, issues/PRs/wiki, CI and deployment configuration, packages, webhooks, hosted sites, documentation and MetaModules adoption/provenance references. Do not automatically copy old remote surfaces or expose historical metadata through cutover. Verify intended functionality and dependencies before any public visibility change.
8. Present an operator-only retirement checklist for the old repository: confirm backups and recovery, successful replacement and cutover, and known residual exposure. Making a repository private, publishing a replacement publicly, deleting a repository, rewriting old history and rotating credentials are distinct decisions. RepoGuard must not perform these automatically; repository deletion is out of scope for this feature.

### Acceptance and safety requirements

- A disposable fixture with historical synthetic private data yields a fresh root commit containing only the reviewed current files and approved identity. Preserve original worktree, index, refs, and backup; verify no source objects, tags or remotes are imported.
- Missing backup, dirty source, incomplete candidate coverage, identity drift, modified review, nonempty destination or partial publication must produce clear blocked/needs-review states; never report migration complete on partial success.
- Test destination mismatch, symlink/path traversal, interrupted migration, and resumable local checklist state; revalidate saved evidence rather than trusting stale state. Reports stay outside source/candidate and never contain raw secrets.
- Dry-run planning must not perform remote writes, change visibility, delete repositories or run target code. Mock remote inventory and use disposable destinations in integration tests. Each publication requires separate confirmation.
- Explain that replacement repositories reduce future exposure but cannot erase old forks, clones, archives, cached objects, pull request references or data already copied elsewhere. Do not promise anonymity or comprehensive removal.
- Preserve applicable license and attribution obligations. Start with a single-repository migration on disposable fixtures, then verify a small real project with the operator before expanding to batch support.

Reference for implementation: [GitHub sensitive data removal](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository) and [repository deletion](https://docs.github.com/en/repositories/creating-and-managing-repositories/deleting-a-repository). Evaluate current platform behavior before implementing remote checks.

### Additional migration modes — in-place reset and selective cleanup

**Status: planned utility capabilities; not implemented.** Keep the independent new-repository migration above as an option. Expand the existing reviewed publication engine rather than building a second engine.

- **In-place clean-history reset:** export a reviewed committed snapshot (for example, with `git archive`), initialize independent Git history, and replace an explicitly selected existing remote branch with a new root commit. Preserve the hosting repository identity, URL, and existing settings where supported; inventory integrations and history-dependent surfaces separately. This is useful for establishing a clean baseline without recreating a repository.
- **Selective history cleanup:** evaluate `git-filter-repo` for removing selected sensitive paths, values, or unwanted commit identity metadata while retaining useful history where possible. Preview the affected commits, refs, signatures, tags and collaborator impact. Credential revocation or rotation remains a separate requirement.
- **New-repository migration:** retain the existing independent destination workflow when isolation or an incompatible remote makes in-place replacement unsuitable.

#### In-place reset requirements

1. Default to a read-only dry run. Reuse identity preflight, independent snapshot preparation, staged scanning, and manifest verification. Preserve a verified private recovery backup, including work that is not committed. Show export exclusions, LFS/submodule limitations, and any differences between the source tree and candidate.
2. Inventory the exact remote repository and selected ref, expected remote commit ID, other branches and tags, branch protections/rulesets, collaborators, open PRs, release/deployment dependencies, and known residual exposure. Mark inaccessible surfaces as unverified. For shared repositories, require authorized operator approval and a coordinated write freeze/collaborator recovery plan.
3. Preview the proposed new root commit, reviewed tree and approved identity, exact destination/ref, displaced history, and recovery implications. Require separate explicit approval for each history-replacing push. Never automatically relax branch protections, delete other refs, change repository visibility, or use a blanket mirror/force push.
4. Revalidate the manifest, remote identity and expected ref immediately before publishing. Use an explicit expected-value lease (`git push --force-with-lease=<ref>:<expected-old-oid>`) on only the approved ref; abort on mismatch or rejection. Never retry with an unconditional force push. Preserve the original local repository unchanged.
5. Verify from a fresh destination inspection that the intended ref points to the approved parentless commit, the tree and identity match, and other refs were not changed. Rescan reachable history and report remaining branches/tags, PR refs, caches, forks, clones, CI logs and artifacts as separate exposure surfaces. Coordinate fresh clones or safe collaborator cutover to avoid reintroducing old history. A successful reset is not proof of permanent sensitive-data removal; eligible residual GitHub exposure may require a support request.
6. Test first with disposable bare repositories and synthetic data: clean root/tree, backup recoverability, dry-run immutability, stale lease rejection, protected/rejected destination handling, candidate tampering, other-ref preservation, interrupted publication and truthful partial-success reporting. Never run destructive tests against real project remotes.

Start with single-branch, single-repository resets; defer multi-ref and batch remediation until explicit per-ref approval and recovery are verified. Provide a redacted before/after report suitable for an authorized engineering or security review, including scope, checks, unresolved exposures and recovery status. This supports practical DevSecOps repository maintenance and incident remediation use cases without claiming comprehensive erasure.

References: [Git push and explicit leases](https://git-scm.com/docs/git-push), [Git archive](https://git-scm.com/docs/git-archive), and [GitHub sensitive data removal](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).

For future development, run the full test suite before and after changes, keep documentation and version metadata synchronized, and record actual verification results. Do not use real secrets in fixtures.

## Planned extension — Agent Security (indirect prompt injection)

**Status: proposed; not implemented. Priority: high.** Add an optional, manually initiated repository inspection category for suspicious instructions that could influence coding agents before they receive repository context. External user feedback on 2026-12-15 reconfirmed this need.

- Reuse the existing scope manager, read-only collectors, finding normalizer and redacted reporting. Start with tracked text and agent instruction/configuration files; extend to selected staged content and reachable history through existing collectors only after verifying coverage.
- Flag candidate hidden or obfuscated text, suspicious instruction overrides, unexpected requests for privileged actions, and anomalous agent configuration. Distinguish ordinary documentation, legitimate project instructions and security test fixtures from potential threats; findings need human review.
- Evaluate existing local static scanners in [Prior Art](PRIOR-ART.md) before creating new detectors. Prefer offline deterministic checks without models, remote calls, execution of target content, automatic installation, or changes to the inspected project.
- Report category, rule, location, scope, confidence, severity rationale and coverage gaps. Keep raw suspicious instructions out of agent-facing reports; use inert, redacted descriptions and separately authorized local review.
- Intended use: inspect a repository or instruction package before exposing it to an agent. A clean scan is not proof of safety; agent-side least privilege, trust boundaries and explicit action approval remain necessary.

Short-term context-integrity scope (proposed, not implemented):
- Compare agent instruction/configuration changes against an explicitly reviewed Git revision or digest manifest. Identify changed/new/missing files and unexpected authority or permission changes as review candidates; never assume a modification is malicious.
- Flag suspicious provenance or conflicting instructions in tracked context sources as potential context poisoning, not training-data poisoning. Inventory supported model artifacts, adapters, tokenizer/config files and expected digests without loading or applying them; report unsupported formats.
- Use MetaModules as a representative legitimate instruction repository and disposable synthetic variants for positive/negative cases. Treat intentional examples and dense instructions as normal content, not automatic threats. Reuse existing redacted reporting and compare findings with human-reviewed expectations. Behavioral drift belongs to separate authorized model evaluation; static scanning cannot establish it.

See [Threat Model](THREAT-MODEL.md) and [Verification Plan](VERIFICATION.md) for the corresponding safety requirements.

### Evidence-linked risk relationships (research; not implemented)

Explore an optional read-only relationship view built over normalized findings, rather than a new autonomous security scanner. Link review observations to immutable source revision/blob, redacted location, scanner/rule/version, checked scope, classification and coverage. A relationship between a finding, affected resource and relevant permission or trust boundary is a hypothesis unless supported by recorded evidence; distinguish observed relationships, inferred possibilities, confirmed findings and unknown/not checked separately. Preserve evidence references and contradictions, never infer exploitable impact or an active credential from co-occurrence. Display severity and confidence separately and keep the raw findings inspectable through the existing redacted review. No target execution, network verification, model invocation, secret disclosure or automatic remediation in local inspection. See [Prior Art](PRIOR-ART.md) and [Verification](VERIFICATION.md#planned-agent-security-acceptance-tests).

## Planned extension — Repository preservation audit

**Status: proposed; read-only.** Separate deletion/history-loss exposure from code and credential findings. For explicitly selected repositories, inspect available GitHub rulesets and their enforcement, target coverage of the default branch, force-push/deletion restrictions and bypass roles/apps. Where authorized evidence permits, report administrative or deletion permissions separately from ordinary contents-write access. If private settings or credential scopes cannot be retrieved, mark unknown rather than assuming protection or requesting broader access. Never change rulesets, grants, visibility, remotes or refs automatically.

Report missing/disabled protection, unexpected bypass and unknown independent-backup status with evidence, not a composite claim of safety. Recommend active branch restrictions without forcing a PR workflow, least-privilege agent credentials and dated independent backups. Org-owned repositories can restrict member deletion; owner-level control and provider failure still require backups. F-2 may produce local backup verification records; consume only explicit redacted evidence, not private backup contents. Test with mock public/private permission responses, missing and inactive rulesets, mismatched target, bypass and API failures. No real destructive test.

Prior art: [GitHub rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets), [repository deletion permissions](https://docs.github.com/en/rest/repos/repos#delete-a-repository), [backing up repositories](https://docs.github.com/en/repositories/archiving-a-github-repository/backing-up-a-repository).

## Planned extension — Identity, pipeline and agent workflow metadata

**Status: exploratory; not implemented.** Extend repository privacy and security inspection to metadata associated with users, automated pipelines, and AI-agent workflows. Inventory identity and provenance information (author/committer and account references, local paths, machine identifiers), CI/CD workflow configuration and artifact/log references, and agent manifests, instruction files, tool configuration, and workflow state where present within the authorized scope. Identify unintended disclosure, sensitive configuration, and trust-boundary concerns; distinguish intentional public attribution and legitimate configuration from findings requiring review.

- Reuse existing identity, metadata, history, and repository-surface collectors and the planned agent-security inspection. Review established formats such as Git identity fields, CI workflow YAML, and existing agent instruction/configuration conventions before inventing new schemas.
- Make redacted, versioned findings and coverage metadata useful to human reviewers and optionally to external scripts, CI pipelines, and agentic workflows through the existing machine-readable reporting/cleanup-plan interfaces. Keep raw personal data, credentials, and untrusted instructions out of exported reports by default.
- Remain local and read-only by default. Do not execute inspected pipelines or agents, fetch remote logs or artifacts without authorization, or introduce automatic hooks, scheduled scans, or remediation. Record unsupported surfaces and distinguish observed metadata from inferred relationships.

The exact metadata taxonomy, supported formats, and integration contract remain open research questions.

## Planned extension — Reusable GitHub Action and CI integration

**Status: initial composite Action passed a GitHub-hosted Chess-The-Infinity smoke test; expanded reporting, category selection and artifact upload passed a synthetic hosted smoke test. Automatic detector provisioning and default-enabled live detector execution passed a hosted Ubuntu synthetic-fixture test; other platforms and real-repository retesting with both detectors remain unverified.** Offer RepoGuard as a public, reusable GitHub Action that consumers explicitly reference in their own workflows (for example, `KRMRGold/RepoGuard@<released-commit-sha>`). Reuse the same local Python CLI and redacted reporting contracts; the Action should be a thin adapter, not a second scanner or a hosted service. A composite Action with root `action.yml` is the initial packaging candidate; a reusable workflow or standalone CLI distribution can complement it later.

- Provide explicit inputs for scan scope, current files versus available history, supported scan categories, report format, and optional failure policy. Expose redacted machine-readable results, coverage and meaningful exit status; distinguish findings from scan errors or incomplete coverage. Default to report-only, with no automatic fixes, publication or history modification.
- The caller chooses whether to run manually, on pull requests, pushes or other pipeline events. RepoGuard does not install triggers or configure other repositories. Start with a caller-supplied checkout and document shallow-history limitations. Use minimal read permissions, no required secrets or external model services, and no execution of target repository scripts or agent instructions. Treat paths, configuration and report content as untrusted; keep raw sensitive evidence out of logs, annotations and artifacts. Any report upload or additional remote inspection is separately opt-in.
- Supply a minimal example and documented input/output contract, pin trusted dependencies and recommend immutable release commit SHAs. Validate in a disposable consumer repository with synthetic findings, clean results, incomplete history, malicious repository content and scanner failures before release. Marketplace publication is optional and separate from implementation. Preserve the local CLI as a first-class integration for non-GitHub pipelines and agents.

Prior art: [GitHub composite Actions](https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action), [reusable workflows](https://docs.github.com/en/actions/concepts/workflows-and-actions/reusing-workflow-configurations), [Gitleaks Action](https://github.com/gitleaks/gitleaks-action), and [Trivy Action](https://github.com/aquasecurity/trivy-action). Review their input, output and failure-policy patterns without adopting unnecessary dependencies.

The expanded adapter provides a default aggregate GitHub job summary, selected built-in text rules, default-enabled Gitleaks and ExifTool, automatically provisioned on GitHub-hosted Ubuntu (pinned Gitleaks digest and signed distribution package for ExifTool; explicit opt-outs and preinstalled-only on other runners), safe skip-reason counts, and explicit one-day redacted report artifact upload. Missing requested tools fail rather than silently claiming coverage. No raw path or evidence enters the public summary; detailed reports may still contain identifying filenames, so uploading remains opt-in. The existing CLI remains the only scanning engine.

## Centralized public-repository scan workflow

The manual `scan-public-repository.yml` workflow is an interface to the existing composite Action, not a second scanner. Validate a single `owner/name` input; clone anonymously over HTTPS with credential prompts, redirects, submodule checkout and local/global Git configuration disabled. Keep trusted scanner and untrusted target in separate directories on an ephemeral hosted runner. Default to reachable history and both detectors, with read-only repository permissions, bounded clone and job durations, no target code execution, and no report upload unless explicitly opted in. Log the target commit and reuse the allowlisted aggregate summary in logs so an assistant can retrieve coverage without downloading detailed findings. No target-side installation, automatic trigger or private-repository access is introduced. Public logs and optional artifacts are public-facing; use local scans when that exposure is unsuitable.

## Public scan presets and reporting

Prioritize credential exposure, security-relevant findings and clear coverage rather than treating ordinary commit attribution as a vulnerability. Keep full inspection as the default, with focused credentials and privacy/metadata presets and optional history. Accept owner/name or canonical HTTPS GitHub repository URLs; reject arbitrary URLs and unsafe path components. Keep identity observations informational in the aggregate summary (existing scanner counts and report schema remain compatible), show generated paths separately, and put credential findings first. The credentials preset uses current staged Gitleaks plus built-in history text rules when history is enabled; full historical Gitleaks integration, account-wide hosted scanning, dependency vulnerability and misconfiguration checks, and comparison between hosted runs are separate follow-up work. Do not claim a full application-security audit. Use established detectors and bounded, read-only integrations rather than invent new scanners.

## Expanded hosted security checks — candidate


Full inspection now enables Trivy dependency vulnerability and configuration checks, and both Full inspection and Secrets and credentials run historical Gitleaks when history is checked. Historical Gitleaks uses the existing account-audit adapter and scans Git changes across reachable refs; it is separate from staged Gitleaks, so observations can overlap. Trivy 0.77.0 is provisioned on hosted Ubuntu using pinned official release asset digests. It inspects supported current staged dependency manifests/lockfiles and Dockerfile, Kubernetes, CloudFormation and Azure ARM configuration formats from a bounded independent index-blob snapshot. No dependency installation, build, target scripts, external custom policies or Terraform/Helm/Ansible scanning. The offline dependency-resolution flag is enabled and telemetry is disabled; vulnerability database downloads still require network access. Missing package versions, unsupported formats, vendored code, skipped files and absent manifests limit coverage. This is not a comprehensive dependency or configuration audit. Severity totals and separate coverage appear in the aggregate summary; detailed artifacts retain masked normalized findings, never raw Trivy output. The reusable Action offers an explicit `security-checks: 'true'` opt-in for Trivy; local CLI defaults and existing scan modes remain unchanged. The hosted implementation is a candidate pending end-to-end verification.

## High-priority follow-up — Finding quality and pre-commit protection

**Status: 0.10.0 candidate; basic triage, Action reporting and opt-in upstream hook example implemented.** Following external user feedback on 2026-12-15, prioritize actionable results and prevention over raw observation counts. Existing Gitleaks integration and the existing agent-security plan remain the foundations. The reporter retains raw observations and adds conservative dispositions and a separate review count. Broader reviewed-exception persistence and native hook runtime verification remain follow-ups; agent-security scanning remains planned.

### Context-aware findings and actionable reports

- Reuse the existing rule/context hints and finding normalizer; add explicit dispositions for likely exposure, needs review, known example or non-secret reference, and intentional public identity. Keep severity, confidence, and scanner coverage separate. Do not label all pattern matches as leaked credentials or PII; do not claim a match is a confirmed exposure without evidence.
- Recognize clearly synthetic placeholder/test values, reserved example email domains, known non-secret variable/reference syntax (including secret-manager resource references), and expected public service identities. Treat ambiguous cases as review items, not automatically dismissed. Never exempt an entire example file, test directory, infrastructure language, or email domain where genuine sensitive values could also occur.
- Show likely actionable findings first and separate informational observations and reviewed false positives in local and GitHub Action summaries. Preserve underlying per-detector coverage and observation counts; distinguish repeated observations across staged/current/history from unique issues where reliable correlation is possible.
- Distinguish unreviewed Gitleaks findings from verified exposures. Improve safe local and opt-in redacted detailed reporting with rule, path/line or commit reference where available, scope, reason, and triage disposition. Keep aggregate public logs free of sensitive paths/raw values and clearly explain where to inspect details and the visibility implications. A missing location or failed detector is a coverage/reporting limitation, not a clean result.
- Evaluate Gitleaks' [allowlist and baseline mechanisms](https://github.com/gitleaks/gitleaks#creating-a-baseline) and the existing local review state before inventing a suppression system. Prefer narrow, explainable, reviewable exceptions; do not silently discard matches or perform external credential validation.

### Opt-in pre-commit protection

- Reuse [Gitleaks' documented pre-commit integration](https://github.com/gitleaks/gitleaks#pre-commit) and RepoGuard's existing staged-blob inspection/failure-policy logic. Start with a documented, explicitly installed pre-commit configuration; evaluate a RepoGuard-specific hook adapter only if it adds meaningful contextual checks or consistent reporting.
- Scan pending staged changes without executing target code or modifying files/index. Make blocking policy explicit: likely credential exposures and requested scanner failures must be distinguishable from informational placeholders and ordinary identities. Keep output redacted; do not upload findings. Do not automatically install, overwrite or enable hooks; respect existing hooks and document removal. GitHub Action scans remain a separate layer because local hooks are not guaranteed to run on every commit.
- Keep the manual scanning default and preserve the existing automation boundary.

### Acceptance criteria

- Reproduce the reported cases in a synthetic disposable repository: example environment configuration, Terraform secret-manager references, token variable names, test-key placeholders, reserved example email addresses, intentional service identities and synthetic secret-shaped values in those same file types. Measure false positives and missed detections separately against labeled fixtures.
- Verify public/local summaries distinguish actionable, informational and unreviewed findings, reconcile observation counts by detector and scope, preserve coverage, and do not leak raw evidence.
- Exercise staged-only hook behavior with harmless synthetic matches, benign placeholders, partially staged files, existing hooks, clean commits and missing/failed scanners. Verify explicit installation/removal, redaction, appropriate exit status, no target code execution and no unintended changes to working tree or index. Test Windows and Linux before claiming cross-platform support.

## License and attribution audit (local candidate 0.12.0)

The local `licenses` command implements an opt-in read-only license evidence audit using [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit) for file-level license and copyright evidence. Evaluate [OSS Review Toolkit](https://github.com/oss-review-toolkit/ort) for deeper dependency analysis and [REUSE](https://reuse.software/) for declaration checks; use [SPDX](https://spdx.org/licenses/) identifiers. Do not implement a competing license detector.

Inspect committed or staged snapshots without executing target code. Inventory dependencies, vendored source, assets, model files and notices; distinguish declared from detected licenses, missing evidence and unsupported formats. Record scanner version, scope, exclusions and failures. Classify obligations against explicitly selected distribution/use policies; unknown evidence requires review, not a pass. Suggest notice and README corrections without automatically changing licenses or publishing sensitive evidence.

Acceptance: test synthetic permissive, copyleft, dual-licensed, missing-license and conflicting-notice fixtures; verify evidence locations, deterministic summaries, scanner failure handling and no target execution. Keep license findings separate from security severity. Validate Windows and hosted Linux before claiming support. No legal compliance guarantee.

Implemented: opt-in local staged regular blob snapshot, ScanCode 33.0.0 adapter, normalized evidence and explicit partial/failed status. Dependency graph resolution, legal policy classification, release artifact checks, hosted Action integration and Windows validation remain future work.

### Planned extension — distribution artifact evidence

Audit a source snapshot and a separately selected release artifact as different surfaces. Keep the existing staged `licenses` command unchanged by default; introduce an explicit local artifact mode only after validating safe inspection and report scope.

- Accept an explicitly selected local archive, unpacked publish directory or installer as data; record the SHA-256 digest, size, source revision/build reference if supplied, scanner versions and actual inspected files. Reuse established artifact readers, ScanCode Toolkit, SPDX/CycloneDX SBOM tooling and supply-chain manifests rather than writing a new binary parser or license matcher.
- Inventory exact embedded components, bundled runtime files, license/notice texts, source-offer links and package declarations; compare with the source dependency manifest/SBOM, allowing separately declared build-only, optional and runtime-supplied dependencies. Mark missing versions, unattributed binaries, unsupported installers, archive limits, missing notices and uncertain mappings as coverage or review items, never a compliance pass.
- Inspect installer/archive contents without installation, untrusted code execution, network access or target mutation. Use bounded extraction in an isolated directory, reject path traversal, links/reparse points, nesting/decompression limits and duplicate paths. Record formats and skipped objects. Avoid raw sensitive artifact contents in logs or public reports.
- Compare observed evidence against a user-selected distribution policy and exact upstream terms; flag possible proprietary downstream-consent or redistribution conditions for review without generating or approving legal agreements. Evidence that an installer contains a notice/acceptance UI is separate from verification of the actual installed files, acceptance behavior and adequacy of reviewed terms.
- Acceptance: fixtures for source-only vs bundled dependencies, preserved/missing notices, conflicting declared/detected license evidence, unsupported installers, embedded runtime and incorrect artifact digest; adversarial zip traversal, excessive expansion, links, duplicate paths, no execution or target mutation. Verify deterministic redacted summaries and complete/partial/failed coverage. Run explicit trusted Windows installer acceptance tests separately. No automatic publication or declaration of legal compliance.

Prior art: [ScanCode](https://scancode-toolkit.readthedocs.io/), [CycloneDX](https://cyclonedx.org/), [SPDX](https://spdx.dev/), and [Microsoft's self-contained Windows App SDK deployment guidance](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/self-contained-deploy/deploy-self-contained-apps) as a concrete example of source vs packaged-runtime obligations. Artifact audit is proposed, not implemented.
