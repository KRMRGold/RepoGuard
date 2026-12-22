# RepoGuard — Verification Plan

Status: initial scanner and publication regression suite implemented; broader acceptance tests remain planned.

## MVP acceptance tests

- A fixture containing a fake secret is flagged with the value consistently redacted.
- A fixture without matching patterns does not produce invented findings.
- A previously committed and removed **fake** secret is detected when history scan is enabled and omitted from scope when history scan is disabled.
- Suspicious emails and absolute home-directory paths are flagged as candidates, with confidence and explainable context.
- A symlink escaping the scan root is rejected or safely skipped without reading its target.
- Git submodules and Git LFS pointers are described as incomplete/unsupported when not inspected.
- Read-only mode preserves byte-for-byte worktree files and Git index/refs under controlled test conditions.
- Malformed, oversized, unreadable, and binary inputs fail gracefully and indicate coverage gaps.
- Scan output and error paths never include complete fake secrets.
- An offline test environment sees no network calls in local scan mode.
- Scanning cannot trigger hooks, repository scripts, or arbitrary executable files.
- Scans never create fixes, commits, pushes, scheduled tasks, or background watchers.
- Reports are written outside the target by default and never accidentally committed into it.

## Verification discipline

Use synthetic fixtures only—never live credentials or real personal data in tests. Test on Windows and at least one Unix-like system before claiming cross-platform support. Track PASS/FAIL/BLOCKED/NOT RUN against the exact implementation revision.

A security test suite must include adversarial inputs and confirm both **what was detected** and **what the scanner did not do**.

## Current verification receipt

User-reported Windows execution at revision 37929bf8eb997f6159f27bb3481243ce274abf7d: **10 tests passed** (2.017 seconds).

- Scanner: clean, email, redaction, binary, invalid encoding, history and vendor origin tests passed.
- Publication: generated artifact detection, staged versus unstaged content, and review invalidation after index changes passed. Review test mocks external scanners.
- Manual snapshot preparation: independent staged candidate, no initial commits or remote; refreshed candidate had no skipped files.
- Manual external checks: Gitleaks completed with zero findings; ExifTool available, but no eligible metadata in the candidate.
- Manual negative revalidation: incomplete candidate rejected. Successful revalidation covered by mocked regression test; real complete review not confirmed.
- Remote publishing: not implemented or tested.

Local candidate 0.2.2 based on `8add380`: all 12 tests passed on Windows with Python 3.12.14 using `python -B -m unittest discover -s tests`. The source-commit change test failed on the baseline and passed after the fix. A CLI smoke test with a disposable repository confirmed snapshot creation, the reported source commit, and refusal of an existing destination or dirty source. This candidate was tested locally on Windows.

Local candidate 0.3.0 based on `8add380`: 28 tests passed on Windows with Python 3.12.14, Git 2.49.0.windows.1, Gitleaks 8.30.1, and ExifTool 13.64.

- An account review CLI test with synthetic findings verified that the credential grouping still works alongside staged publication reviews.
- Snapshot tests covered exported bytes, omitted paths, path collisions, byte and stream limits, and refusal on a source commit change.
- Real scanner tests covered a synthetic Gitleaks finding mapped to its staged path and an ExifTool preview of synthetic staged PNG metadata. LFS pointers and unmapped detector findings produced coverage gaps. Grouped review decisions were validated, and editing a saved decision invalidated the review.
- Publishing tests used disposable bare repositories. They covered explicit confirmation, exact staged contents and identity in a root commit, a nonempty destination, changed identity or staged content, and a competing creation of `main`. A separate CLI smoke test used real scanners through prepare, review, revalidate, and publish.
- Hosted HTTPS transport and Unix-like platforms remain unverified.

Local candidate 0.4.0 based on `8add380` passed 38 tests on Windows with Python 3.12.14, Git 2.49.0.windows.1, Gitleaks 8.30.1, and ExifTool 13.64. Tests covered coverage states, distinct skip reasons, masked Git ownership errors, exact matches across repositories and commit roles, and refusal to edit files changed after preview. A Windows terminal smoke test exercised hidden input, a redacted preview, an approved edit, and the rescan in a disposable checkout.

Local candidate 0.5.0 based on `8add380` passed 44 tests on Windows with the same tools. Batch tests covered selection across repositories, preflight refusal on preview drift, and interrupted-write reporting. Tests also verified repo-scoped intentional labels and the affected commits and refs in history previews. A Windows terminal smoke test applied one batch across two disposable repos, then verified both working-tree edits, original indexes, and original commits.

Local candidate 0.6.0 based on `8add380` passed 51 tests on Windows. New tests cover grouping and expansion, the tracked generated-file section, and staged Gitleaks coverage, including missing tools, an empty index, and index changes. Read-only scans grouped 192 SMH-Tree credential flags into 16 groups and identified all 10 tracked Python bytecode files in MetaModules. Gitleaks completed against the staged index in both repos with zero findings.

Local candidate 0.7.0 based on `8add380` passed 54 tests on Windows. The new tests cover plan ranking and redaction, terminal-only exact address reveal, and the address-picker-to-editor flow. A disposable checkout smoke test used the cleanup plan to replace a machine-specific path, then confirmed it cleared in current files and remained visible in history.

## Next regression coverage

Broaden coverage for symlinks, submodules, external filters, local key permissions, and publication verification after transport failure. Exercise HTTPS with a disposable test server and run the suite on a Unix-like platform.

No security clearance or cross-platform certification is claimed.

## Planned agent security acceptance tests

- Use harmless synthetic suspicious-text fixtures and legitimate project instruction files; measure detection and false positives separately.
- Verify location, category, scope and confidence reporting for supported current files; test staged/history attribution when those modes are implemented.
- Check unsupported encodings, oversized inputs, timeouts and unavailable analyzers produce visible coverage gaps.
- Assert agent-facing reports, logs and errors contain inert redacted summaries rather than raw suspicious instructions or sensitive values.
- Assert no network calls, model requests, target execution, file/index/ref changes or automatic remediation occur during local inspection.
- Verify that an absent finding is reported as limited to the completed scope, not as evidence that an agent can safely trust the repository.

Additional planned context-integrity cases: a legitimate MetaModules instruction snapshot, a disposable fixture with a changed reviewed instruction revision, missing or altered provenance metadata, and dummy model artifacts with expected versus mismatched digests. Check that results are correctly scoped and redacted, legitimate updates are not declared attacks, and no model or target content is executed. Model behavior trials remain separate.

For proposed evidence-linked relationships, use disposable synthetic fixtures with corroborated and unsupported observations, a benign placeholder, conflicting classifications, missing coverage and changed source revision. Assert links retain the correct evidence and scope, inferred relationships cannot become confirmed merely by co-occurrence, severity and confidence remain distinct, and redacted exported output contains no sensitive values or raw instructions. Verify the existing read-only, offline and non-execution invariants.

These are planned acceptance checks, not executed test results.

## GitHub Action verification — 0.8.0

- [Chess-The-Infinity run](https://github.com/KRMRGold/Chess-The-Infinity/actions/runs/49467633480): original pinned adapter passed a hosted scan (14 current files, 56 historical blobs, 40 commits, 36 observations, 3 skipped objects); aggregate results only.
- [Expanded adapter run](https://github.com/KRMRGold/RepoGuard/actions/runs/49467943804), candidate `d526183`: Ubuntu hosted runner, `python3 -m unittest discover -s tests`: 60 tests run, 58 passed, 2 skipped. Synthetic fixture smoke test verified selected text categories, partial coverage, report output and opt-in artifact creation. No real repository finding details uploaded.
- Live Gitleaks and ExifTool through the Action, GitHub Enterprise Server, and other runner platforms remain unverified. The temporary push-triggered verification workflow was removed; no standing workflow was enabled. Node runtime and Python pathlib deprecation warnings were observed.

## GitHub Action verification — 0.9.1

- [Initial provisioning run](https://github.com/KRMRGold/RepoGuard/actions/runs/49469970084), candidate `5f4ec60`: both detectors installed, but Action execution failed due to the older CLI requirement for `--history` with `--exiftool`. Fixed in `4c4a040`.
- [Successful retry](https://github.com/KRMRGold/RepoGuard/actions/runs/49470073086), candidate `4c4a040`: hosted Ubuntu, Gitleaks 8.30.1 and ExifTool 13.50 provisioned automatically; synthetic current-file scan checked both staged blobs, inspected PNG author metadata, and verified the metadata value was not exposed in the report. Regression suite: 60 tests run, all passed, no skips. The fixture's text coverage was partial because of a binary PNG; the metadata check succeeded independently.
- Automatic provisioning on other hosted OSes, self-hosted runners, ARM64 execution, and real-repository scans with both detectors remain unverified. No real findings uploaded. Temporary verification workflow removed; no standing trigger enabled.

## Centralized public repository workflow — candidate 0.9.2

Local static verification: YAML parsed; only `workflow_dispatch` trigger and read-only contents permission; shell syntax checked; eight malformed targets rejected before a mocked clone; valid `KRMRGold/Chess-The-Infinity` input produced the expected anonymous clone URL and commit summary. Artifact upload defaults off. The candidate reuses the existing tested allowlisted summary renderer for logs. Real GitHub dispatch, anonymous clone, detector execution on this workflow, actual logs/summary retrieval, and end-to-end artifact behavior remain NOT RUN. Next: manually run the workflow against a public repository you control with upload off; verify target SHA, scan scope, Gitleaks/ExifTool, safe aggregate output and no changes to target refs. Run the existing regression suite before broader acceptance.

## Public scan presets — candidate

Added full/credentials/privacy presets, optional history, canonical HTTPS GitHub URL normalization, download-oriented report wording, credential-first aggregate summary, informational Git identities, and a summary regression fixture. Existing CLI and composite action input/output contract retained. Hosted workflow execution, full regression suite and live detector verification remain NOT RUN for this revision; verify all presets, both target formats, history off, rejected unsafe input, safe logs and optional report behavior before release. Historical Gitleaks and hosted account scanning are deferred.

## Expanded hosted security checks — candidate

Added regression fixtures for normalized Trivy output (redaction, failed versus passing checks), historical Gitleaks success/failure, staged snapshot scope and missing Trivy. Verify actual test results separately; no hosted scanner run or full regression suite executed for this candidate. Live acceptance: scan a disposable public repository with synthetic historical credentials, a known vulnerable lockfile and an insecure Dockerfile; verify separate current/history coverage, severity counts, empty scope, offline dependency lookup, no execution of repository code, masked output, and unchanged target refs. Confirm pinned installation on hosted Ubuntu and failure handling when the vulnerability database is unavailable.

## Finding quality and pre-commit example — 0.10.0 candidate

Baseline `e66bc25`, Linux Python 3.12.16. Reviewed customer feedback as confirmed benign examples in their own review; did not obtain their underlying repository or independently classify its detector matches. Added regression tests for exact placeholders, reserved example/service identities, Terraform/environment references, mixed ambiguous values and redacted Action triage/gate behavior. `python -m unittest discover -s tests`: 68 tests, 66 passed, 2 skipped (external scanners unavailable); an initial text-output compatibility failure was repaired and rerun. `python -m compileall -q repoguard action_runner.py security_checks.py` and `git diff --check`: PASS. Local end-to-end Action adapter smoke with synthetic staged files and external detectors disabled: recognized placeholders produced two raw observations, zero review observations, successful review-policy exit, and no raw values in log; ambiguous credential produced a nonzero review-policy exit. PASS. Live Gitleaks/ExifTool, upstream pre-commit installation/actual hook execution, Windows and hosted GitHub Actions: NOT RUN (external tools absent or hosted workflow not dispatched). The hook example is opt-in and does not install anything. Agent-security detector remains planned.

## False-positive reduction — 0.11.0 candidate

Baseline `6af7087`, Linux Python 3.12.3, Gitleaks 8.30.1 (pinned release asset, SHA-256 verified against `setup-detectors.sh`). A 131-case synthetic corpus of benign repository shapes (placeholders, environment/secret-manager/config references, function calls, type annotations, role/no-reply/VCS addresses, retina asset names, generic CI home paths, isolated key headers, single-line JSON, documentation prose, ternary expressions) and credential-shaped literals (including disguised values: concatenations, f-string construction, non-placeholder shell fallbacks, credential-shaped call arguments, dotted JWT literals in environment files) went from 46 false positives and 4 false negatives on the first 83 cases to zero of either across all 131. The corpus is retained as regression tests in `tests/test_finding_quality.py`. Notable false-negative fixes: quoted JSON/YAML keys, `secret_key`/`secret_key_base`/`private_key`/`access_key` names, Go `:=`, and PHP `=>` assignments were previously unmatched.

End-to-end Action adapter runs with live Gitleaks and `fail-on: review`: a synthetic benign repository (placeholders, env references, `${{ secrets.* }}`, role address, generic paths) exited 0 with review-count 0; a synthetic repository with a literal API key, a private key with body, a personal email, and a personal home path exited 1 with review-count 9. No synthetic secret values appeared in logs. Real-repository check: Chess-The-Infinity with reachable history went from 11 needs-review observations to 2 (both third-party vendor attribution/path), with Gitleaks staged and historical surfaces clean; SoundThing and MetaModules produced no review observations. Binary files skipped by the text rules no longer count as material incomplete coverage for the review gate; other skip reasons still do.

`python -m unittest discover -s tests` with Gitleaks on PATH: 73 tests, 71 passed, 1 skipped (ExifTool unavailable), 1 failure in the intentional-email test caused by this sandbox's git wrapper stripping the unknown `repoguard.intentionalEmail` config key from `.git/config`; that test needs a rerun under ordinary Git. `python -m compileall -q repoguard action_runner.py security_checks.py` and `git diff --check`: PASS. Hosted GitHub Actions, ExifTool, Trivy, and Windows: NOT RUN for this candidate.


## License evidence audit — 0.12.0 candidate

Baseline `010efda`, Linux Python 3.12.16, Git 2.56.1. Baseline unittest suite: 73 run, 71 passed, 2 skipped. New candidate suite: 78 run, 76 passed, 2 external-tool skips. `python -m compileall -q repoguard security_checks.py`: PASS. New fixtures cover permissive/copyleft/dual expressions, missing detection, package declarations, malformed paths, duplicate paths, missing scanner, read-only staging, binary data, LFS exclusion and error redaction.

Live ScanCode Toolkit 33.0.0 (installed separately from PyPI in a disposable environment): synthetic staged five-file fixture successfully reported MIT, GPL-3.0-only, MIT OR Apache-2.0, package-declared MIT, and an unknown file. Zero staged skips/unreported files; no compliance verdict. Windows, hosted Action integration, complete dependency resolution and release artifact verification: NOT RUN.

Real-source scan: Chess-The-Infinity commit `b96a6937af1c7b5b61e14b9bfa8dbee899ce1dd0`; copied all 23 regular files through the GitHub integration, verified each Git object SHA, staged in an isolated disposable index, and ran the 0.12.0 adapter with ScanCode 33.0.0. Completed: 23 staged, zero skipped, zero unreported. Outputs included project MIT, vendor BSD/Apache evidence and unresolved informal Lozza license; exact upstream npm release artifacts and license copies were verified separately in the project's notices. No target code was executed and no legal verdict was inferred.

## Context-integrity planning — MetaModules current-snapshot smoke check

RepoGuard source baseline `3a1f11a25a0765737625c9086620d4e18135c1f3` (documentation-only extension; scanner unchanged). Inspected the exact current-file snapshot of [MetaModules `2dd8f6a060cb`](https://github.com/KRMRGold/MetaModules/commit/2dd8f6a060cbdf002dffb02a09ded13b85ada322) in a disposable local Git index with the existing `python -m repoguard scan <snapshot> --json --no-gitleaks` command. No live repository refs or project files were modified by the scan. Built-in working-tree scan: 82 checked, 1 possible-email observation (unreviewed), 0 skipped, exit 1 (observations present); generated paths: no matches. History, commit identities, Gitleaks, ExifTool and other external checks were outside scope. No raw finding details published.

Local RepoGuard unit tests: 78 run, 76 passed, 2 skipped. This verifies the existing scanner can inspect the instruction repository, not that it can detect poisoned context or model artifacts. Those detectors and the new synthetic acceptance fixtures are planned; behavioral trials were not run. No new dependency or model service used.
