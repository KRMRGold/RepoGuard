# RepoGuard — Prior Art

Status: research shortlist. Links are references; integration and current versions have not been verified.

## Candidate tools

- [Gitleaks](https://github.com/gitleaks/gitleaks): credential and secret detection, including Git history.
- [TruffleHog](https://github.com/trufflesecurity/trufflehog): secret discovery with optional credential verification; network-based verification **must be disabled** in default local mode.
- [OSV-Scanner](https://github.com/google/osv-scanner): optional dependency-vulnerability analysis, not a substitute for privacy checks.
- [ExifTool](https://exiftool.org/): metadata inspection for supported media and document types.
- [GitHub secret scanning](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning): platform-based detection where enabled; separate from local operation.
- [detect-secrets](https://github.com/Yelp/detect-secrets): candidate approach to local baseline and secret review.

## Agent-readiness assessment (adjacent research)

[Agent Compatibility](https://github.com/poteto/plugins/tree/main/agent-compatibility) combines a standalone CLI heuristic scanner with reviews of repository startup, validation loops and documentation reliability. Its JSON/Markdown outputs and deterministic-versus-workflow score separation are useful references for optional agent-readiness reporting. Keep such readiness signals separate from RepoGuard's privacy and security findings: a high compatibility score is not security evidence. Evaluate the published CLI's provenance, license, offline behavior and whether it avoids executing inspected repository code before considering reuse. Reviewed documentation 2026-12-16; no integration, dependency or composite score is adopted.

## Evaluation questions

- Can it run reliably offline, without credentials or network verification?
- Does it avoid running any inspected project's code?
- Can outputs be safely parsed and redacted?
- Can we limit scope, follow history safely, and bound runtime?
- Is it cross-platform, well maintained, and freely usable?
- Can it mark unsupported cases as **not checked** rather than giving false assurance?

## Direction

Prefer established scanner engines to custom secret-detection regexes. Build the novel part around *privacy context, scope transparency, report safety, and human review*. Verify tool behavior and licensing before actual integration.

## Agent security and indirect prompt injection (planned)

Public project descriptions reviewed on 2026-12-14; candidates are not installed, integrated or benchmarked.

- [ipi-check](https://github.com/v0lka/ipi-check): repository and agent-skill prompt-injection scanner; evaluate first for its repository-wide scope and static analysis. Its optional model classification is outside the default local mode.
- [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner): agent-skill security scanning, with static analysis and optional additional engines. Evaluate the offline static subset and disable any external or execution-based functionality.
- [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector): agent-skill security analysis including prompt injection and supply-chain risks. Evaluate local static coverage; model and network-based checks are outside the default mode.
- [OWASP LLM Prompt Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) and [AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html): guidance for layered defenses, untrusted context and agent authorization; use as design references, not scanner engines.

Compare coverage on harmless synthetic fixtures, false positives on legitimate instruction files, output redaction, offline behavior, platform compatibility, license, maintenance and resource bounds before choosing an adapter. Prefer reuse over a bespoke detection engine; no dependency has been selected. Static findings are advisory, not a security guarantee.

## Evidence-linked security review (research)

[DarkMoon](https://github.com/ASCIT31/Dark-Moon) documents specialist security agents, retained evidence and relationships between possible risks; the Community edition's possible paths are not independently verified. Its privacy gateway and tool boundary also illustrate separating sensitive values and execution from model context. Reviewed public README and relevant gateway/executor source on 2026-12-22, not executed. RepoGuard would independently evaluate only evidence provenance, redacted relationship reporting and uncertainty/coverage labeling for defensive read-only local inspection. Do not adopt its autonomous testing, dependencies or AGPL-licensed code. Compare against existing flat finding review with synthetic fixtures and human classifications; preserve RepoGuard's offline and no-target-execution boundary.

## Public-facing scan priorities

Reviewed 2026-12-15: [GitHub security features](https://docs.github.com/en/code-security/getting-started/github-security-features) emphasizes credential exposure, dependency review and code vulnerabilities; [Gitleaks](https://github.com/gitleaks/gitleaks) provides dedicated Git history secret detection and baselines; [Trivy repository scanning](https://trivy.dev/docs/latest/guide/target/repository/) covers vulnerabilities, secrets and optional misconfiguration scanning. These are product/documentation signals, not a user survey. RepoGuard prioritizes credential exposure and coverage in its hosted summary, retains privacy as a distinct focus, and should evaluate dependency/misconfiguration scanning using established engines before implementing it. [GitHub workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) supports choice and boolean inputs used for presets. No new scanner selected or installed.

## Historical credentials and static dependency/configuration checks

Reviewed Gitleaks' existing Git-history adapter and [Trivy filesystem CLI](https://www.trivy.dev/docs/latest/guide/references/configuration/cli/trivy_filesystem/), [repository coverage](https://trivy.dev/docs/latest/guide/target/repository/), [Terraform remote-module caveat](https://trivy.dev/docs/latest/guide/coverage/iac/terraform/) and [v0.77.0 release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0). Chose one additional scanner for both dependency vulnerabilities and supported configuration checks. Terraform module downloads cannot be disabled via the CLI, so restrict the misconfiguration scanner list to Dockerfile, Kubernetes, CloudFormation and Azure ARM in the first hosted candidate. Pinned Trivy asset digests verified against GitHub's release API. Scope and parser limitations remain explicit.

## Pre-commit prevention and finding triage

Reviewed the pinned [Gitleaks v8.30.1 hook definitions](https://github.com/gitleaks/gitleaks/blob/v8.30.1/.pre-commit-hooks.yaml), including the system hook's staged scanning behavior, and [Gitleaks baseline documentation](https://github.com/gitleaks/gitleaks#creating-a-baseline). Reuse the upstream hook rather than duplicate secret detection or install hooks silently. RepoGuard's context classification is a separate reporting layer; no automatic blanket allowlist or credential verification is introduced.

## Model artifact integrity and encoded modifications (research)

The [SMH-Tree research note](https://github.com/KRMRGold/SMH-Tree/blob/main/Distributed-Cognitive-Architecture.md#91-cross-model-representation-alignment-and-portable-model-customization-research) connects cross-model representation alignment with portable model customization. A user-supplied [social-media report](https://x.com/elder_plinius/status/2134821785510268939) claims that a highly compact model modification was represented as audio. The report has not been independently verified; its security relevance is that file size and extension are poor proxies for an artifact's effects.

[OWASP LLM04:2026 Supply Chain](https://genai.owasp.org/llm2026/llm042026-supply-chain/) treats weights, adapters, provenance and model transformation pipelines as supply-chain risks. Evaluate read-only inventory of model artifacts, digest and trusted-signature verification, explicit model/version and adapter lineage, format/extension mismatches and review of unexpected artifacts. Consider established model signing and AI bill-of-materials tooling rather than inventing a general payload detector. Flag unsupported formats as not checked; hashes identify bytes but do not establish safe model behavior. Do not execute, decode arbitrary concealed payloads, load models, or apply modifications as part of repository scanning. Behavioral evaluation is a separate, authorized and isolated process. No detector or dependency is adopted.

[OWASP Data and Model Poisoning](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/), [Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/), [Vector and Embedding Weaknesses](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/) and [NIST poisoning terminology](https://csrc.nist.gov/glossary/term/poisoning_attacks) distinguish training/model integrity attacks from runtime instruction manipulation and retrieval weaknesses. For RepoGuard, prioritize static evidence of suspicious context changes and model-artifact provenance. Do not infer model behavior from file text, extension or hash. [MetaModules evaluation](https://github.com/KRMRGold/MetaModules/blob/main/metamod/README.md#context-integrity-and-behavioral-drift-trials) is a complementary behavioral test design, not a scanner integration or proof of safety.
