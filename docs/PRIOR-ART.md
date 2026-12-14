# RepoGuard — Prior Art

Status: research shortlist. Links are references; integration and current versions have not been verified.

## Candidate tools

- [Gitleaks](https://github.com/gitleaks/gitleaks): credential and secret detection, including Git history.
- [TruffleHog](https://github.com/trufflesecurity/trufflehog): secret discovery with optional credential verification; network-based verification **must be disabled** in default local mode.
- [OSV-Scanner](https://github.com/google/osv-scanner): optional dependency-vulnerability analysis, not a substitute for privacy checks.
- [ExifTool](https://exiftool.org/): metadata inspection for supported media and document types.
- [GitHub secret scanning](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning): platform-based detection where enabled; separate from local operation.
- [detect-secrets](https://github.com/Yelp/detect-secrets): candidate approach to local baseline and secret review.

## Evaluation questions

- Can it run reliably offline, without credentials or network verification?
- Does it avoid running any inspected project's code?
- Can outputs be safely parsed and redacted?
- Can we limit scope, follow history safely, and bound runtime?
- Is it cross-platform, well maintained, and freely usable?
- Can it mark unsupported cases as **not checked** rather than giving false assurance?

## Direction

Prefer established scanner engines to custom secret-detection regexes. Build the novel part around *privacy context, scope transparency, report safety, and human review*. Verify tool behavior and licensing before actual integration.
