# Prototype implementation status

The [usage reference](USAGE.md) is the canonical command reference; [Design](DESIGN.md) contains the development roadmap and [Verification](VERIFICATION.md) records test evidence.

The original 0.1.0 text-only scanner has evolved into a local privacy inspection and publication-preparation CLI. The current implementation supports history, account audits, commit identities, external scanners, local review state, snapshot preparation, staged verification and review revalidation.

Guided publishing supports one reviewed snapshot commit on `main` at an empty destination. History sanitization and nonempty destinations remain deferred. Local previews may reveal sensitive values. Reports are heuristic and incomplete. Sandbox isolation and race-safe traversal have not been established.
