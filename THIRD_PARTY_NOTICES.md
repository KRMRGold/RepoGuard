# Third-party notices

RepoGuard's original code is licensed under the [MIT License](LICENSE). The external tools below retain their own licenses and copyrights. RepoGuard invokes them as separate command-line programs; its hosted Action obtains selected tools directly from upstream releases or Ubuntu package repositories. ScanCode is installed separately by the user.

| Tool | Version / provisioning | Upstream license and attribution |
| --- | --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1, pinned hosted download; also supports locally installed versions | [MIT](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE); Copyright (c) 2019 Zachary Rice |
| [ExifTool](https://exiftool.org/) | Ubuntu package or local installation; 13.50 previously tested, not pinned | [Perl Artistic License or GPL, per upstream](https://github.com/exiftool/exiftool/blob/13.50/README#copyright-and-license); Copyright 2003–2026 Phil Harvey; see also [license text](https://github.com/exiftool/exiftool/blob/13.50/LICENSE) |
| [Trivy](https://github.com/aquasecurity/trivy) | 0.77.0, pinned hosted download when enabled | [Apache-2.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/LICENSE); Aqua Security and contributors |
| [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit) | Optional local tool; 33.0.0 tested | [Apache-2.0 overall, CC-BY-4.0 reference data, and additional component-specific licenses](https://pypi.org/project/scancode-toolkit/33.0.0/); nexB Inc. and contributors; see upstream [NOTICE](https://github.com/aboutcode-org/scancode-toolkit/blob/develop/NOTICE) |

## Distribution policy

- Separate execution of these tools does not by itself relicense RepoGuard. Upstream tools and their components remain subject to their own terms.
- The current detector setup downloads Gitleaks and Trivy into temporary runner directories and installs ExifTool through Ubuntu when needed. It is not a bundled scanner distribution.
- Before distributing a binary bundle, installer, container, copied upstream source or other artifact containing these tools, review the exact versions and component inventory. Preserve applicable copyright and license texts, NOTICE files, attribution, modification notices and any corresponding-source obligations. For ScanCode, review the additional data and component licenses; for ExifTool, verify the selected license and package-specific terms.
- Recheck notices when dependencies or distribution methods change. Attribution alone is not permission to redistribute.

This is an inventory of direct scanner integrations, not an exhaustive dependency or artifact compliance audit. Gitleaks and Trivy license texts were checked at the pinned tags; ExifTool's upstream terms were checked at the tested version; ScanCode's project and release metadata were consulted. Transitive components, runner packages and actual release archives have not been independently audited.

Thanks to the upstream maintainers and contributors.
