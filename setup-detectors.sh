#!/usr/bin/env bash
# Only install trusted upstream tools on GitHub-hosted Ubuntu, never execute target code.
set -euo pipefail
RG_TRIVY="${RG_TRIVY:-false}"
for flag in "${RG_GITLEAKS}" "${RG_EXIFTOOL}" "${RG_TRIVY}"; do
  case "$flag" in true|false) ;; *) echo "RepoGuard: invalid detector option."; exit 2 ;; esac
done
if [[ "$RG_GITLEAKS" == false && "$RG_EXIFTOOL" == false && "$RG_TRIVY" == false ]]; then
  exit 0
fi
hosted_ubuntu=false
if [[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${RUNNER_OS:-}" == Linux ]] && grep -qx 'ID=ubuntu' /etc/os-release; then
  hosted_ubuntu=true
fi
if [[ "$hosted_ubuntu" == true ]]; then
  if [[ "$RG_GITLEAKS" == true ]]; then
    # Upstream GitHub release v8.30.1 asset SHA-256 digests, pinned in source.
    case "${RUNNER_ARCH:-}" in
      X64) arch=x64; digest=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
      ARM64) arch=arm64; digest=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
      *) echo "RepoGuard: unsupported Gitleaks runner architecture."; exit 2 ;;
    esac
    temp="$(mktemp -d "$RUNNER_TEMP/repoguard-tools.XXXXXXXX")"
    asset="gitleaks_8.30.1_linux_${arch}.tar.gz"
    curl --fail --silent --show-error --location --proto '=https' --retry 3 --max-time 180 \
      "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/$asset" -o "$temp/$asset"
    printf '%s  %s\n' "$digest" "$temp/$asset" | sha256sum --check --status
    mkdir "$temp/bin"
    tar -xOzf "$temp/$asset" gitleaks > "$temp/bin/gitleaks"
    chmod 0755 "$temp/bin/gitleaks"
    rm "$temp/$asset"
    echo "$temp/bin" >> "$GITHUB_PATH"
    export PATH="$temp/bin:$PATH"
  fi
  if [[ "$RG_TRIVY" == true ]]; then
    # Official release API asset digests for Trivy v0.77.0 (2026-12-01).
    case "${RUNNER_ARCH:-}" in
      X64) arch=64bit; digest=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;;
      ARM64) arch=ARM64; digest=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;;
      *) echo "RepoGuard: unsupported Trivy runner architecture."; exit 2 ;;
    esac
    temp="$(mktemp -d "$RUNNER_TEMP/repoguard-trivy.XXXXXXXX")"
    asset="trivy_0.77.0_Linux-${arch}.tar.gz"
    curl --fail --silent --show-error --location --proto '=https' --retry 3 --max-time 180 \
      "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/$asset" -o "$temp/$asset"
    printf '%s  %s\n' "$digest" "$temp/$asset" | sha256sum --check --status
    mkdir "$temp/bin"
    tar -xOzf "$temp/$asset" trivy > "$temp/bin/trivy"
    chmod 0755 "$temp/bin/trivy"
    rm "$temp/$asset"
    echo "$temp/bin" >> "$GITHUB_PATH"
    export PATH="$temp/bin:$PATH"
  fi
  if [[ "$RG_EXIFTOOL" == true ]] && ! /usr/bin/test -x /usr/bin/exiftool; then
    sudo apt-get -q update
    sudo apt-get -q -y --no-install-recommends install libimage-exiftool-perl
  fi
else
  echo "RepoGuard: automatic provisioning is limited to GitHub-hosted Ubuntu; use trusted preinstalled detectors on other runners."
fi
if [[ "$RG_GITLEAKS" == true ]]; then
  command -v gitleaks >/dev/null || { echo "RepoGuard: Gitleaks unavailable."; exit 2; }
  gitleaks version
fi
if [[ "$RG_EXIFTOOL" == true ]]; then
  command -v exiftool >/dev/null || { echo "RepoGuard: ExifTool unavailable."; exit 2; }
  exiftool -config '' -ver
fi

if [[ "$RG_TRIVY" == true ]]; then
  command -v trivy >/dev/null || { echo "RepoGuard: Trivy unavailable."; exit 2; }
fi
