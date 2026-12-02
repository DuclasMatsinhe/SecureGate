#!/usr/bin/env bash
# Install one EXP-07 scanner into $TOOLS_DIR (added to PATH by the caller) and record its version.
# Versions come from pins.env when set there; otherwise the latest release is used and recorded,
# so a pilot run can be pinned afterwards. Release binaries are checked against the publisher's
# SHA-256 checksum file (Gitleaks against the checksum pinned in this repository).
#   install_tool.sh TOOL TOOLS_DIR OUT_VERSIONS_JSON
set -euo pipefail
tool="$1"; dir="$2"; out="$3"
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
[ -f "$here/pins.env" ] && . "$here/pins.env"
mkdir -p "$dir"
tmp="$(mktemp -d)"

latest() { gh release view -R "$1" --json tagName -q .tagName; }
fetch() {  # repo tag asset checksum-file (exact names)
  gh release download -R "$1" "$2" -D "$tmp" -p "$3" -p "$4" --clobber
  (cd "$tmp" && grep -E "[ *]$3\$" "$4" | sed 's/ \*/  /' | sha256sum -c -)
}
pipvenv() {  # name spec: the venv is created in place, since moving one breaks its scripts
  mkdir -p "$dir/venvs"
  python -m venv "$dir/venvs/$1"
  "$dir/venvs/$1/bin/pip" install -q "$2"
}

case "$tool" in
  semgrep)
    v="${SEMGREP_VERSION:-1.180.0}"; pipvenv semgrep "semgrep==$v"; ln -sf "$dir/venvs/semgrep/bin/semgrep" "$dir/semgrep" ;;
  bandit)
    spec="bandit[sarif]"; [ -n "${BANDIT_VERSION:-}" ] && spec="bandit[sarif]==$BANDIT_VERSION"
    pipvenv bandit "$spec"; ln -sf "$dir/venvs/bandit/bin/bandit" "$dir/bandit"
    v="$("$dir/bandit" --version | head -1 | awk '{print $2}')" ;;
  pip-audit)
    v="${PIP_AUDIT_VERSION:-2.10.1}"; pipvenv pip-audit "pip-audit==$v"; ln -sf "$dir/venvs/pip-audit/bin/pip-audit" "$dir/pip-audit" ;;
  osv-scanner)
    tag="${OSV_SCANNER_TAG:-$(latest google/osv-scanner)}"; v="${tag#v}"
    fetch google/osv-scanner "$tag" "osv-scanner_linux_amd64" "osv-scanner_SHA256SUMS"
    install -m 0755 "$tmp/osv-scanner_linux_amd64" "$dir/osv-scanner" ;;
  trivy-vuln|trivy-secret)
    tag="${TRIVY_TAG:-$(latest aquasecurity/trivy)}"; v="${tag#v}"
    fetch aquasecurity/trivy "$tag" "trivy_${v}_Linux-64bit.tar.gz" "trivy_${v}_checksums.txt"
    tar -xzf "$tmp/trivy_${v}_Linux-64bit.tar.gz" -C "$tmp" trivy && install -m 0755 "$tmp/trivy" "$dir/trivy" ;;
  trufflehog-git|trufflehog-fs)
    tag="${TRUFFLEHOG_TAG:-$(latest trufflesecurity/trufflehog)}"; v="${tag#v}"
    fetch trufflesecurity/trufflehog "$tag" "trufflehog_${v}_linux_amd64.tar.gz" "trufflehog_${v}_checksums.txt"
    tar -xzf "$tmp/trufflehog_${v}_linux_amd64.tar.gz" -C "$tmp" trufflehog && install -m 0755 "$tmp/trufflehog" "$dir/trufflehog" ;;
  gitleaks-git|gitleaks-dir)
    v="8.30.1"
    curl -sSfL -o "$tmp/g.tgz" "https://github.com/gitleaks/gitleaks/releases/download/v${v}/gitleaks_${v}_linux_x64.tar.gz"
    echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  $tmp/g.tgz" | sha256sum -c -
    tar -xzf "$tmp/g.tgz" -C "$tmp" gitleaks && install -m 0755 "$tmp/gitleaks" "$dir/gitleaks" ;;
  *) echo "unknown tool $tool"; exit 2 ;;
esac
printf '{"tool": "%s", "version": "%s"}\n' "$tool" "$v" > "$out"
cat "$out"
