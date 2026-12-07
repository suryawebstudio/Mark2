#!/usr/bin/env bash
set -Eeuo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
artifacts_dir="${MARK_RELEASE_ARTIFACTS_DIR:-artifacts/release-security}"
image="${MARK_RELEASE_IMAGE:-mark2:release-validation}"
mkdir -p "$artifacts_dir"

require_command() {
  command -v "$1" >/dev/null 2>&1 || { echo "Missing required command: $1" >&2; exit 1; }
}

require_command npm
require_command docker

printf '%s\n' '== Dependency audit =='
npm audit --omit=dev

printf '%s\n' '== Application SBOM =='
npm sbom --package-lock-only --sbom-format cyclonedx --sbom-type application > "$artifacts_dir/application.cdx.json"
test -s "$artifacts_dir/application.cdx.json"
printf 'SBOM: %s\n' "$artifacts_dir/application.cdx.json"

printf '%s\n' '== Repository secret scan =='
docker run --rm --network host \
  -v "$repo_root:/repo:ro" \
  zricethezav/gitleaks:v8.24.2 \
  detect --source=/repo --redact --no-banner --exit-code 1

printf '%s\n' '== Build production image =='
docker build --network host --pull --tag "$image" .

printf '%s\n' '== Container image SBOM =='
docker run --rm --network host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$repo_root/$artifacts_dir:/output" \
  aquasec/trivy:0.58.2 image --format cyclonedx --output /output/image.cdx.json "$image"
test -s "$artifacts_dir/image.cdx.json"

printf '%s\n' '== Container vulnerability scan =='
docker run --rm --network host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/trivy:0.58.2 image \
  --scanners vuln \
  --severity CRITICAL,HIGH \
  --ignore-unfixed \
  --exit-code 1 "$image"

printf '%s\n' 'RELEASE SECURITY VALIDATION PASSED'
printf 'Artifacts: %s\n' "$artifacts_dir"
