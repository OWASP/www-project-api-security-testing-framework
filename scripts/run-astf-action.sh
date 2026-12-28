#!/usr/bin/env bash
# Runs ASTF for action.yml. Every input arrives as an environment variable so that no
# input value is ever pasted into shell source. Set ASTF_JAR_PATH to use a local JAR
# instead of downloading a release (used by the tests and for air-gapped runners).
set -uo pipefail

REPO="OWASP/www-project-api-security-testing-framework"
out() { [ -n "${GITHUB_OUTPUT:-}" ] && echo "$1=$2" >> "$GITHUB_OUTPUT"; return 0; }

if [ -z "${ASTF_TARGET_URL:-}${ASTF_CONFIG_FILE:-}" ]; then
  echo "::error::Set target-url, or config-file with a targetUrl in it."
  exit 2
fi

jar="${ASTF_JAR_PATH:-}"
if [ -z "$jar" ]; then
  tag="${ASTF_VERSION:-latest}"
  if [ "$tag" = "latest" ]; then
    # /releases/latest redirects to /releases/tag/<tag>; reading the redirect needs no API token.
    final=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") || {
      echo "::error::Could not look up the latest ASTF release."; exit 2; }
    case "$final" in
      */releases/tag/*) tag="${final##*/}" ;;
      *) echo "::error::The repository has no published release to use for version 'latest'. Set the version input."; exit 2 ;;
    esac
  fi
  case "$tag" in v*) ;; *) tag="v$tag" ;; esac
  jar="astf-$tag.jar"
  echo "Downloading ASTF $tag"
  curl -fsSL -o "$jar" "https://github.com/$REPO/releases/download/$tag/$jar" || {
    echo "::error::Could not download $jar. Check the version input."; exit 2; }
fi
out version "${tag:-local}"

args=()
[ -n "${ASTF_TARGET_URL:-}" ]      && args+=(-u "$ASTF_TARGET_URL")
[ -n "${ASTF_CONFIG_FILE:-}" ]     && args+=(-c "$ASTF_CONFIG_FILE")
[ -n "${ASTF_ENDPOINTS_FILE:-}" ]  && args+=(--endpoints-file "$ASTF_ENDPOINTS_FILE")
[ -n "${ASTF_TOKEN:-}" ]           && args+=(--token "$ASTF_TOKEN")
[ -n "${ASTF_SECONDARY_TOKEN:-}" ] && args+=(--secondary-token "$ASTF_SECONDARY_TOKEN")
[ -n "${ASTF_API_KEY:-}" ]         && args+=(--api-key "$ASTF_API_KEY")
[ -n "${ASTF_FAIL_ON:-}" ]         && args+=(--fail-on "$ASTF_FAIL_ON")
format="$(printf '%s' "${ASTF_FORMAT:-SARIF}" | tr '[:lower:]' '[:upper:]')"
report="${ASTF_OUTPUT:-astf-results.sarif}"
args+=(-f "$format" -o "$report")
if [ -n "${ASTF_EXTRA_ARGS:-}" ]; then
  extra=()
  read -r -a extra <<< "$ASTF_EXTRA_ARGS"   # split on whitespace; quoting is not supported
  # An empty array is an unbound variable under set -u in bash older than 4.4
  # (the system bash on macOS runners), which happens when extra-args is only whitespace.
  [ "${#extra[@]}" -gt 0 ] && args+=("${extra[@]}")
fi

# setup-java puts its JDK first on PATH too, but the path it reports is the one that is certain.
java_bin=java
[ -n "${ASTF_JAVA_HOME:-}" ] && [ -x "${ASTF_JAVA_HOME}/bin/java" ] && java_bin="${ASTF_JAVA_HOME}/bin/java"

"$java_bin" -jar "$jar" "${args[@]}"
rc=$?
out exit-code "$rc"
out report-path "$report"
if [ "$rc" -ge 2 ]; then echo "::error::ASTF failed with exit code $rc."; fi
exit 0   # the gate step decides whether findings fail the job, so SARIF can be uploaded first
