#!/usr/bin/env bash
#
# deploy.sh - pull a published ONO image, run it under Compose, health-check it, and record
#             the deploy. Rolling back is the SAME command with an older tag or digest.
#
# Usage:
#   scripts/deploy.sh <image-ref> [compose-profile]
#
#   <image-ref>      A ghcr.io image published by CI (see .github/workflows/ci.yml), by
#                    commit SHA or - preferred for a deploy you want to be able to reproduce
#                    exactly - by digest:
#                        ghcr.io/<owner>/ono:<git-sha>
#                        ghcr.io/<owner>/ono@sha256:<digest>
#   [compose-profile] Optional Compose profile to include (e.g. tls, observability).
#
# Examples:
#   scripts/deploy.sh ghcr.io/vecna/ono:4465fbd            # deploy a build by commit SHA
#   scripts/deploy.sh ghcr.io/vecna/ono@sha256:ab12..  tls # deploy a pinned digest + TLS
#   scripts/deploy.sh ghcr.io/vecna/ono:c0bab34            # ROLL BACK: just name the old tag
#
# What it does (and does NOT do):
#   1. Pulls the exact image and resolves its content digest (the reproducible identity).
#   2. Tags it locally as `ono:prototype` - the tag compose.yml's app + executor both use -
#      so `docker compose up` runs THIS image without rebuilding.
#   3. Starts the stack (`--no-build`), waits for GET /health to return 200.
#   4. On success, appends one line to deploy.log (timestamp, ref, digest, git sha, profile).
#      On failure it exits non-zero WITHOUT recording a success; re-run with the previous
#      digest from deploy.log to roll back.
#
# It never builds an image (CI does that). It snapshots the scan store (SQLite .backup) before
# swapping the image so a bad release is recoverable; backup.sh remains the full off-instance backup.
#
# Requirements: docker + docker compose, a populated .env (EXECUTOR_TOKEN etc.), and `curl`.
# Environment overrides:
#   ONO_HEALTH_URL   health endpoint to probe        (default http://localhost:8080/health)
#   ONO_DEPLOY_LOG   deploy log path                 (default ./deploy.log)
#   HEALTH_RETRIES   health attempts, 1s apart       (default 30)

set -euo pipefail

if [[ $# -lt 1 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,45p' "$0"
  exit "$([[ $# -lt 1 ]] && echo 1 || echo 0)"
fi

ref="$1"
profile="${2:-}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"

health_url="${ONO_HEALTH_URL:-http://localhost:8080/health}"
deploy_log="${ONO_DEPLOY_LOG:-$here/deploy.log}"
health_retries="${HEALTH_RETRIES:-30}"

compose=(docker compose)
if [[ -n "$profile" ]]; then
  compose+=(--profile "$profile")
fi

if [[ ! -f "$here/.env" ]]; then
  echo "deploy: no .env found in $here (copy .env.example.production and set EXECUTOR_TOKEN)" >&2
  exit 1
fi

echo "deploy: pulling $ref"
docker pull "$ref"

# The content digest is the identity that cannot be moved - record it, not just the tag.
digest="$(docker inspect --format '{{index .RepoDigests 0}}' "$ref" 2>/dev/null || true)"
if [[ -z "$digest" ]]; then
  digest="$ref"
fi
echo "deploy: resolved digest $digest"

# Snapshot the durable scan store before swapping the image, so a bad release is recoverable.
# Best-effort and never blocks a deploy: uses SQLite's online .backup via the still-running app
# container (the DB lives on the ono_data volume); skipped cleanly for an in-memory store or a
# first deploy with no running app. (backup.sh is the full off-instance backup; this is the
# inline pre-swap safety net the deploy owns.)
bts="$(date -u +%Y%m%dT%H%M%SZ)"
if "${compose[@]}" exec -T app sqlite3 /data/scans.sqlite3 ".backup /data/pre-deploy-$bts.sqlite3" >/dev/null 2>&1; then
  echo "deploy: snapshotted the scan store to /data/pre-deploy-$bts.sqlite3 before the swap"
else
  echo "deploy: pre-deploy DB snapshot skipped (no running app, or an in-memory store)"
fi

echo "deploy: tagging as ono:prototype and starting the stack"
docker tag "$ref" ono:prototype
"${compose[@]}" up -d --no-build

echo "deploy: waiting for $health_url (up to ${health_retries}s)"
ok=""
for _ in $(seq 1 "$health_retries"); do
  if curl -fsS "$health_url" >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 1
done

git_sha="$(git -C "$here" rev-parse --short HEAD 2>/dev/null || echo unknown)"
ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [[ -z "$ok" ]]; then
  echo "deploy: FAILED - $health_url did not return 200" >&2
  echo "deploy: roll back with the previous digest from $deploy_log, e.g." >&2
  echo "        scripts/deploy.sh <previous-digest-or-tag> ${profile}" >&2
  printf '%s\tFAILED\tref=%s\tdigest=%s\tgit=%s\tprofile=%s\n' \
    "$ts" "$ref" "$digest" "$git_sha" "${profile:-none}" >>"$deploy_log"
  exit 1
fi

printf '%s\tDEPLOYED\tref=%s\tdigest=%s\tgit=%s\tprofile=%s\n' \
  "$ts" "$ref" "$digest" "$git_sha" "${profile:-none}" >>"$deploy_log"
echo "deploy: OK - healthy; recorded in $deploy_log"
