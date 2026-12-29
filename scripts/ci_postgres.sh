#!/usr/bin/env bash
set -euo pipefail

# Only the registry varies. Never retry an unpinned tag or pull during startup.
image=library/postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49
[[ $image =~ ^library/postgres:17@sha256:[0-9a-f]{64}$ ]] || exit 2
container=cf-ci-postgres
database=${1:?database required}
case "$database" in
  factory|cf_isolation_test) ;;
  *) exit 2 ;;
esac

selected=
for registry in mirror.gcr.io public.ecr.aws/docker docker.io; do
  if timeout -k 5s 45s docker pull "$registry/$image"; then
    selected="$registry/$image"
    break
  fi
done
[[ -n $selected ]] || { echo 'No registry supplied the pinned PostgreSQL image' >&2; exit 1; }
trap 'docker rm -fv "$container" >/dev/null' EXIT
POSTGRES_USER=postgres POSTGRES_PASSWORD=postgres POSTGRES_DB="$database" \
  docker run --pull=never -d --name "$container" \
    -e POSTGRES_USER -e POSTGRES_PASSWORD -e POSTGRES_DB \
    -p 127.0.0.1::5432 \
    --health-cmd "pg_isready -h 127.0.0.1 -U postgres -d $database" \
    --health-interval 5s --health-timeout 5s --health-retries 12 "$selected"

for ((attempt=0; attempt<45; attempt++)); do
  status=$(docker inspect --format '{{.State.Health.Status}}' "$container")
  case "$status" in
    healthy)
      address=$(docker port "$container" 5432/tcp)
      [[ "$address" =~ ^127\.0\.0\.1:([1-9][0-9]{0,4})$ ]] || exit 1
      port=${BASH_REMATCH[1]}
      (( port <= 65535 )) || exit 1
      printf 'port=%s\n' "$port" >> "${GITHUB_OUTPUT:?}"
      trap - EXIT
      exit 0 ;;
    starting) sleep 2 ;;
    *) exit 1 ;;
  esac
done
echo 'PostgreSQL health check timed out' >&2
exit 1
