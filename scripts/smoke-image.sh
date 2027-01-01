#!/usr/bin/env bash
set -euo pipefail
image=$1
network="alerts-$RANDOM-$$"
db="$network-db"
app="$network-app"
cleanup() {
  docker rm -f "$app" "$db" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null
}
docker network create "$network" >/dev/null
trap cleanup EXIT
export STORAGE_KEY MCP_KEY WEBHOOK_KEY POSTGRES_PASSWORD DATABASE_URL
STORAGE_KEY=$(openssl rand -hex 32)
MCP_KEY=$(openssl rand -hex 32)
WEBHOOK_KEY=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
DATABASE_URL="postgres://postgres:$POSTGRES_PASSWORD@$db/postgres?sslmode=disable"
docker run -d --name "$db" --network "$network" -e POSTGRES_PASSWORD postgres:17-alpine >/dev/null
for _ in {1..60}; do
  if docker exec "$db" pg_isready -h localhost -U postgres >/dev/null; then break; fi
  sleep 1
done
docker run -d --name "$app" --network "$network" -p 127.0.0.1::8080 \
  -e STORAGE_KEY -e MCP_KEY -e WEBHOOK_KEY -e DATABASE_URL -e CALLBACK_HOST=receiver.example "$image" >/dev/null
base="http://$(docker port "$app" 8080/tcp)"
curl -fsS --retry 15 --retry-connrefused --retry-all-errors --retry-delay 1 "$base/readyz"
curl -fsS "$base/livez"
curl -fsS -H "Authorization: Bearer $MCP_KEY" "$base/delivery-stats" | jq -e '.workerOK and .pending == 0'
curl -fsS -H "Authorization: Bearer $MCP_KEY" --json '{"jsonrpc":"2.0","id":1,"method":"events/list"}' \
  "$base/mcp" | jq -e '.result.events[0].name == "alert.received"'
for n in 1 0; do
  curl -fsS -H "Authorization: Bearer $WEBHOOK_KEY" \
    --json '{"id":"synthetic","title":"Example","status":"firing"}' "$base/hooks/demo" |
    jq -e --argjson n "$n" '.accepted == $n'
done
curl -fsS -H "Authorization: Bearer $WEBHOOK_KEY" --json \
  '{"alerts":[{"status":"resolved","labels":{"alertname":"Example"},"startsAt":"2026-01-01T00:00:00Z"}]}' \
  "$base/grafana/demo" | jq -e '.accepted == 1'
