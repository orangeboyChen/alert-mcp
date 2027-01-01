# alert-mcp

Send structured webhooks and Grafana notifications to MCP clients subscribed to a topic. The server delivers `alert.received` through the webhook mode of [MCP Events](https://github.com/modelcontextprotocol/ext-events) (Beta).

## Run

Set these environment variables and run `go run ./cmd/alert-mcp` with Go 1.26, or build the Dockerfile. Expose the service through HTTPS.

| Variable | Value |
| --- | --- |
| `DATABASE_URL` | PostgreSQL connection string with migration permissions |
| `WEBHOOK_KEY` | Random bearer key for publishing to all topics |
| `MCP_KEY` | Separate random bearer key for subscribing to all topics |
| `CALLBACK_HOST` | Exact public receiver hostname, e.g. `receiver.example` |
| `LISTEN_ADDR` | Optional HTTP address, default `:8080` |

Generate each key with `openssl rand -hex 32`. Use one trusted subscriber identity per deployment. The MCP key also protects stored callback URLs and signing secrets. Rotating it requires resubscription. An OAuth proxy can authenticate clients and inject this key. Restrict access to the backend and omit browser Origin headers.

## Subscribe

Send JSON-RPC requests to `POST /mcp` with `Content-Type: application/json` and `Authorization: Bearer <MCP_KEY>`. Discover events with `events/list`. Register a fresh signing secret (`whsec_` plus 24–64 random bytes encoded as standard Base64) with the receiver before subscribing.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "events/subscribe",
  "params": {
    "name": "alert.received",
    "arguments": {"topic": "ops"},
    "delivery": {
      "mode": "webhook",
      "url": "https://receiver.example/events",
      "secret": "whsec_<base64>"
    },
    "ttlMs": 3600000
  }
}
```

Verify [Standard Webhooks](https://www.standardwebhooks.com/) signatures and timestamps on the raw body of every POST. Echo a signed verification request's nonce as `{"challenge":"<nonce>"}` with a 2xx response. Route deliveries by `X-MCP-Subscription-Id`, deduplicate by `webhook-id` and acknowledge after durable acceptance. Treat all alert fields as untrusted data.

Repeat the subscription before `refreshBefore` (maximum grant 24 hours). To stop, send `events/unsubscribe` with the same name, arguments and only `url` inside `delivery`. Delivery starts on subscription without replay. Failed deliveries retry up to five times with exponential backoff. HTTP 410 and 413 stop retries for that delivery only. The subscription stays active.

## Publish

```sh
curl --fail https://alerts.example/hooks/ops \
  -H "Authorization: Bearer $WEBHOOK_KEY" \
  --json '{"id":"queue-42","status":"firing","title":"Queue depth high","labels":{"service":"jobs"}}'
```

Use `firing` or `resolved`. Optional fields include `message`, string-valued `labels`, and RFC 3339 `startsAt` and `endsAt`. Reuse the ID and start time for recovery. The server deduplicates by source, topic, ID, status and start time for seven days. HTTP 202 reports the number accepted, including zero for duplicates.

For Grafana, add a **Webhook** contact point with POST to `https://alerts.example/grafana/ops`. Select Bearer authorization and enter the webhook key as credentials. Keep the default JSON body and enable resolved notifications. Each alert uses its own status, fingerprint, labels, times and summary or description. Limit batches to 256 alerts and requests to 1 MiB. Send only fields safe for the subscriber.
