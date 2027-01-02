# alert-mcp

Send structured webhooks and Grafana notifications to MCP clients subscribed to a topic. The server delivers `alert.received` through the webhook mode of [MCP Events](https://github.com/modelcontextprotocol/ext-events) (Beta).

## Run

Set these environment variables and run `go run ./cmd/alert-mcp` with Go 1.26, or build the Dockerfile. Expose the service through HTTPS.

| Variable | Value |
| --- | --- |
| `DATABASE_URL` | PostgreSQL connection string with migration permissions |
| `WEBHOOK_KEY` | Random bearer key for publishing to all topics |
| `MCP_KEY` | Separate random bearer key for subscribing to all topics |
| `STORAGE_KEY` | Stable, independent random key for the installation identity and callback encryption |
| `EVENTS_PROFILE` | Receiver contract, `beta` (default) or `chatgpt` |
| `CALLBACK_HOST` | Legacy single public receiver hostname on HTTPS port 443 |
| `MCP_EVENTS_RECEIVERS` | Comma-separated exact HTTPS `origin=profile` entries; mutually exclusive with `CALLBACK_HOST` |
| `MCP_EVENTS_ALLOWED_CIDRS` | Optional comma-separated Fake-IP ranges within `198.18.0.0/15` |
| `LISTEN_ADDR` | Optional HTTP address, default `:8080` |

Generate each key with `openssl rand -hex 32`. Use one trusted subscriber identity per deployment. Keep `STORAGE_KEY` identical on all replicas and back it up separately from PostgreSQL. Rotate `MCP_KEY` and `WEBHOOK_KEY` independently. Subscriptions and queued deliveries survive bearer rotation. An OAuth proxy can authenticate clients and inject this key. Restrict access to the backend and omit browser Origin headers.

**Upgrade from a bearer-derived key.** Stop the old instances. Set `STORAGE_KEY` to the previous MCP key and supply a new, distinct `MCP_KEY` before restarting. An installation mismatch with stored subscriptions blocks startup. Restore the original storage key to recover access. Changing the storage key in place is unsupported. If the previous bearer may have leaked, pause publishing, drain the queue under the original configuration, stop subscriptions and provision a new storage key and fresh subscriptions before resuming.

## Choose a receiver

For an existing single-receiver deployment, keep `CALLBACK_HOST` and
`EVENTS_PROFILE` unchanged. For multiple receivers, leave `CALLBACK_HOST`
unset and configure exact HTTPS origins and their profiles at startup:

```dotenv
MCP_EVENTS_RECEIVERS=https://chat.example=chatgpt,https://agent.example:54443=beta
EVENTS_PROFILE=chatgpt
```

Each entry names a lowercase public DNS hostname and an optional exact port
(443 when omitted). Use a trusted certificate and supply a path in the callback
URL, not in the configured origin. The example hostnames are placeholders.
Wildcards, IP literals, duplicate origins, credentials, paths, and query strings
are not allowed in the origin list. Verification and delivery validate the
address at dial time and reject redirects.

For the legacy hostname configuration only public addresses are eligible by default. If a trusted transparent proxy intercepts synthetic DNS answers, set `MCP_EVENTS_ALLOWED_CIDRS` to its exact pool, for example `198.18.0.0/16`. Only `198.18.0.0/15` or its subnets are accepted. Invalid entries prevent startup. TLS still verifies the configured receiver hostname.

An operator-controlled origin explicitly listed in `MCP_EVENTS_RECEIVERS` may also resolve to ordinary private LAN addresses (IPv4 RFC1918 or IPv6 ULA). No address pin or separate allowlist is required. Only its exact hostname and effective port may use that policy; each DNS result is validated before directly dialing the selected IP. TLS continues to verify the original hostname, redirects are refused, and loopback, link-local, and other special-use destinations remain blocked. The legacy `CALLBACK_HOST` retains its existing public/Fake-IP address policy. Only list origins that the operator controls and trusts.

Set `EVENTS_PROFILE` consistently across replicas. Use `chatgpt` for an OpenAI receiver. Both profiles support `initialize` and `server/discover`, advertise events and tools, and return an empty `tools/list`. With `MCP_EVENTS_RECEIVERS`, `EVENTS_PROFILE` remains the default for requests without a callback URL, while verification errors, unsubscription, and queued delivery use the receiver origin profile. To migrate without altering existing subscriptions, keep their exact origin and profile and preserve `STORAGE_KEY`. Drain pending work before changing an existing origin’s profile or removing it.

| Receiver profile | Signed webhook ID | Verification error | Repeat unsubscribe |
| --- | --- | --- | --- |
| [Beta](https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx) (`beta`, default) | Unique per subscription delivery | `-32027` | `-32023` |
| [ChatGPT](https://developers.openai.com/plugins/build/mcp-events) (`chatgpt`) | Same as the body’s `eventId` | `-32015` | Success |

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

Repeat the subscription before `refreshBefore` (maximum grant 24 hours). To stop, send `events/unsubscribe` with the same name, arguments and only `url` inside `delivery`. Delivery starts on subscription without replay. HTTP 410 and 413 stop retries for that delivery only. The subscription stays active.

Refresh with a new secret to rotate it. Register the replacement at the receiver first. The server challenges a new key and caches successful checks for up to ten minutes. Deliveries carry both signatures for up to five minutes or the remaining old grant lifetime, whichever is shorter. A failed challenge leaves the old grant in effect.

## Publish

```sh
curl --fail https://alerts.example/hooks/ops \
  -H "Authorization: Bearer $WEBHOOK_KEY" \
  --json '{"id":"queue-42","status":"firing","title":"Queue depth high","labels":{"service":"jobs"}}'
```

Use `firing` or `resolved`. Optional fields include `message`, string-valued `labels` and RFC 3339 `startsAt` and `endsAt`. HTTP 202 reports newly accepted transitions, including zero for duplicates.

- For reliable retries, send a stable ID and a distinct `startsAt` for each incident. Reuse that start for recovery and retries. The server deduplicates each status for seven days by source, topic, ID and UTC start time.
- Without `startsAt`, send each ID in order. Consecutive repeats count once, and firing → resolved → firing creates three distinct events. The server retains the last transition for seven days. A late retry after a status change is indistinguishable from a new transition. Use explicit start times for out-of-order inputs.

For Grafana, add a **Webhook** contact point with POST to `https://alerts.example/grafana/ops`. Select Bearer authorization and enter the webhook key as credentials. Keep the default JSON body and enable resolved notifications. Each alert uses its own status, fingerprint, labels, times and summary or description. Set **Max Alerts** to **0** and group notifications so each request fits 256 alerts and 1 MiB. A normalized alert must fit 240 KiB. Send only fields safe for the subscriber.

If Grafana reports `truncatedAlerts`, the 202 response includes that omitted count alongside `accepted`. The server processes valid alerts present in the batch. Retrying the same body cannot recover alerts Grafana omitted. Monitor `partialBatches` and `truncatedAlerts` in delivery stats. They count sender reports per accepted request, including retries.

## Monitor

Use `GET /livez` for process liveness. `GET /readyz` and `/healthz` return 204 only when a queue read succeeds within two seconds and the worker has completed a successful queue transaction in the last 20 seconds. Otherwise they return 503.

Poll `GET /delivery-stats` with the MCP bearer key. Track queue depth (`pending`), oldest job age (`oldestSeconds`) and `workerOK`. Alert on growing backlog or increases in `exhausted`, `rejected` (410/413), `discarded` (inactive subscriptions) or `agedOut` (24-hour cleanup). `delivered` counts acknowledgements and `retried` counts scheduled retries. Queue measurements cover the database. Scrape each replica for counters, which reset on restart. Database failures return 503 without diagnostic details.

Delivery can repeat after a crash. Retry delays are 1, 2, 4, 8 and 16 minutes, subject to subscription expiry and cleanup. Retries keep identifiers and body, with a fresh timestamp and signature. Terminal failures leave the queue without replay.
