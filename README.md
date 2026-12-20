# Test Data Fixture Studio

Prepare related CSV and flat JSON test fixtures with configurable field actions and deterministic, keyed HMAC-SHA256 pseudonyms. Shared namespaces preserve joins across tables. Exports contain CSV, JSON and a manifest.

## Try it

Visit [the web app](https://test-data-fixture-studio.pages.dev/) and load the synthetic example. Single-table local export runs in your browser. The paid batch API accepts up to five tables and 2 MiB combined for US$30 per batch. Each table supports up to 10,000 rows. Paid requests transmit the supplied data and key to the service.

## API

POST JSON to `/v1/preview` for one table or `/v1/pack` for a paid batch. The latter returns an x402 payment challenge. GET `/payments` for payment options. Stripe checkout requires an operator-configured secret. Manual payments require arranging delivery.

```json
{
  "key": "replace with 64 hex characters",
  "tables": [
    {"name":"users","csv":"id,email\n1,a@example.com","rules":{"id":{"action":"pseudonymize","namespace":"user"}}},
    {"name":"orders","rows":[{"user_id":1}],"rules":{"user_id":{"action":"pseudonymize","namespace":"user"}}}
  ]
}
```

Actions are `keep`, `remove`, `redact` and `pseudonymize`. Keep the key secure and reuse it for consistent output. Default rules redact some common sensitive field names. Review all fields and outputs. Pseudonymization does not guarantee anonymity or regulatory compliance. CSV exports prefix potential spreadsheet formulas.

The MCP endpoint at `/mcp` exposes inspection, single-table export and payment options. Paid batches use the HTTP API.

## Development

Run `npm ci`, `npm test`, and `npm run build:pages`. Deploy `pages` with Cloudflare Pages advanced mode. Set `STUDIO_STRIPE_SECRET_KEY` as a server-side secret to enable Stripe checkout. Never commit credentials.

MIT licensed.
