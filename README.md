# nodebb-plugin-paymos

Official zero-dependency [Paymos](https://paymos.io) plugin for **NodeBB 3.x and 4.x** (Node.js >= 20).

Accept crypto payments in your NodeBB community or custom NodeBB plugins with a canonical HMAC-SHA256 Merchant API client, fail-closed raw-body webhook receiver, RFC 9457 `ProblemDetails` error responses, and write-only Admin Control Panel (ACP) credential storage.

## Overview

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or KYB gating Sandbox or Production at sign-up.

- **Supported crypto assets (5):** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places).
- **Supported networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Supported fiat pricing currencies:** 45 ISO 4217 currencies (`0` decimals: `JPY`, `KRW`, `VND`, `CLP`; `3` decimals: `BHD`, `KWD`; `2` decimals: 39 remaining supported currencies).
- **Fees:** Standard **1.0%** incoming processing fee per settled transfer (floored, configurable `0–100%` payer pass-through); high-volume merchants may qualify for a reduced rate of **0.3%** on request. Withdrawals carry a **0% Paymos withdrawal commission** with only a disclosed subsidised network fee. See [Paymos Pricing](https://paymos.io/pricing).
- **Single API host:** `https://api.paymos.io` serves both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).
- **Hosted Checkout:** `https://checkout.paymos.io/invoice/{invoice_id}` (and `https://pay.paymos.io/i/{invoice_id}`).

## Features

- **Zero runtime dependencies:** Built purely on Node.js >= 20 built-ins (`node:crypto`, `node:net`, global `fetch`).
- **NodeBB 3.x & 4.x hooks:**
  - `static:app.load` mounts the ACP page at `/admin/plugins/paymos` and the verified raw-body webhook receiver at `POST /api/paymos/webhook`.
  - `filter:admin.header.build` adds **Paymos** under ACP → Plugins.
  - `static:api.routes` exposes `/api/v3/plugins/paymos/webhook`, admin-only `GET / PUT /api/v3/plugins/paymos/settings`, and admin-only `GET /api/v3/plugins/paymos/status`.
- **Fail-closed webhook receiver:**
  - Installs a path-scoped raw-body capture middleware directly ahead of Express's global `jsonParser` on NodeBB 3.x and 4.x so exact request bytes are preserved before body parsing.
  - Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}` with multi-`v1` secret rotation support) over exact raw UTF-8 request bytes using constant-time `crypto.timingSafeEqual`.
  - Enforces configurable replay window tolerance (`0..86400` s, default `300` s) and bounded request body size (default `1 MiB`, `413 Payload Too Large` with `Connection: close` on overflow).
  - Deduplicates deliveries by `event_id` with in-flight locking (`InMemoryDedupStore` by default; pluggable Redis-backed store supported for multi-process NodeBB clusters).
  - Fires transactional `static:paymos.webhook` and `static:paymos.<event_type>` hooks first (errors propagate, release the dedup lock, and return HTTP `500` so Paymos retries), followed by `action:paymos.webhook` and `action:paymos.<event_type>` observer hooks (covering all 18 canonical Paymos events).
  - Returns strictly **RFC 9457 `ProblemDetails`** (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with zero secret or exception message leakage.
- **Isolated write-only ACP secrets:** Payment API secrets, Payout API secrets, and Webhook signing secrets are stored exclusively in the private NodeBB database object `plugin:paymos:secrets` (never in `meta.settings` / Socket.IO `admin.settings.get`), and ACP page renders and JSON settings APIs return only masked presence indicators (`hasApiSecret`, `hasWebhookSecret`).
- **Canonical Merchant API client:** Full coverage for `GET /v1/time`, Invoices (`/v1/invoices`, flat list contract, mandatory `reason` on cancel, `confirm-payment`, sandbox simulation), Payment Channels (`/v1/payment-channels`), Channel Deposits (`/v1/payment-channel-deposits`), Refunds (`/v1/refunds`), Withdrawals (`/v1/withdrawals`), Balances (`/v1/balances`), and cursor pagination with repeated-cursor protection.

## Installation

Install from the NodeBB Admin Control Panel (**Extend → Plugins → Find Plugins**) or via npm in your NodeBB root directory:

```bash
npm install nodebb-plugin-paymos
./nodebb activate nodebb-plugin-paymos
./nodebb build
./nodebb restart
```

## Configuration

1. Open **ACP → Plugins → Paymos** (`/admin/plugins/paymos`).
2. Enter your Paymos **Project ID** (`prj_...`), **Payment API Key** (`pk_test_...` for Sandbox or `pk_live_...` for Production), and **Payment API Secret**.
3. Optionally configure a separate **Payout API Key** (`rk_test_...` / `rk_live_...`) and **Payout API Secret** for withdrawals and balance queries.
4. Enter your Paymos **Webhook Signing Secret** (`whsec_...`) and point your Paymos project webhook URL to:
   - `https://your-forum.example/api/paymos/webhook` (or `https://your-forum.example/api/v3/plugins/paymos/webhook`).
5. Click **Save**. Password inputs remain empty after saving and secrets are never returned to the browser.

## Listening to Verified Webhooks in Other NodeBB Plugins

After `nodebb-plugin-paymos` verifies the `X-Webhook-Signature` header, checks replay tolerance, validates the event envelope, and acquires the deduplication lock, it fires two hook tiers:

1. **Transactional fulfillment hooks (use these for granting memberships, crediting accounts, or fulfilling orders):**
   - `static:paymos.webhook` — fired first for every verified event.
   - `static:paymos.<event_type>` — e.g. `static:paymos.invoice.paid`, `static:paymos.invoice.paid_over`, `static:paymos.withdrawal.completed`, `static:paymos.payment_channel.deposit.confirmed`.
   - If a `static:paymos.*` listener throws or rejects, `nodebb-plugin-paymos` releases the `event_id` deduplication lock and responds with RFC 9457 HTTP `500` so Paymos retries delivery.
2. **Fire-and-forget observer hooks (analytics, audit logs, notifications):**
   - `action:paymos.webhook` and `action:paymos.<event_type>` — fired after `static:paymos.*` succeeds.

Register a transactional hook in your companion plugin's `plugin.json`:

```json
{
  "hooks": [
    { "hook": "static:paymos.invoice.paid", "method": "onInvoicePaid" }
  ]
}
```

Handle the verified event:

```js
'use strict';

exports.onInvoicePaid = async function ({ event, event_id, data }) {
  // Fulfill forum perk, group membership, or digital purchase idempotently using event_id / data.invoice_id.
  // Throw an error on transient DB failure so Paymos retries delivery.
  const invoiceId = data.invoice_id;
  // ...
};
```

## Programmatic API Client Usage

Other NodeBB plugins can reuse the configured Paymos clients directly:

```js
'use strict';

const paymos = require('nodebb-plugin-paymos');

async function createMembershipInvoice(uid, externalOrderId) {
  const client = await paymos.getClient();
  const settings = await paymos.getSettings();

  const invoice = await client.invoices.create({
    project_id: settings.projectId,
    amount: '15.00',
    currency: settings.defaultCurrency, // e.g. 'USD'
    external_order_id: externalOrderId,
    client_id: `nodebb-uid-${uid}`,
    products: [
      {
        title: 'Community Supporter (Monthly)',
        quantity: 1,
        unit_amount: '15.00',
      },
    ],
  });

  // Hosted Checkout URL: https://checkout.paymos.io/invoice/{invoice_id}
  const checkoutUrl = paymos.catalog.isValidCheckoutUrl(invoice.payment_url)
    ? invoice.payment_url
    : paymos.catalog.buildHostedCheckoutUrl(invoice.invoice_id);

  return { invoice, checkoutUrl };
}
```

### Cancelling an Invoice (Mandatory Reason)

```js
const client = await paymos.getClient();
await client.invoices.cancel('inv_123', 'Member cancelled checkout');
```

### Checking Balances & System Time

```js
const paymentClient = await paymos.getClient();
const { server_time } = await paymentClient.system.time();

const payoutClient = await paymos.getPayoutClient();
const balances = await payoutClient.balances.get();
```

## Documentation Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & Request Signing](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## Development & Testing

```bash
npm test
npm pack --dry-run
```

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](./LICENSE).
