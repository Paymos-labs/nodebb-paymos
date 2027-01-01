# Changelog

All notable changes to `nodebb-plugin-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.3] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-19

### Added

- Zero-dependency NodeBB 3.x and 4.x CommonJS plugin (`nodebb-plugin-paymos`) for Node.js >= 20.
- Canonical Paymos Merchant API client (`lib/client.js`, `lib/signer.js`) using `https://api.paymos.io`, `Authorization: HMAC-SHA256 {api_key}:{base64_hmac}`, and `X-Request-Timestamp`.
- Fail-closed webhook verification (`lib/webhook.js`) on `X-Webhook-Signature` with constant-time `crypto.timingSafeEqual`, multi-`v1` secret rotation, replay window protection, bounded raw-body stream reading, and pluggable deduplication.
- Strictly RFC 9457 `ProblemDetails` HTTP responses (`lib/problem.js`) with `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and secret redaction.
- Complete Paymos catalog constants (`lib/catalog.js`): 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) + gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiats with minor units, 9 `InvoiceStatus`, 18 webhook events, and Hosted Checkout URL helpers.
- Admin Control Panel page (`/admin/plugins/paymos`) and admin settings API (`/api/v3/plugins/paymos/settings`) with write-only secret handling and masked presence badges.
- NodeBB webhook action hooks `action:paymos.webhook` and `action:paymos.<event_type>` mounted at `POST /api/paymos/webhook` and `POST /api/v3/plugins/paymos/webhook`.
- Complete `node --test` test suite pinning all 20/20 Paymos SDK conformance vectors.
