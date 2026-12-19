'use strict';

const PAYMOS_DEFAULT_BASE_URL = 'https://api.paymos.io';
const PAYMOS_CHECKOUT_HOSTS = Object.freeze(['checkout.paymos.io', 'pay.paymos.io']);
const PAYMOS_CHECKOUT_URL_PREFIX = 'https://checkout.paymos.io/invoice/';
const PAYMOS_USER_AGENT = 'paymos-nodebb/1.0.0';

const PAYMOS_DEFAULT_TIMEOUT_MS = 30000;
const PAYMOS_DEFAULT_MAX_RETRIES = 2;
const PAYMOS_MAX_RETRIES_LIMIT = 10;
const PAYMOS_DEFAULT_BASE_DELAY_MS = 150;
const PAYMOS_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
const PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
const PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
const PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS = 86400;
const PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES = 1048576;
const PAYMOS_MIN_WEBHOOK_MAX_PAYLOAD_BYTES = 1024;
const PAYMOS_MAX_WEBHOOK_MAX_PAYLOAD_BYTES = 10 * 1024 * 1024;

/** 4 supported stablecoins on Paymos (2 decimal places). XAUT is gold-backed and listed separately. */
const PAYMOS_STABLECOINS = Object.freeze(['USDT', 'USDC', 'USD1', 'DAI']);

/** 1 supported gold-backed asset on Paymos (6 decimal places). */
const PAYMOS_GOLD_ASSETS = Object.freeze(['XAUT']);

/** All 5 accepted crypto assets on Paymos: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT. */
const PAYMOS_ACCEPTED_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_ASSETS,
]);

/** Invoice decimal precision per accepted crypto asset. */
const PAYMOS_ASSET_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
});

/** 13 mainnet networks supported for incoming deposits. */
const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'NEAR',
  'SUI',
  'PLASMA',
]);

/** 11 mainnet networks supported for outgoing withdrawals (NEAR and SUI are deposit-only). */
const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'PLASMA',
]);

/** Networks accepted for deposits only (not available as payout destinations). */
const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(['NEAR', 'SUI']);

/**
 * Exact 45 ISO 4217 fiat currencies supported by Paymos mapped to minor-unit decimal places:
 * - 0 decimals (4): JPY, KRW, VND, CLP
 * - 3 decimals (2): BHD, KWD
 * - 2 decimals (39): all remaining supported fiat currencies
 */
const PAYMOS_FIAT_MINOR_UNITS = Object.freeze({
  JPY: 0,
  KRW: 0,
  VND: 0,
  CLP: 0,
  BHD: 3,
  KWD: 3,
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BMD: 2,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
});

const PAYMOS_FIAT_CURRENCIES = Object.freeze(Object.keys(PAYMOS_FIAT_MINOR_UNITS).sort());

/** 9 canonical Paymos InvoiceStatus values. */
const PAYMOS_INVOICE_STATUSES = Object.freeze([
  'awaiting_client',
  'awaiting_payment',
  'confirming',
  'underpaid_waiting',
  'paid',
  'paid_over',
  'underpaid',
  'expired',
  'cancelled',
]);

/** 7 canonical Paymos WithdrawalStatus values. */
const PAYMOS_WITHDRAWAL_STATUSES = Object.freeze([
  'created',
  'pending_review',
  'signed',
  'cancelling',
  'completed',
  'failed',
  'cancelled',
]);

const PAYMOS_PAYMENT_CHANNEL_STATUSES = Object.freeze([
  'active',
  'blocked',
  'provisioning',
]);

const PAYMOS_DEPOSIT_STATUSES = Object.freeze([
  'confirming',
  'reorged',
  'confirmed',
]);

/** 18 canonical Paymos webhook event types (9 invoice, 6 withdrawal, 3 payment channel). */
const PAYMOS_WEBHOOK_EVENT_TYPES = Object.freeze([
  'invoice.awaiting_payment',
  'invoice.confirming',
  'invoice.underpaid_waiting',
  'invoice.paid',
  'invoice.paid_over',
  'invoice.underpaid',
  'invoice.expired',
  'invoice.cancelled',
  'invoice.paid_late',
  'withdrawal.created',
  'withdrawal.processing',
  'withdrawal.completed',
  'withdrawal.failed',
  'withdrawal.cancelled',
  'withdrawal.completion_rewound',
  'payment_channel.deposit.confirming',
  'payment_channel.deposit.reorged',
  'payment_channel.deposit.confirmed',
]);

const PAYMOS_REFUND_MODES = Object.freeze(['full', 'overpayment']);
const PAYMOS_SIMULATE_INVOICE_STAGES = Object.freeze([
  'paid',
  'overpaid',
  'underpay',
  'cancel',
  'paid_late',
  'expire',
  'underpaid_late',
  'other_token',
  'other_network',
  'closed_invoice',
]);
const PAYMOS_SIMULATE_REFUND_STATUSES = Object.freeze(['completed', 'failed', 'cancelled']);
const PAYMOS_SIMULATE_DEPOSIT_STAGES = Object.freeze(['confirming', 'reorged', 'confirmed']);

const STABLECOIN_SET = new Set(PAYMOS_STABLECOINS);
const GOLD_ASSET_SET = new Set(PAYMOS_GOLD_ASSETS);
const ACCEPTED_ASSET_SET = new Set(PAYMOS_ACCEPTED_ASSETS);
const DEPOSIT_NETWORK_SET = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const INVOICE_STATUS_SET = new Set(PAYMOS_INVOICE_STATUSES);
const CHECKOUT_HOST_SET = new Set(PAYMOS_CHECKOUT_HOSTS);

const FIAT_MINOR_TABLE = Object.create(null);
for (const [code, decimals] of Object.entries(PAYMOS_FIAT_MINOR_UNITS)) {
  FIAT_MINOR_TABLE[code] = decimals;
}

const WEBHOOK_EVENT_TABLE = Object.create(null);
const WEBHOOK_EVENT_SET = new Set();
for (const eventType of PAYMOS_WEBHOOK_EVENT_TYPES) {
  WEBHOOK_EVENT_TABLE[eventType] = true;
  WEBHOOK_EVENT_SET.add(eventType);
}

const INVOICE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const NON_PRINTABLE_OR_SPACE_RE = /[^\x21-\x7e]/;

function isStablecoin(code) {
  return typeof code === 'string' && STABLECOIN_SET.has(code.trim().toUpperCase());
}

function isGoldAsset(code) {
  return typeof code === 'string' && GOLD_ASSET_SET.has(code.trim().toUpperCase());
}

function isAcceptedAsset(code) {
  return typeof code === 'string' && ACCEPTED_ASSET_SET.has(code.trim().toUpperCase());
}

function isSupportedFiat(code) {
  if (typeof code !== 'string') {
    return false;
  }
  const normalized = code.trim().toUpperCase();
  return typeof FIAT_MINOR_TABLE[normalized] === 'number';
}

function getFiatMinorUnits(code) {
  if (typeof code !== 'string') {
    return null;
  }
  const normalized = code.trim().toUpperCase();
  const units = FIAT_MINOR_TABLE[normalized];
  return typeof units === 'number' ? units : null;
}

function getCurrencyMinorUnits(code) {
  if (typeof code !== 'string') {
    return null;
  }
  const normalized = code.trim().toUpperCase();
  if (typeof FIAT_MINOR_TABLE[normalized] === 'number') {
    return FIAT_MINOR_TABLE[normalized];
  }
  if (Object.prototype.hasOwnProperty.call(PAYMOS_ASSET_DECIMALS, normalized)) {
    return PAYMOS_ASSET_DECIMALS[normalized];
  }
  return null;
}

function isDepositNetwork(network) {
  return typeof network === 'string' && DEPOSIT_NETWORK_SET.has(network.trim().toUpperCase());
}

function isWithdrawalNetwork(network) {
  return typeof network === 'string' && WITHDRAWAL_NETWORK_SET.has(network.trim().toUpperCase());
}

function isInvoiceStatus(status) {
  return typeof status === 'string' && INVOICE_STATUS_SET.has(status);
}

function isWebhookEventType(eventType) {
  return (
    typeof eventType === 'string' &&
    WEBHOOK_EVENT_TABLE[eventType] === true &&
    WEBHOOK_EVENT_SET.has(eventType)
  );
}

/**
 * Builds a canonical Paymos Hosted Checkout URL: `https://checkout.paymos.io/invoice/{invoice_id}`.
 */
function buildHostedCheckoutUrl(invoiceId) {
  if (typeof invoiceId !== 'string' || !INVOICE_ID_RE.test(invoiceId)) {
    throw new TypeError('invoiceId must be 1 to 128 ASCII letters, digits, underscores, or hyphens.');
  }
  return `${PAYMOS_CHECKOUT_URL_PREFIX}${encodeURIComponent(invoiceId)}`;
}

/**
 * Validates that a Hosted Checkout redirect URL is canonical HTTPS on the allowlisted
 * `checkout.paymos.io` or `pay.paymos.io` host with no query, fragment, dot segments,
 * embedded credentials, or explicit port (including `:443`).
 */
function isValidCheckoutUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > 2048) {
    return false;
  }
  if (
    rawUrl !== rawUrl.trim() ||
    NON_PRINTABLE_OR_SPACE_RE.test(rawUrl) ||
    rawUrl.includes('\\') ||
    rawUrl.includes('?') ||
    rawUrl.includes('#')
  ) {
    return false;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:') {
    return false;
  }
  if (
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.port !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    return false;
  }

  const host = parsed.hostname.toLowerCase();
  if (!CHECKOUT_HOST_SET.has(host)) {
    return false;
  }

  const expectedOrigin = `https://${host}`;
  if (rawUrl.slice(0, expectedOrigin.length).toLowerCase() !== expectedOrigin) {
    return false;
  }
  const rawRemainder = rawUrl.slice(expectedOrigin.length);
  if (rawRemainder !== parsed.pathname || /(?:^|\/)\.\.?(?:\/|$)/.test(rawRemainder)) {
    return false;
  }

  if (host === 'checkout.paymos.io') {
    return /^\/invoice\/[A-Za-z0-9_-]{1,128}$/.test(parsed.pathname);
  }
  return /^\/i\/[A-Za-z0-9_-]{1,128}$/.test(parsed.pathname);
}

module.exports = {
  PAYMOS_DEFAULT_BASE_URL,
  PAYMOS_CHECKOUT_HOSTS,
  PAYMOS_CHECKOUT_URL_PREFIX,
  PAYMOS_USER_AGENT,
  PAYMOS_DEFAULT_TIMEOUT_MS,
  PAYMOS_DEFAULT_MAX_RETRIES,
  PAYMOS_MAX_RETRIES_LIMIT,
  PAYMOS_DEFAULT_BASE_DELAY_MS,
  PAYMOS_DEFAULT_MAX_RESPONSE_BYTES,
  PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_MIN_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_MAX_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_STABLECOINS,
  PAYMOS_GOLD_ASSETS,
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_WITHDRAWAL_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PAYMOS_DEPOSIT_STATUSES,
  PAYMOS_WEBHOOK_EVENT_TYPES,
  PAYMOS_REFUND_MODES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  isStablecoin,
  isGoldAsset,
  isAcceptedAsset,
  isSupportedFiat,
  getFiatMinorUnits,
  getCurrencyMinorUnits,
  isDepositNetwork,
  isWithdrawalNetwork,
  isInvoiceStatus,
  isWebhookEventType,
  buildHostedCheckoutUrl,
  isValidCheckoutUrl,
};
