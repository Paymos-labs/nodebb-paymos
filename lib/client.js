'use strict';

const { isIP } = require('node:net');
const {
  PAYMOS_DEFAULT_BASE_DELAY_MS,
  PAYMOS_DEFAULT_BASE_URL,
  PAYMOS_DEFAULT_MAX_RESPONSE_BYTES,
  PAYMOS_DEFAULT_MAX_RETRIES,
  PAYMOS_DEFAULT_TIMEOUT_MS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_MAX_RETRIES_LIMIT,
  PAYMOS_REFUND_MODES,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
  PAYMOS_USER_AGENT,
  isAcceptedAsset,
} = require('./catalog');
const {
  DEFAULT_MAX_RETRY_DELAY_MS,
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  parseProblemDetails,
  parseRetryAfterMs,
} = require('./problem');
const {
  buildCanonicalQuery,
  encodePathSegment,
  signRequestHeaders,
} = require('./signer');

const SAFE_IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const DEPOSIT_ONLY_NETWORK_SET = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const REFUND_MODE_SET = new Set(PAYMOS_REFUND_MODES);
const SIMULATE_INVOICE_STAGE_SET = new Set(PAYMOS_SIMULATE_INVOICE_STAGES);
const SIMULATE_REFUND_STATUS_SET = new Set(PAYMOS_SIMULATE_REFUND_STATUSES);
const SIMULATE_DEPOSIT_STAGE_SET = new Set(PAYMOS_SIMULATE_DEPOSIT_STAGES);
const FORBIDDEN_REFUND_FIELDS = Object.freeze([
  'amount',
  'currency',
  'network',
  'destination_address',
  'address',
  'parts',
]);

const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const DECIMAL_AMOUNT_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const CUSTOM_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');
const RESPONSE_TEXT_DECODER = new TextDecoder('utf-8');

function isRestrictedIpv4Octets(a, b, c, d) {
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) {
    return true;
  }
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function isRestrictedIpv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return true;
  const octets = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
  return isRestrictedIpv4Octets(octets[0], octets[1], octets[2], octets[3]);
}

function parseIpv6Groups(ip) {
  const lower = ip.toLowerCase();
  if (lower.includes('%')) return null;

  let work = lower;
  let ipv4Tail = null;
  const lastColon = work.lastIndexOf(':');
  if (lastColon !== -1 && work.slice(lastColon + 1).includes('.')) {
    const octets = work.slice(lastColon + 1).split('.');
    if (octets.length !== 4 || octets.some((o) => !/^\d+$/.test(o))) return null;
    const nums = octets.map(Number);
    if (nums.some((n) => n < 0 || n > 255)) return null;
    ipv4Tail = [((nums[0] << 8) | nums[1]) >>> 0, ((nums[2] << 8) | nums[3]) >>> 0];
    work = work.slice(0, lastColon);
    if (work === ':') work = '::';
    else if (work.endsWith(':')) work += ':';
  }

  const doubleColonParts = work.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side) => {
    if (side === '') return [];
    const tokens = side.split(':');
    const out = [];
    for (const token of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
      out.push(Number.parseInt(token, 16));
    }
    return out;
  };

  const left = parseSide(doubleColonParts[0] || '');
  const right = doubleColonParts.length === 2 ? parseSide(doubleColonParts[1] || '') : null;
  if (left === null || (doubleColonParts.length === 2 && right === null)) return null;

  const targetLen = ipv4Tail ? 6 : 8;
  let groups;
  if (doubleColonParts.length === 2) {
    const missing = targetLen - left.length - (right ? right.length : 0);
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...(right || [])];
  } else {
    if (left.length !== targetLen) return null;
    groups = left;
  }

  if (ipv4Tail) groups.push(...ipv4Tail);
  return groups.length === 8 ? groups : null;
}

function isRestrictedIpv6(ip) {
  const g = parseIpv6Groups(ip);
  if (g === null) return true;
  const g0 = g[0];
  const g1 = g[1];
  if ((g0 & 0xe000) !== 0x2000) return true;
  if (g0 === 0x2001 && (g1 & 0xfe00) === 0) return true;
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  if (g0 === 0x2002) return true;
  if (g0 === 0x3fff && (g1 & 0xf000) === 0) return true;
  return false;
}

function isExactLoopbackHost(rawAuthorityHost, parsedHostLower) {
  const rawLower = rawAuthorityHost.toLowerCase();
  if (rawLower === 'localhost' && parsedHostLower === 'localhost') return true;
  if (rawLower === '127.0.0.1' && parsedHostLower === '127.0.0.1') return true;
  if (rawLower === '::1' && (parsedHostLower === '[::1]' || parsedHostLower === '::1')) return true;
  return false;
}

/**
 * Validates a Paymos API `baseUrl` with strict SSRF controls.
 * - Enforces `https://` for all public hosts and restricts `paymos.io` / `*.paymos.io`
 *   strictly to the canonical `api.paymos.io` origin.
 * - Loopback origins (`localhost`, `127.0.0.1`, `[::1]`) and `http://` are rejected unless
 *   `options.allowLoopback === true` is explicitly passed for local test harnesses.
 */
function isValidBaseUrl(value, options = {}) {
  const allowLoopback = Boolean(options && options.allowLoopback === true);
  if (typeof value !== 'string' || value.length === 0) return false;
  if (value !== value.trim() || NON_PRINTABLE_ASCII_RE.test(value)) return false;
  if (/[\\?#]/.test(value)) return false;

  const schemeMatch = /^(https?):\/\//i.exec(value);
  if (!schemeMatch) return false;
  const scheme = schemeMatch[1].toLowerCase();
  const afterScheme = value.slice(schemeMatch[0].length);
  const slashIndex = afterScheme.indexOf('/');
  const rawAuthority = slashIndex === -1 ? afterScheme : afterScheme.slice(0, slashIndex);
  const rawPath = slashIndex === -1 ? '' : afterScheme.slice(slashIndex);

  if (rawAuthority === '' || rawAuthority.includes('@')) return false;
  if (rawPath !== '' && rawPath !== '/') return false;

  let rawAuthorityHost;
  let rawPort;
  let isBracketed = false;

  if (rawAuthority.startsWith('[')) {
    const bracketMatch = /^\[([^\[\]]+)\](?::(\d{1,5}))?$/.exec(rawAuthority);
    if (!bracketMatch) return false;
    rawAuthorityHost = bracketMatch[1];
    rawPort = bracketMatch[2];
    isBracketed = true;
    if (rawAuthorityHost.includes('%') || isIP(rawAuthorityHost) !== 6) return false;
  } else {
    if (rawAuthority.includes('[') || rawAuthority.includes(']')) return false;
    const hostPortMatch = /^([^:\[\]]+)(?::(\d{1,5}))?$/.exec(rawAuthority);
    if (!hostPortMatch) return false;
    rawAuthorityHost = hostPortMatch[1];
    rawPort = hostPortMatch[2];
    if (
      rawAuthorityHost.startsWith('.') ||
      rawAuthorityHost.endsWith('.') ||
      rawAuthorityHost.includes('..')
    ) {
      return false;
    }
  }

  if (rawPort !== undefined) {
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) return false;
    const portNum = Number(rawPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }

  if (parsed.protocol !== `${scheme}:`) return false;
  if (parsed.username !== '' || parsed.password !== '') return false;
  if (parsed.search !== '' || parsed.hash !== '') return false;
  if (parsed.pathname !== '/') return false;

  const parsedHostLower = parsed.hostname.toLowerCase();
  if (parsedHostLower === '' || parsedHostLower.includes('%')) return false;

  if (isExactLoopbackHost(rawAuthorityHost, parsedHostLower)) {
    return allowLoopback;
  }

  if (scheme !== 'https') {
    return false;
  }

  const parsedBareHost =
    parsedHostLower.startsWith('[') && parsedHostLower.endsWith(']')
      ? parsedHostLower.slice(1, -1)
      : parsedHostLower;

  const ipVersion = isIP(parsedBareHost);
  if (ipVersion === 4) {
    if (isBracketed || rawAuthorityHost !== parsedBareHost) return false;
    const octets = rawAuthorityHost.split('.');
    if (octets.length !== 4 || octets.some((o) => !/^(?:0|[1-9]\d{0,2})$/.test(o))) return false;
    return !isRestrictedIpv4(parsedBareHost);
  }
  if (ipVersion === 6) {
    if (!isBracketed) return false;
    return !isRestrictedIpv6(parsedBareHost);
  }
  if (isBracketed) return false;

  const dnsHost = parsedBareHost;
  if (
    dnsHost === '' ||
    dnsHost.length > 253 ||
    dnsHost.startsWith('.') ||
    dnsHost.endsWith('.') ||
    dnsHost.includes('..')
  ) {
    return false;
  }

  const labels = dnsHost.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return false;
  }

  if (
    dnsHost.endsWith('.localhost') ||
    dnsHost.endsWith('.local') ||
    dnsHost.endsWith('.internal') ||
    dnsHost.endsWith('.home.arpa') ||
    dnsHost.endsWith('.localdomain') ||
    dnsHost.endsWith('.lan') ||
    dnsHost.endsWith('.arpa')
  ) {
    return false;
  }

  // Only the single canonical Paymos API host is permitted on the paymos.io domain.
  if (dnsHost === 'paymos.io' || dnsHost.endsWith('.paymos.io')) {
    return dnsHost === 'api.paymos.io';
  }

  const tld = labels[labels.length - 1];
  return /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld);
}

function normalizeBaseUrl(value, options = {}) {
  if (!isValidBaseUrl(value, options)) {
    throw new PaymosConfigurationError(
      'Invalid baseUrl: must be https://api.paymos.io or a valid public HTTPS root origin without userinfo, query, fragment, or path.',
    );
  }
  return value.endsWith('/') ? value.slice(0, -1) : value;
}

function requireNonEmptyString(value, fieldName) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new PaymosConfigurationError(`${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function requirePathId(value, fieldName) {
  const trimmed = requireNonEmptyString(value, fieldName);
  if (
    trimmed === '.' ||
    trimmed === '..' ||
    CONTROL_CHAR_RE.test(trimmed) ||
    /\s/.test(trimmed)
  ) {
    throw new PaymosConfigurationError(
      `${fieldName} must not be "." or ".." and must not contain whitespace or control characters.`,
    );
  }
  return trimmed;
}

function validateDecimalAmount(value, fieldName, { allowZero }) {
  const trimmed = requireNonEmptyString(value, fieldName);
  if (!DECIMAL_AMOUNT_RE.test(trimmed) || !Number.isFinite(Number(trimmed))) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a valid decimal string with up to 20 integer digits and 18 fractional digits.`,
    );
  }
  if (!allowZero && !/[1-9]/.test(trimmed)) {
    throw new PaymosConfigurationError(`${fieldName} must be greater than zero.`);
  }
  return trimmed;
}

function assertCancellationReason(reason) {
  if (typeof reason !== 'string' || reason.trim().length === 0 || reason.length > 500) {
    throw new PaymosConfigurationError(
      'Cancellation reason is required and must be 1 to 500 characters.',
    );
  }
  return reason.trim();
}

function normalizeProduct(product) {
  if (product === null || typeof product !== 'object' || Array.isArray(product)) {
    throw new PaymosConfigurationError('Each item in products must be an object.');
  }
  const title = requireNonEmptyString(product.title, 'products[].title');
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1 || product.quantity > 2147483647) {
    throw new PaymosConfigurationError('products[].quantity must be an integer between 1 and 2147483647.');
  }
  const unitAmount = validateDecimalAmount(product.unit_amount, 'products[].unit_amount', {
    allowZero: true,
  });

  const out = {
    title,
    quantity: product.quantity,
    unit_amount: unitAmount,
  };
  if (product.description !== undefined && product.description !== null) {
    if (typeof product.description !== 'string') {
      throw new PaymosConfigurationError('products[].description must be a string or null.');
    }
    out.description = product.description;
  }
  return out;
}

function normalizeStatusFilter(status) {
  if (Array.isArray(status)) {
    const cleaned = status.map((s) => String(s).trim()).filter((s) => s !== '');
    return cleaned.length > 0 ? cleaned : undefined;
  }
  if (typeof status === 'string' && status.trim() !== '') {
    return status.trim();
  }
  return undefined;
}

function shouldRetryStatus(method, status) {
  if (status === 429) {
    return method === 'POST' || SAFE_IDEMPOTENT_METHODS.has(method);
  }
  return status >= 500 && status <= 599 && SAFE_IDEMPOTENT_METHODS.has(method);
}

function defaultSleep(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      reject(signal.reason || new Error('Request aborted.'));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject((signal && signal.reason) || new Error('Request aborted.'));
    };
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

async function cancelBodySafely(response) {
  try {
    if (response && response.body && typeof response.body.cancel === 'function') {
      await response.body.cancel();
    }
  } catch {
    // Ignore cancellation errors.
  }
}

async function readBoundedResponseText(response, maxResponseBytes, secrets) {
  const contentLength = response.headers && typeof response.headers.get === 'function'
    ? response.headers.get('content-length')
    : null;
  if (contentLength !== null && /^\d+$/.test(contentLength.trim())) {
    if (Number(contentLength.trim()) > maxResponseBytes) {
      await cancelBodySafely(response);
      throw new PaymosError(
        `Paymos API response exceeded maxResponseBytes (${maxResponseBytes} bytes).`,
        { code: 'response_too_large', secrets },
      );
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PaymosError(
            `Paymos API response exceeded maxResponseBytes (${maxResponseBytes} bytes).`,
            { code: 'response_too_large', secrets },
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return RESPONSE_TEXT_DECODER.decode(combined);
  }

  const rawText = await response.text();
  if (Buffer.byteLength(rawText, 'utf8') > maxResponseBytes) {
    throw new PaymosError(
      `Paymos API response exceeded maxResponseBytes (${maxResponseBytes} bytes).`,
      { code: 'response_too_large', secrets },
    );
  }
  return rawText;
}

class PaymosClient {
  constructor(options = {}) {
    if (!options || typeof options !== 'object') {
      throw new PaymosConfigurationError('PaymosClient options are required.');
    }
    if (
      typeof options.apiKey !== 'string' ||
      options.apiKey.length === 0 ||
      INVALID_API_KEY_RE.test(options.apiKey)
    ) {
      throw new PaymosConfigurationError(
        'apiKey must be a non-empty string without whitespace, colons, or control characters.',
      );
    }
    if (
      typeof options.apiSecret !== 'string' ||
      options.apiSecret.trim() === '' ||
      CONTROL_CHAR_RE.test(options.apiSecret)
    ) {
      throw new PaymosConfigurationError(
        'apiSecret must be a non-empty string without control characters.',
      );
    }

    const allowLoopback = Boolean(options.allowLoopback === true);
    const baseUrl = normalizeBaseUrl(options.baseUrl || PAYMOS_DEFAULT_BASE_URL, { allowLoopback });
    const timeoutMs =
      options.timeoutMs === undefined ? PAYMOS_DEFAULT_TIMEOUT_MS : options.timeoutMs;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
      throw new PaymosConfigurationError('timeoutMs must be a positive integer.');
    }

    const retryCfg = options.retry === false ? { maxRetries: 0 } : options.retry || {};
    const maxRetries =
      retryCfg.maxRetries !== undefined
        ? retryCfg.maxRetries
        : options.maxRetries !== undefined
          ? options.maxRetries
          : PAYMOS_DEFAULT_MAX_RETRIES;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > PAYMOS_MAX_RETRIES_LIMIT) {
      throw new PaymosConfigurationError(
        `maxRetries must be an integer between 0 and ${PAYMOS_MAX_RETRIES_LIMIT}.`,
      );
    }

    const baseDelayMs =
      retryCfg.baseDelayMs === undefined ? PAYMOS_DEFAULT_BASE_DELAY_MS : retryCfg.baseDelayMs;
    if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0) {
      throw new PaymosConfigurationError('baseDelayMs must be a non-negative integer.');
    }

    const maxRetryDelayMs =
      retryCfg.maxRetryDelayMs === undefined
        ? DEFAULT_MAX_RETRY_DELAY_MS
        : retryCfg.maxRetryDelayMs;
    if (!Number.isSafeInteger(maxRetryDelayMs) || maxRetryDelayMs < 0) {
      throw new PaymosConfigurationError('maxRetryDelayMs must be a non-negative integer.');
    }

    const maxResponseBytes =
      options.maxResponseBytes === undefined
        ? PAYMOS_DEFAULT_MAX_RESPONSE_BYTES
        : options.maxResponseBytes;
    if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1024) {
      throw new PaymosConfigurationError('maxResponseBytes must be an integer >= 1024.');
    }

    const fetchImpl = options.fetch || globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
      throw new PaymosConfigurationError('A fetch implementation is required (Node.js >= 20).');
    }

    this._apiKey = options.apiKey;
    this._apiSecret = options.apiSecret;
    this._secrets = [options.apiKey, options.apiSecret];
    this.baseUrl = baseUrl;
    this.timeoutMs = timeoutMs;
    this.maxRetries = maxRetries;
    this.baseDelayMs = baseDelayMs;
    this.maxRetryDelayMs = maxRetryDelayMs;
    this.maxResponseBytes = maxResponseBytes;
    this.userAgent =
      typeof options.userAgent === 'string' && options.userAgent.trim() !== ''
        ? options.userAgent.trim()
        : PAYMOS_USER_AGENT;
    this._fetch = fetchImpl;
    this._clock = typeof options.clock === 'function' ? options.clock : () => Date.now();
    this._sleep = typeof options.sleep === 'function' ? options.sleep : defaultSleep;

    this.system = {
      time: async () =>
        this.request({
          method: 'GET',
          path: '/v1/time',
          authenticated: false,
        }),
    };

    this.invoices = {
      create: async (input) => this._createInvoice(input),
      get: async (invoiceId) =>
        this.request({
          method: 'GET',
          path: `/v1/invoices/${encodePathSegment(requirePathId(invoiceId, 'invoice_id'))}`,
        }),
      list: async (params = {}) => this._listInvoices(params),
      cancel: async (invoiceId, reason) =>
        this.request({
          method: 'POST',
          path: `/v1/invoices/${encodePathSegment(requirePathId(invoiceId, 'invoice_id'))}/cancel`,
          body: { reason: assertCancellationReason(reason) },
        }),
      confirmPayment: async (invoiceId, input) => {
        const id = requirePathId(invoiceId, 'invoice_id');
        if (!input || typeof input !== 'object') {
          throw new PaymosConfigurationError('invoices.confirmPayment input is required.');
        }
        return this.request({
          method: 'POST',
          path: `/v1/invoices/${encodePathSegment(id)}/confirm-payment`,
          body: {
            currency: requireNonEmptyString(input.currency, 'currency').toUpperCase(),
            network: requireNonEmptyString(input.network, 'network').toUpperCase(),
          },
        });
      },
      simulatePayment: async (invoiceId, stage) => {
        const id = requirePathId(invoiceId, 'invoice_id');
        if (!SIMULATE_INVOICE_STAGE_SET.has(stage)) {
          throw new PaymosConfigurationError(
            `simulatePayment stage must be one of: ${PAYMOS_SIMULATE_INVOICE_STAGES.join(', ')}.`,
          );
        }
        return this.request({
          method: 'POST',
          path: `/v1/sandbox/invoices/${encodePathSegment(id)}/simulate-payment`,
          body: { stage },
        });
      },
    };

    this.paymentChannels = {
      create: async (input) => {
        if (!input || typeof input !== 'object') {
          throw new PaymosConfigurationError('paymentChannels.create input is required.');
        }
        return this.request({
          method: 'POST',
          path: '/v1/payment-channels',
          body: {
            project_id: requireNonEmptyString(input.project_id, 'project_id'),
            external_id: requireNonEmptyString(input.external_id, 'external_id'),
          },
        });
      },
      get: async (channelId) =>
        this.request({
          method: 'GET',
          path: `/v1/payment-channels/${encodePathSegment(requirePathId(channelId, 'payment_channel_id'))}`,
        }),
      list: async (params = {}) => this._listPaymentChannels(params),
      block: async (channelId) =>
        this.request({
          method: 'POST',
          path: `/v1/payment-channels/${encodePathSegment(requirePathId(channelId, 'payment_channel_id'))}/block`,
        }),
      unblock: async (channelId) =>
        this.request({
          method: 'POST',
          path: `/v1/payment-channels/${encodePathSegment(requirePathId(channelId, 'payment_channel_id'))}/unblock`,
        }),
      simulateDeposit: async (channelId, input) => {
        const id = requirePathId(channelId, 'payment_channel_id');
        if (!input || typeof input !== 'object') {
          throw new PaymosConfigurationError('paymentChannels.simulateDeposit input is required.');
        }
        const payload = {
          amount: validateDecimalAmount(input.amount, 'amount', { allowZero: false }),
          currency: requireNonEmptyString(input.currency, 'currency').toUpperCase(),
          network: requireNonEmptyString(input.network, 'network').toUpperCase(),
        };
        if (input.stage !== undefined) {
          if (!SIMULATE_DEPOSIT_STAGE_SET.has(input.stage)) {
            throw new PaymosConfigurationError(
              'simulateDeposit stage must be one of "confirming", "reorged", or "confirmed".',
            );
          }
          payload.stage = input.stage;
        }
        return this.request({
          method: 'POST',
          path: `/v1/sandbox/payment-channels/${encodePathSegment(id)}/simulate-deposit`,
          body: payload,
        });
      },
    };

    this.paymentChannelDeposits = {
      list: async (params = {}) => this._listPaymentChannelDeposits(params),
      get: async (depositId) =>
        this.request({
          method: 'GET',
          path: `/v1/payment-channel-deposits/${encodePathSegment(requirePathId(depositId, 'deposit_id'))}`,
        }),
    };

    this.refunds = {
      create: async (input) => this._createRefund(input),
      list: async (params = {}) => this._listRefunds(params),
      get: async (withdrawalId) =>
        this.request({
          method: 'GET',
          path: `/v1/refunds/${encodePathSegment(requirePathId(withdrawalId, 'withdrawal_id'))}`,
        }),
      simulate: async (withdrawalId, status) => {
        const id = requirePathId(withdrawalId, 'withdrawal_id');
        if (!SIMULATE_REFUND_STATUS_SET.has(status)) {
          throw new PaymosConfigurationError(
            'refunds.simulate status must be one of "completed", "failed", or "cancelled".',
          );
        }
        return this.request({
          method: 'POST',
          path: `/v1/sandbox/refunds/${encodePathSegment(id)}/simulate`,
          body: { status },
        });
      },
    };

    this.withdrawals = {
      create: async (input) => this._createWithdrawal(input),
      get: async (withdrawalId) =>
        this.request({
          method: 'GET',
          path: `/v1/withdrawals/${encodePathSegment(requirePathId(withdrawalId, 'withdrawal_id'))}`,
        }),
      list: async (params = {}) => this._listWithdrawals(params),
      cancel: async (withdrawalId, reason) =>
        this.request({
          method: 'POST',
          path: `/v1/withdrawals/${encodePathSegment(requirePathId(withdrawalId, 'withdrawal_id'))}/cancel`,
          body: { reason: assertCancellationReason(reason) },
        }),
      simulateCompletion: async (withdrawalId, input = {}) => {
        const id = requirePathId(withdrawalId, 'withdrawal_id');
        const payload = input && typeof input === 'object' ? input : {};
        return this.request({
          method: 'POST',
          path: `/v1/sandbox/withdrawals/${encodePathSegment(id)}/simulate-completion`,
          body: Object.keys(payload).length > 0 ? payload : undefined,
        });
      },
    };

    this.balances = {
      get: async () =>
        this.request({
          method: 'GET',
          path: '/v1/balances',
        }),
    };
  }

  [CUSTOM_INSPECT_SYMBOL]() {
    return `PaymosClient { baseUrl: '${this.baseUrl}', apiKey: '[REDACTED]' }`;
  }

  async _createInvoice(input) {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('invoices.create input is required.');
    }

    const projectId = requireNonEmptyString(input.project_id, 'project_id');
    const amount = validateDecimalAmount(input.amount, 'amount', { allowZero: false });
    const currency = requireNonEmptyString(input.currency, 'currency').toUpperCase();
    const externalOrderId = requireNonEmptyString(input.external_order_id, 'external_order_id');
    if (externalOrderId.length > 128) {
      throw new PaymosConfigurationError('external_order_id must be at most 128 characters.');
    }
    if (externalOrderId.startsWith('wgt_')) {
      throw new PaymosConfigurationError(
        'external_order_id cannot start with "wgt_" (reserved for Paymos widgets).',
      );
    }

    const payload = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (
      isAcceptedAsset(currency) &&
      typeof input.network === 'string' &&
      input.network.trim() !== ''
    ) {
      payload.network = input.network.trim().toUpperCase();
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        typeof input.customer_fee_percent !== 'number' ||
        !Number.isFinite(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new PaymosConfigurationError(
          'customer_fee_percent must be a finite number between 0 and 100.',
        );
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (typeof input.client_id === 'string' && input.client_id.trim() !== '') {
      payload.client_id = input.client_id.trim();
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new PaymosConfigurationError('products must contain between 1 and 50 items.');
        }
        payload.products = input.products.map(normalizeProduct);
      } else {
        throw new PaymosConfigurationError(
          'products must be an array of 1 to 50 items, null, or undefined.',
        );
      }
    }

    return this.request({
      method: 'POST',
      path: '/v1/invoices',
      body: payload,
    });
  }

  async _listInvoices(params) {
    const query = {};
    if (typeof params.project_id === 'string' && params.project_id.trim() !== '') {
      query.project_id = params.project_id.trim();
    }
    const status = normalizeStatusFilter(params.status);
    if (status !== undefined) query.status = status;
    if (typeof params.external_order_id === 'string' && params.external_order_id.trim() !== '') {
      query.external_order_id = params.external_order_id.trim();
    }
    if (typeof params.created_from === 'number' && Number.isFinite(params.created_from)) {
      query.created_from = Math.floor(params.created_from);
    }
    if (typeof params.created_to === 'number' && Number.isFinite(params.created_to)) {
      query.created_to = Math.floor(params.created_to);
    }
    if (typeof params.limit === 'number' && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === 'string' && params.cursor.trim() !== '') {
      query.cursor = params.cursor.trim();
    }
    return this.request({ method: 'GET', path: '/v1/invoices', query });
  }

  async _listPaymentChannels(params) {
    const query = {};
    if (typeof params.project_id === 'string' && params.project_id.trim() !== '') {
      query.project_id = params.project_id.trim();
    }
    if (typeof params.external_id === 'string' && params.external_id.trim() !== '') {
      query.external_id = params.external_id.trim();
    }
    const status = normalizeStatusFilter(params.status);
    if (status !== undefined) query.status = status;
    if (typeof params.limit === 'number' && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === 'string' && params.cursor.trim() !== '') {
      query.cursor = params.cursor.trim();
    }
    return this.request({ method: 'GET', path: '/v1/payment-channels', query });
  }

  async _listPaymentChannelDeposits(params) {
    const query = {};
    if (typeof params.project_id === 'string' && params.project_id.trim() !== '') {
      query.project_id = params.project_id.trim();
    }
    if (typeof params.payment_channel_id === 'string' && params.payment_channel_id.trim() !== '') {
      query.payment_channel_id = params.payment_channel_id.trim();
    }
    if (typeof params.confirmed_from === 'number' && Number.isFinite(params.confirmed_from)) {
      query.confirmed_from = Math.floor(params.confirmed_from);
    }
    if (typeof params.limit === 'number' && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === 'string' && params.cursor.trim() !== '') {
      query.cursor = params.cursor.trim();
    }
    return this.request({ method: 'GET', path: '/v1/payment-channel-deposits', query });
  }

  async _createRefund(input) {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('refunds.create input is required.');
    }
    for (const forbidden of FORBIDDEN_REFUND_FIELDS) {
      if (Object.prototype.hasOwnProperty.call(input, forbidden) && input[forbidden] !== undefined) {
        throw new PaymosConfigurationError(
          `refunds.create does not accept "${forbidden}"; refund amounts and destination addresses are server-calculated.`,
        );
      }
    }
    const invoiceId = requireNonEmptyString(input.invoice_id, 'invoice_id');
    const mode = requireNonEmptyString(input.mode, 'mode');
    if (!REFUND_MODE_SET.has(mode)) {
      throw new PaymosConfigurationError('refunds.create mode must be "full" or "overpayment".');
    }
    const externalOrderId = requireNonEmptyString(input.external_order_id, 'external_order_id');
    return this.request({
      method: 'POST',
      path: '/v1/refunds',
      body: {
        invoice_id: invoiceId,
        mode,
        external_order_id: externalOrderId,
      },
    });
  }

  async _listRefunds(params) {
    const query = {};
    if (typeof params.invoice_id === 'string' && params.invoice_id.trim() !== '') {
      query.invoice_id = params.invoice_id.trim();
    }
    const status = normalizeStatusFilter(params.status);
    if (status !== undefined) query.status = status;
    if (typeof params.created_from === 'string' && params.created_from.trim() !== '') {
      query.created_from = params.created_from.trim();
    }
    if (typeof params.created_to === 'string' && params.created_to.trim() !== '') {
      query.created_to = params.created_to.trim();
    }
    if (typeof params.limit === 'number' && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === 'string' && params.cursor.trim() !== '') {
      query.cursor = params.cursor.trim();
    }
    return this.request({ method: 'GET', path: '/v1/refunds', query });
  }

  async _createWithdrawal(input) {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('withdrawals.create input is required.');
    }
    const network = requireNonEmptyString(input.network, 'network').toUpperCase();
    if (DEPOSIT_ONLY_NETWORK_SET.has(network)) {
      throw new PaymosConfigurationError(
        `Network "${network}" is deposit-only and cannot be used as a withdrawal destination.`,
      );
    }
    return this.request({
      method: 'POST',
      path: '/v1/withdrawals',
      body: {
        destination_address: requireNonEmptyString(input.destination_address, 'destination_address'),
        network,
        currency: requireNonEmptyString(input.currency, 'currency').toUpperCase(),
        amount: validateDecimalAmount(input.amount, 'amount', { allowZero: false }),
        external_order_id: requireNonEmptyString(input.external_order_id, 'external_order_id'),
      },
    });
  }

  async _listWithdrawals(params) {
    const query = {};
    const status = normalizeStatusFilter(params.status);
    if (status !== undefined) query.status = status;
    if (typeof params.external_order_id === 'string' && params.external_order_id.trim() !== '') {
      query.external_order_id = params.external_order_id.trim();
    }
    if (typeof params.created_from === 'number' && Number.isFinite(params.created_from)) {
      query.created_from = Math.floor(params.created_from);
    }
    if (typeof params.created_to === 'number' && Number.isFinite(params.created_to)) {
      query.created_to = Math.floor(params.created_to);
    }
    if (typeof params.limit === 'number' && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === 'string' && params.cursor.trim() !== '') {
      query.cursor = params.cursor.trim();
    }
    return this.request({ method: 'GET', path: '/v1/withdrawals', query });
  }

  /**
   * Cursor pagination helper enforcing `default_max_pages = 100` and `reject_repeated_cursor = true`.
   */
  async *paginate(listFn, params = {}, options = {}) {
    const maxPages =
      Number.isSafeInteger(options.maxPages) && options.maxPages > 0 ? options.maxPages : 100;
    const seenCursors = new Set();
    let cursor = params.cursor;
    if (typeof cursor === 'string' && cursor !== '') {
      seenCursors.add(cursor);
    }

    for (let pageIndex = 0; pageIndex < maxPages; pageIndex += 1) {
      const page = await listFn({ ...params, ...(cursor ? { cursor } : {}) });
      yield page;
      const nextCursor = page && typeof page.next_cursor === 'string' && page.next_cursor !== ''
        ? page.next_cursor
        : null;
      if (!nextCursor) {
        return;
      }
      if (seenCursors.has(nextCursor) || nextCursor === cursor) {
        throw new PaymosError('Paymos API returned a repeated pagination cursor.', {
          code: 'repeated_cursor',
          secrets: this._secrets,
        });
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }
  }

  async request(options) {
    const method = String(options.method || 'GET').toUpperCase();
    const path = options.path;
    if (typeof path !== 'string' || !path.startsWith('/') || /(?:^|\/)\.\.?(?:\/|$)/.test(path)) {
      throw new PaymosConfigurationError('Request path must start with "/" and contain no dot-segments.');
    }
    const canonicalQuery = options.query ? buildCanonicalQuery(options.query) : '';
    const hasBody = options.body !== undefined;
    const bodyString = hasBody
      ? typeof options.body === 'string'
        ? options.body
        : JSON.stringify(options.body)
      : '';
    const authenticated = options.authenticated !== false;
    const maxRetries =
      options.maxRetries !== undefined ? options.maxRetries : this.maxRetries;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > PAYMOS_MAX_RETRIES_LIMIT) {
      throw new PaymosConfigurationError(
        `maxRetries must be an integer between 0 and ${PAYMOS_MAX_RETRIES_LIMIT}.`,
      );
    }

    const url = `${this.baseUrl}${path}${canonicalQuery}`;

    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      const headers = {
        Accept: 'application/json',
        'User-Agent': this.userAgent,
      };
      if (hasBody) {
        headers['Content-Type'] = 'application/json; charset=utf-8';
      }
      if (authenticated) {
        const timestamp = Math.floor(this._clock() / 1000);
        const signed = signRequestHeaders({
          apiKey: this._apiKey,
          apiSecret: this._apiSecret,
          timestamp,
          method,
          path,
          query: canonicalQuery,
          body: bodyString,
        });
        headers.Authorization = signed.Authorization;
        headers['X-Request-Timestamp'] = signed['X-Request-Timestamp'];
      }

      const controller = new AbortController();
      const onExternalAbort = () => controller.abort(options.signal.reason);
      if (options.signal) {
        if (options.signal.aborted) {
          throw new PaymosError('Request aborted by caller.', { secrets: this._secrets });
        }
        options.signal.addEventListener('abort', onExternalAbort, { once: true });
      }
      const timeoutHandle = setTimeout(() => {
        controller.abort(new Error(`Paymos API request timed out after ${this.timeoutMs}ms.`));
      }, this.timeoutMs);

      let response;
      try {
        response = await this._fetch(url, {
          method,
          headers,
          body: hasBody ? bodyString : undefined,
          signal: controller.signal,
          redirect: 'error',
        });
      } catch (err) {
        clearTimeout(timeoutHandle);
        if (options.signal) options.signal.removeEventListener('abort', onExternalAbort);

        const canRetryTransport = SAFE_IDEMPOTENT_METHODS.has(method) && attempt < maxRetries;
        if (canRetryTransport && !(options.signal && options.signal.aborted)) {
          const delayMs = Math.min(this.baseDelayMs * 2 ** attempt, this.maxRetryDelayMs);
          await this._sleep(delayMs, options.signal);
          continue;
        }
        throw new PaymosError(
          `Paymos API transport error: ${err && err.message ? err.message : 'request failed'}`,
          { code: 'transport_error', secrets: this._secrets },
        );
      }

      let rawBody;
      try {
        rawBody = await readBoundedResponseText(response, this.maxResponseBytes, this._secrets);
      } catch (err) {
        clearTimeout(timeoutHandle);
        if (options.signal) options.signal.removeEventListener('abort', onExternalAbort);

        if (err instanceof PaymosError && err.code === 'response_too_large') {
          throw err;
        }
        const canRetryRead = SAFE_IDEMPOTENT_METHODS.has(method) && attempt < maxRetries;
        if (canRetryRead && !(options.signal && options.signal.aborted)) {
          const delayMs = Math.min(this.baseDelayMs * 2 ** attempt, this.maxRetryDelayMs);
          await this._sleep(delayMs, options.signal);
          continue;
        }
        throw new PaymosError(
          `Paymos API response read error: ${err && err.message ? err.message : 'stream failed'}`,
          { code: 'transport_error', secrets: this._secrets },
        );
      } finally {
        clearTimeout(timeoutHandle);
        if (options.signal) options.signal.removeEventListener('abort', onExternalAbort);
      }

      if (response.status >= 200 && response.status <= 299) {
        if (rawBody.trim() === '') {
          return {};
        }
        try {
          return JSON.parse(rawBody);
        } catch {
          throw new PaymosError('Paymos API returned invalid JSON.', {
            code: 'invalid_response_json',
            secrets: this._secrets,
          });
        }
      }

      const retryAfterHeader =
        response.headers && typeof response.headers.get === 'function'
          ? response.headers.get('retry-after')
          : null;
      const retryAfterMs = parseRetryAfterMs(retryAfterHeader, this._clock(), this.maxRetryDelayMs);

      if (shouldRetryStatus(method, response.status) && attempt < maxRetries) {
        const backoffMs = Math.min(this.baseDelayMs * 2 ** attempt, this.maxRetryDelayMs);
        const delayMs = retryAfterMs !== null ? retryAfterMs : backoffMs;
        await this._sleep(delayMs, options.signal);
        continue;
      }

      const problem = parseProblemDetails(rawBody, this._secrets);
      throw new PaymosApiError({
        status: response.status,
        problem,
        rawBody,
        retryAfterMs,
        secrets: this._secrets,
      });
    }

    throw new PaymosError('Paymos API request exhausted retries.', {
      code: 'retries_exhausted',
      secrets: this._secrets,
    });
  }
}

module.exports = {
  PaymosClient,
  isValidBaseUrl,
  normalizeBaseUrl,
};
