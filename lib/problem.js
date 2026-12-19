'use strict';

const PAYMOS_PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';
const PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8';
const DEFAULT_MAX_RETRY_DELAY_MS = 30000;
const MAX_TIMER_DELAY_MS = 2147483647;
const REDACTED = '[REDACTED]';
const MAX_OBFUSCATION_DECODE_PASSES = 6;
const CUSTOM_INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');

const HTTP_STATUS_TITLES = Object.freeze({
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  408: 'Request Timeout',
  409: 'Conflict',
  410: 'Gone',
  413: 'Payload Too Large',
  415: 'Unsupported Media Type',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  503: 'Service Unavailable',
});

const STATUS_CATEGORIES = Object.freeze({
  400: 'validation',
  401: 'authentication',
  403: 'permission',
  404: 'not_found',
  409: 'conflict',
  410: 'gone',
  429: 'rate_limit',
  500: 'server',
  503: 'unavailable',
});

const SECRET_PATTERN =
  /(?:(?<![A-Za-z0-9_])|(?<=(?<!\\)\\[bfnrt])|(?<=%(?:[0189][0-9a-fA-F]|7[fF]))|(?<=\\u00(?:[0189][0-9a-fA-F]|7[fF]))|(?<=\\x(?:[0189][0-9a-fA-F]|7[fF])))(?:(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,})(?![A-Za-z0-9_+/=-])/gi;
const AUTH_HEADER_PATTERN = /(HMAC-SHA256\s+)[^\s,"'}]+/gi;

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function rfc3986EncodeSecret(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function replaceCaseInsensitivePercentVariant(target, encoded) {
  if (!encoded.includes('%')) {
    return target.split(encoded).join(REDACTED);
  }
  const pattern = encoded
    .split(/(%[0-9a-fA-F]{2})/g)
    .map((part) => {
      if (/^%[0-9a-fA-F]{2}$/.test(part)) {
        const upper = part.toUpperCase();
        const lower = part.toLowerCase();
        return upper === lower
          ? escapeRegExp(part)
          : `(?:${escapeRegExp(upper)}|${escapeRegExp(lower)})`;
      }
      return escapeRegExp(part);
    })
    .join('');
  return target.replace(new RegExp(pattern, 'g'), REDACTED);
}

function redactExplicitSecrets(input, secrets) {
  const sorted = [...secrets]
    .filter((s) => typeof s === 'string' && s.length > 0)
    .sort((a, b) => b.length - a.length);

  let output = input;
  for (const secret of sorted) {
    const urlEncoded = encodeURIComponent(secret);
    if (urlEncoded !== secret && urlEncoded.length > 0) {
      output = replaceCaseInsensitivePercentVariant(output, urlEncoded);
    }
    const rfc3986 = rfc3986EncodeSecret(secret);
    if (rfc3986 !== urlEncoded && rfc3986 !== secret && rfc3986.length > 0) {
      output = replaceCaseInsensitivePercentVariant(output, rfc3986);
    }
    const slashEscaped = secret.replaceAll('/', '\\/');
    if (slashEscaped !== secret) {
      output = output.split(slashEscaped).join(REDACTED);
    }
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret && jsonEscaped.length > 0) {
      output = output.split(jsonEscaped).join(REDACTED);
      const jsonSlashEscaped = jsonEscaped.replaceAll('/', '\\/');
      if (jsonSlashEscaped !== jsonEscaped) {
        output = output.split(jsonSlashEscaped).join(REDACTED);
      }
    }
    output = output.split(secret).join(REDACTED);
  }
  return output;
}

function decodePrintableCodePoint(hex, fallback) {
  const code = Number.parseInt(hex, 16);
  if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
    return fallback;
  }
  return String.fromCharCode(code);
}

function decodeObfuscationsBounded(input, maxPasses = MAX_OBFUSCATION_DECODE_PASSES) {
  let current = input;
  for (let pass = 0; pass < maxPasses; pass += 1) {
    let next = current.replace(/(?<!\\)\\+u([0-9a-fA-F]{4})/g, (match, hex) =>
      decodePrintableCodePoint(hex, match),
    );
    next = next.replace(/(?<!\\)\\+x([0-9a-fA-F]{2})/g, (match, hex) =>
      decodePrintableCodePoint(hex, match),
    );
    next = next.replace(/\\\//g, '/');
    next = next.replace(/%([0-9a-fA-F]{2})/g, (match, hex) =>
      decodePrintableCodePoint(hex, match),
    );
    if (next === current) {
      break;
    }
    current = next;
  }
  return current;
}

function redactSecrets(input, secrets = []) {
  if (typeof input !== 'string' || input.length === 0) {
    return input;
  }
  const afterExplicit = redactExplicitSecrets(input, secrets);
  const directRedacted = afterExplicit
    .replace(AUTH_HEADER_PATTERN, `$1${REDACTED}`)
    .replace(SECRET_PATTERN, REDACTED);

  const decoded = decodeObfuscationsBounded(afterExplicit);
  const decodedRedacted = redactExplicitSecrets(decoded, secrets)
    .replace(AUTH_HEADER_PATTERN, `$1${REDACTED}`)
    .replace(SECRET_PATTERN, REDACTED);

  if (decodedRedacted !== decoded && decodeObfuscationsBounded(directRedacted) !== decodedRedacted) {
    return decodedRedacted;
  }
  return directRedacted;
}

function normalizeProblemErrors(rawErrors, secrets = []) {
  if (!Array.isArray(rawErrors)) {
    return [];
  }
  const out = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      continue;
    }
    const code = typeof item.code === 'string' ? redactSecrets(item.code, secrets) : '';
    const message = typeof item.message === 'string' ? redactSecrets(item.message, secrets) : '';
    const field =
      typeof item.field === 'string'
        ? redactSecrets(item.field, secrets)
        : item.field === null
          ? null
          : undefined;
    if (code !== '' || message !== '') {
      out.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return out;
}

function parseProblemDetails(rawBody, secrets = []) {
  if (typeof rawBody !== 'string' || rawBody.trim() === '') {
    return null;
  }
  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }
  const out = {};
  if (typeof parsed.type === 'string') out.type = redactSecrets(parsed.type, secrets);
  if (typeof parsed.title === 'string') out.title = redactSecrets(parsed.title, secrets);
  if (typeof parsed.status === 'number' && Number.isInteger(parsed.status)) {
    out.status = parsed.status;
  }
  if (typeof parsed.detail === 'string') out.detail = redactSecrets(parsed.detail, secrets);
  if (typeof parsed.code === 'string') out.code = redactSecrets(parsed.code, secrets);
  if (typeof parsed.field === 'string') {
    out.field = redactSecrets(parsed.field, secrets);
  } else if (parsed.field === null) {
    out.field = null;
  }
  if (typeof parsed.trace_id === 'string') {
    out.trace_id = redactSecrets(parsed.trace_id, secrets);
  }
  if (Array.isArray(parsed.errors)) {
    out.errors = normalizeProblemErrors(parsed.errors, secrets);
  }
  return Object.keys(out).length > 0 ? out : null;
}

/**
 * Builds a canonical RFC 9457 ProblemDetails object for Paymos NodeBB HTTP routes.
 */
function createProblemDetails({ status, code, detail, title, field, errors, instance }) {
  const safeStatus = Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
  const safeCode = typeof code === 'string' && code.trim() !== '' ? code.trim() : 'internal_error';
  const resolvedTitle =
    typeof title === 'string' && title.trim() !== ''
      ? title.trim()
      : HTTP_STATUS_TITLES[safeStatus] || 'Error';

  const body = {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}${safeCode}`,
    title: resolvedTitle,
    status: safeStatus,
    detail: typeof detail === 'string' && detail.trim() !== '' ? detail.trim() : resolvedTitle,
    code: safeCode,
  };

  if (typeof field === 'string' && field.trim() !== '') {
    body.field = field.trim();
  }
  if (typeof instance === 'string' && instance.trim() !== '') {
    body.instance = instance.trim();
  }
  if (Array.isArray(errors) && errors.length > 0) {
    body.errors = errors;
  }
  return body;
}

/**
 * Writes an RFC 9457 ProblemDetails response with mandatory security headers
 * (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
 */
function sendProblemDetails(res, options, extraHeaders = {}) {
  const payload = createProblemDetails(options);
  const serialized = JSON.stringify(payload);
  const headers = {
    'Content-Type': PROBLEM_CONTENT_TYPE,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  };

  if (typeof res.setHeader === 'function') {
    for (const [name, value] of Object.entries(headers)) {
      res.setHeader(name, value);
    }
  } else if (typeof res.set === 'function') {
    for (const [name, value] of Object.entries(headers)) {
      res.set(name, value);
    }
  }

  if (typeof res.status === 'function' && typeof res.send === 'function') {
    res.status(payload.status).send(serialized);
    return payload;
  }

  if (typeof res.writeHead === 'function' && typeof res.end === 'function') {
    res.writeHead(payload.status, headers);
    res.end(serialized);
    return payload;
  }

  res.statusCode = payload.status;
  if (typeof res.end === 'function') {
    res.end(serialized);
  }
  return payload;
}

/**
 * Writes a hardened JSON success response with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
 */
function sendJsonSuccess(res, status, data) {
  const serialized = JSON.stringify(data);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  };

  if (typeof res.setHeader === 'function') {
    for (const [name, value] of Object.entries(headers)) {
      res.setHeader(name, value);
    }
  } else if (typeof res.set === 'function') {
    for (const [name, value] of Object.entries(headers)) {
      res.set(name, value);
    }
  }

  if (typeof res.status === 'function' && typeof res.send === 'function') {
    res.status(status).send(serialized);
    return;
  }

  if (typeof res.writeHead === 'function' && typeof res.end === 'function') {
    res.writeHead(status, headers);
    res.end(serialized);
    return;
  }

  res.statusCode = status;
  if (typeof res.end === 'function') {
    res.end(serialized);
  }
}

function getStatusCategory(status) {
  if (Object.prototype.hasOwnProperty.call(STATUS_CATEGORIES, status)) {
    return STATUS_CATEGORIES[status];
  }
  if (status >= 500) {
    return 'server';
  }
  return 'api_error';
}

function parseRetryAfterMs(headerValue, nowMs = Date.now(), maxDelayMs = DEFAULT_MAX_RETRY_DELAY_MS) {
  if (typeof headerValue !== 'string' || headerValue.trim() === '') {
    return null;
  }
  const trimmed = headerValue.trim();
  const cap = Math.min(Math.max(0, maxDelayMs), MAX_TIMER_DELAY_MS);

  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds)) {
      return cap;
    }
    return Math.min(Math.max(0, seconds * 1000), cap);
  }

  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) {
    return Math.min(Math.max(0, parsedDate - nowMs), cap);
  }
  return null;
}

class PaymosError extends Error {
  constructor(message, options = {}) {
    const secrets = Array.isArray(options.secrets) ? options.secrets : [];
    super(redactSecrets(String(message || 'Paymos error.'), secrets));
    this.name = 'PaymosError';
    if (options.code) {
      this.code = String(options.code);
    }
  }

  [CUSTOM_INSPECT_SYMBOL]() {
    return `${this.name}: ${this.message}`;
  }
}

class PaymosConfigurationError extends PaymosError {
  constructor(message, options = {}) {
    super(message, options);
    this.name = 'PaymosConfigurationError';
    this.code = options.code || 'invalid_configuration';
  }
}

class PaymosApiError extends PaymosError {
  constructor({ status, message, problem = null, rawBody = '', retryAfterMs = null, secrets = [] }) {
    const fallback = (problem && (problem.detail || problem.title)) || `Paymos API returned HTTP ${status}.`;
    super(message || fallback, { secrets, code: (problem && problem.code) || getStatusCategory(status) });
    this.name = 'PaymosApiError';
    this.status = status;
    this.category = getStatusCategory(status);
    this.problem = problem;
    this.field = problem && Object.prototype.hasOwnProperty.call(problem, 'field') ? problem.field : undefined;
    this.errors = problem && Array.isArray(problem.errors) ? problem.errors : [];
    this.retryAfterMs = retryAfterMs;
    this.rawBody = redactSecrets(rawBody, secrets);
  }
}

class PaymosWebhookSignatureError extends PaymosError {
  constructor(code, message, options = {}) {
    super(message, { ...options, code });
    this.name = 'PaymosWebhookSignatureError';
    this.code = code;
  }
}

class PaymosWebhookPayloadError extends PaymosError {
  constructor(code, message, options = {}) {
    super(message, { ...options, code });
    this.name = 'PaymosWebhookPayloadError';
    this.code = code;
  }
}

module.exports = {
  PAYMOS_PROBLEM_TYPE_BASE,
  PROBLEM_CONTENT_TYPE,
  DEFAULT_MAX_RETRY_DELAY_MS,
  MAX_TIMER_DELAY_MS,
  HTTP_STATUS_TITLES,
  STATUS_CATEGORIES,
  redactSecrets,
  normalizeProblemErrors,
  parseProblemDetails,
  createProblemDetails,
  sendProblemDetails,
  sendJsonSuccess,
  getStatusCategory,
  parseRetryAfterMs,
  PaymosError,
  PaymosConfigurationError,
  PaymosApiError,
  PaymosWebhookSignatureError,
  PaymosWebhookPayloadError,
};
