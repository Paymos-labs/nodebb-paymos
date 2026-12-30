'use strict';

const { createHash, createHmac } = require('node:crypto');

const PAYMOS_REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp';
const CANONICAL_NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const DOT_SEGMENT_PATH_RE = /(?:^|\/)\.\.?(?:\/|$)/;

function rfc3986Encode(value) {
  return encodeURIComponent(String(value)).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function encodePathSegment(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.trim() === '' ||
    /[\s\u0000-\u001f\u007f]/.test(value) ||
    value === '.' ||
    value === '..'
  ) {
    throw new TypeError(
      'Paymos path segment must be a non-empty string without whitespace, control characters, or "." / ".." dot-segments.',
    );
  }
  return rfc3986Encode(value);
}

/**
 * Builds a canonical RFC 3986 query string with sorted keys and sorted repeated values.
 * Returns `""` when empty or `"?..."` with a leading question mark when non-empty.
 */
function buildCanonicalQuery(params) {
  if (!params || typeof params !== 'object') {
    return '';
  }

  const parts = [];
  const keys = Object.keys(params).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const key of keys) {
    const raw = params[key];
    if (raw === undefined || raw === null) {
      continue;
    }

    const values = Array.isArray(raw)
      ? [...raw].map(String).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      : [String(raw)];

    if (values.length === 0) {
      throw new TypeError(`Paymos query filter "${key}" cannot be an empty array.`);
    }

    for (const val of values) {
      if (val === '') {
        throw new TypeError(`Paymos query filter "${key}" cannot be empty.`);
      }
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(val)}`);
    }
  }

  return parts.length === 0 ? '' : `?${parts.join('&')}`;
}

/**
 * Computes lowercase hex SHA-256 of the exact request body bytes.
 * Returns `""` when there is no body (NEVER sha256("") = e3b0c442...).
 */
function sha256BodyHash(body = '') {
  if (typeof body === 'string') {
    if (body.length === 0) {
      return '';
    }
    return createHash('sha256').update(body, 'utf8').digest('hex');
  }

  if (body instanceof Uint8Array || Buffer.isBuffer(body)) {
    if (body.byteLength === 0) {
      return '';
    }
    return createHash('sha256').update(body).digest('hex');
  }

  throw new TypeError('Paymos request body must be a string, Buffer, or Uint8Array.');
}

function validateSigningInputs(method, path, query) {
  if (typeof method !== 'string' || !/^[A-Za-z]+$/.test(method)) {
    throw new TypeError('Paymos request method must be an ASCII HTTP method token.');
  }
  if (
    typeof path !== 'string' ||
    !path.startsWith('/') ||
    CONTROL_CHAR_RE.test(path) ||
    path.includes('?') ||
    path.includes('#') ||
    DOT_SEGMENT_PATH_RE.test(path)
  ) {
    throw new TypeError('Paymos request path must start with "/" and contain no dot-segments, control characters, query, or fragment.');
  }
  if (
    typeof query !== 'string' ||
    (query !== '' && !query.startsWith('?')) ||
    CONTROL_CHAR_RE.test(query)
  ) {
    throw new TypeError('Paymos request query must be empty or start with "?" without control characters.');
  }
}

/**
 * Builds the canonical Paymos string-to-sign:
 * `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}`
 */
function buildStringToSign(timestamp, method, path, query = '', body = '') {
  validateSigningInputs(method, path, query);
  const bodyHash = sha256BodyHash(body);
  return `${String(timestamp)}\n${String(method).toUpperCase()}\n${path}\n${query}\n${bodyHash}`;
}

function signCanonicalString(apiSecret, stringToSign) {
  if (
    typeof apiSecret !== 'string' ||
    apiSecret.trim() === '' ||
    CONTROL_CHAR_RE.test(apiSecret)
  ) {
    throw new TypeError('Paymos apiSecret must be a non-empty string without control characters.');
  }
  return createHmac('sha256', apiSecret).update(stringToSign, 'utf8').digest('base64');
}

function normalizeCanonicalTimestamp(timestamp) {
  if (typeof timestamp === 'number') {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError('Paymos request timestamp must be a non-negative safe integer.');
    }
    return String(timestamp);
  }
  if (typeof timestamp === 'string') {
    if (!CANONICAL_NON_NEGATIVE_INT_RE.test(timestamp)) {
      throw new TypeError('Paymos request timestamp must be a canonical non-negative integer string.');
    }
    const parsed = Number(timestamp);
    if (!Number.isSafeInteger(parsed) || parsed < 0) {
      throw new TypeError('Paymos request timestamp must be a non-negative safe integer.');
    }
    return timestamp;
  }
  throw new TypeError('Paymos request timestamp must be a non-negative safe integer or integer string.');
}

/**
 * Signs a Paymos Merchant API request, returning `Authorization` and `X-Request-Timestamp`.
 */
function signRequestHeaders(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('signRequestHeaders input object is required.');
  }
  if (
    typeof input.apiKey !== 'string' ||
    input.apiKey.length === 0 ||
    INVALID_API_KEY_RE.test(input.apiKey)
  ) {
    throw new TypeError('Paymos apiKey must be a non-empty string without whitespace, colons, or control characters.');
  }
  if (
    typeof input.apiSecret !== 'string' ||
    input.apiSecret.trim() === '' ||
    CONTROL_CHAR_RE.test(input.apiSecret)
  ) {
    throw new TypeError('Paymos apiSecret must be a non-empty string without control characters.');
  }

  const timestampStr = normalizeCanonicalTimestamp(input.timestamp);
  const query = input.query ?? '';
  const body = input.body ?? '';
  const stringToSign = buildStringToSign(timestampStr, input.method, input.path, query, body);
  const signature = signCanonicalString(input.apiSecret, stringToSign);

  return {
    Authorization: `HMAC-SHA256 ${input.apiKey}:${signature}`,
    [PAYMOS_REQUEST_TIMESTAMP_HEADER]: timestampStr,
    signature,
    stringToSign,
  };
}

module.exports = {
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  rfc3986Encode,
  encodePathSegment,
  buildCanonicalQuery,
  sha256BodyHash,
  buildStringToSign,
  signCanonicalString,
  signRequestHeaders,
};
