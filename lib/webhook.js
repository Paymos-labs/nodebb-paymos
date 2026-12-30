'use strict';

const { createHmac, timingSafeEqual } = require('node:crypto');
const {
  PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MAX_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_MIN_WEBHOOK_MAX_PAYLOAD_BYTES,
  PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS,
  isWebhookEventType,
} = require('./catalog');
const {
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  sendJsonSuccess,
  sendProblemDetails,
} = require('./problem');

const PAYMOS_WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';
const HEX_64_RE = /^[0-9a-f]{64}$/;
const MAX_SIGNATURES_PER_HEADER = 32;
const MAX_EVENT_ID_LENGTH = 256;
const MAX_EVENT_TYPE_LENGTH = 128;
const EVENT_TYPE_FORMAT_RE = /^[a-z][a-z0-9_]{0,40}(?:\.[a-z][a-z0-9_]{0,40}){1,5}$/;
const DEFAULT_BODY_READ_TIMEOUT_MS = 15000;
const CANONICAL_NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

const PROTOTYPE_PROPERTY_NAMES = new Set([
  '__proto__',
  'constructor',
  'prototype',
  ...Object.getOwnPropertyNames(Object.prototype),
]);

function toRawBuffer(rawBody) {
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  if (typeof rawBody === 'string') {
    return Buffer.from(rawBody, 'utf8');
  }
  return null;
}

function hasDuplicateRawHeader(rawHeaders, lowerName) {
  if (!Array.isArray(rawHeaders)) {
    return false;
  }
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    if (typeof name === 'string' && name.toLowerCase() === lowerName) {
      count += 1;
      if (count > 1) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-hex}[,v1=...]`).
 * Returns `null` on missing, malformed, duplicate `t=`, non-integer `t`, or invalid `v1`.
 */
function parseWebhookSignatureHeader(header) {
  if (typeof header !== 'string' || header.trim() === '') {
    return null;
  }

  let timestamp;
  let timestampCount = 0;
  const signatures = [];

  for (const rawPart of header.split(',')) {
    const part = rawPart.trim();
    if (part === '') {
      return null;
    }

    const eqIndex = part.indexOf('=');
    if (eqIndex < 1) {
      return null;
    }

    const key = part.slice(0, eqIndex).trim();
    const value = part.slice(eqIndex + 1).trim();
    if (key === '' || value === '') {
      return null;
    }

    if (key === 't') {
      timestampCount += 1;
      if (timestampCount > 1) {
        return null;
      }
      if (!CANONICAL_NON_NEGATIVE_INT_RE.test(value)) {
        return null;
      }
      const parsed = Number(value);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return null;
      }
      timestamp = parsed;
    } else if (key === 'v1') {
      if (!HEX_64_RE.test(value) || signatures.length >= MAX_SIGNATURES_PER_HEADER) {
        return null;
      }
      signatures.push(value);
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Computes a valid Paymos `X-Webhook-Signature` header value for a raw body and timestamp.
 */
function computeWebhookSignatureHeader(rawBody, secret, timestampSeconds) {
  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null) {
    throw new TypeError('rawBody must be a string, Buffer, or Uint8Array.');
  }
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new TypeError('secret must be a non-empty string.');
  }
  const ts =
    timestampSeconds === undefined
      ? Math.floor(Date.now() / 1000)
      : Number(timestampSeconds);
  if (!Number.isSafeInteger(ts) || ts < 0) {
    throw new TypeError('timestampSeconds must be a non-negative integer.');
  }
  const digest = createHmac('sha256', secret)
    .update(`${ts}.`)
    .update(bodyBuffer)
    .digest('hex');
  return `t=${ts},v1=${digest}`;
}

/**
 * Verifies a Paymos webhook `X-Webhook-Signature` header over the exact raw request body bytes.
 * Fails closed by throwing `PaymosWebhookSignatureError`.
 */
function assertValidWebhookSignature(rawBody, signatureHeader, secret, options = {}) {
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new PaymosWebhookSignatureError(
      'missing_secret',
      'Webhook signing secret is not configured.',
    );
  }

  const toleranceSeconds =
    options.toleranceSeconds === undefined
      ? PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : options.toleranceSeconds;

  if (
    typeof toleranceSeconds !== 'number' ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      `Webhook toleranceSeconds must be an integer between ${PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS} and ${PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
      { secrets: [secret] },
    );
  }

  const nowSeconds =
    options.nowSeconds === undefined
      ? Math.floor(Date.now() / 1000)
      : options.nowSeconds;

  if (
    typeof nowSeconds !== 'number' ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds < 0
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      'Webhook nowSeconds must be a non-negative integer Unix timestamp.',
      { secrets: [secret] },
    );
  }

  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null) {
    throw new PaymosWebhookSignatureError(
      'invalid_body',
      'Webhook rawBody must be a string, Buffer, or Uint8Array.',
      { secrets: [secret] },
    );
  }

  const parsed = parseWebhookSignatureHeader(signatureHeader);
  if (!parsed) {
    throw new PaymosWebhookSignatureError(
      'invalid_header',
      'X-Webhook-Signature header is missing or malformed.',
      { secrets: [secret] },
    );
  }

  if (Math.abs(nowSeconds - parsed.timestamp) > toleranceSeconds) {
    throw new PaymosWebhookSignatureError(
      'timestamp_out_of_range',
      'Webhook timestamp is outside the allowed replay window.',
      { secrets: [secret] },
    );
  }

  const expected = createHmac('sha256', secret)
    .update(`${parsed.timestamp}.`)
    .update(bodyBuffer)
    .digest();

  let matched = false;
  for (const sig of parsed.signatures) {
    const candidate = Buffer.from(sig, 'hex');
    if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
      matched = true;
    }
  }

  if (!matched) {
    throw new PaymosWebhookSignatureError(
      'signature_mismatch',
      'Webhook signature does not match payload.',
      { secrets: [secret] },
    );
  }

  return { timestamp: parsed.timestamp };
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, options = {}) {
  try {
    assertValidWebhookSignature(rawBody, signatureHeader, secret, options);
    return true;
  } catch {
    return false;
  }
}

/**
 * Decodes and validates a Paymos webhook JSON payload envelope.
 */
function parseWebhookPayload(rawBody, options = {}) {
  const bodyBuffer = toRawBuffer(rawBody);
  if (bodyBuffer === null || bodyBuffer.byteLength === 0) {
    throw new PaymosWebhookPayloadError('invalid_payload', 'Webhook payload cannot be empty.');
  }

  let decodedText;
  try {
    decodedText = STRICT_UTF8_DECODER.decode(bodyBuffer);
  } catch {
    throw new PaymosWebhookPayloadError('invalid_utf8', 'Webhook payload is not valid UTF-8.');
  }

  let parsed;
  try {
    const jsonText = decodedText.startsWith('\uFEFF') ? decodedText.slice(1) : decodedText;
    parsed = JSON.parse(jsonText);
  } catch {
    throw new PaymosWebhookPayloadError('invalid_json', 'Webhook payload is not valid JSON.');
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new PaymosWebhookPayloadError('invalid_payload', 'Webhook payload must be a JSON object.');
  }

  const hasOwn = (key) => Object.prototype.hasOwnProperty.call(parsed, key);

  if (
    !hasOwn('event_id') ||
    typeof parsed.event_id !== 'string' ||
    parsed.event_id.trim() === '' ||
    parsed.event_id.length > MAX_EVENT_ID_LENGTH ||
    CONTROL_CHAR_RE.test(parsed.event_id)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_id" must be a non-empty string up to 256 characters.',
    );
  }

  if (
    !hasOwn('event_type') ||
    typeof parsed.event_type !== 'string' ||
    parsed.event_type.trim() === '' ||
    parsed.event_type.length > MAX_EVENT_TYPE_LENGTH ||
    CONTROL_CHAR_RE.test(parsed.event_type) ||
    !EVENT_TYPE_FORMAT_RE.test(parsed.event_type) ||
    PROTOTYPE_PROPERTY_NAMES.has(parsed.event_type)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_type" is missing or invalid.',
    );
  }

  if (!options.allowUnknownEventTypes && !isWebhookEventType(parsed.event_type)) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "event_type" is not a recognized Paymos webhook event type.',
    );
  }

  if (
    !hasOwn('version') ||
    typeof parsed.version !== 'number' ||
    !Number.isSafeInteger(parsed.version) ||
    parsed.version < 1
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "version" must be an integer >= 1.',
    );
  }

  if (
    !hasOwn('occurred_at') ||
    typeof parsed.occurred_at !== 'number' ||
    !Number.isSafeInteger(parsed.occurred_at) ||
    parsed.occurred_at < 0
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "occurred_at" must be a non-negative integer.',
    );
  }

  if (
    !hasOwn('data') ||
    parsed.data === null ||
    typeof parsed.data !== 'object' ||
    Array.isArray(parsed.data)
  ) {
    throw new PaymosWebhookPayloadError(
      'invalid_payload',
      'Webhook envelope field "data" must be a JSON object.',
    );
  }

  return parsed;
}

/**
 * Verifies `X-Webhook-Signature` over exact raw bytes FIRST, then parses and validates the envelope.
 */
function constructWebhookEvent(rawBody, signatureHeader, secret, options = {}) {
  assertValidWebhookSignature(rawBody, signatureHeader, secret, options);
  return parseWebhookPayload(rawBody, {
    allowUnknownEventTypes: options.allowUnknownEventTypes,
  });
}

/**
 * Bounded in-memory webhook deduplication store with in-flight tracking and TTL expiration.
 * For multi-process NodeBB clusters, pass a custom Redis-backed store implementing the same
 * `tryAcquire(eventId)`, `markDone(eventId)`, and `release(eventId)` interface.
 */
class InMemoryDedupStore {
  constructor(options = {}) {
    this.ttlMs = Number.isInteger(options.ttlMs) && options.ttlMs > 0 ? options.ttlMs : 24 * 60 * 60 * 1000;
    this.inFlightTtlMs =
      Number.isInteger(options.inFlightTtlMs) && options.inFlightTtlMs > 0
        ? options.inFlightTtlMs
        : 60 * 1000;
    this.maxEntries =
      Number.isInteger(options.maxEntries) && options.maxEntries > 0 ? options.maxEntries : 10000;
    this.clock = typeof options.clock === 'function' ? options.clock : () => Date.now();
    this._entries = new Map();
  }

  _prune(now, targetMax = this.maxEntries) {
    for (const [key, entry] of this._entries.entries()) {
      if (entry.expiresAt <= now) {
        this._entries.delete(key);
      }
    }
    if (this._entries.size < targetMax) {
      return;
    }
    // Evict oldest completed ('done') entries first so active 'in_flight' locks stay protected.
    for (const [key, entry] of this._entries.entries()) {
      if (this._entries.size < targetMax) {
        break;
      }
      if (entry.state === 'done') {
        this._entries.delete(key);
      }
    }
    while (this._entries.size >= targetMax) {
      const oldestKey = this._entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this._entries.delete(oldestKey);
    }
  }

  tryAcquire(eventId) {
    const now = this.clock();
    const existing = this._entries.get(eventId);
    if (existing) {
      if (existing.expiresAt > now) {
        return existing.state === 'done' ? 'duplicate' : 'in_flight';
      }
      this._entries.delete(eventId);
    }

    this._prune(now, this.maxEntries);
    this._entries.set(eventId, {
      state: 'in_flight',
      expiresAt: now + this.inFlightTtlMs,
    });
    return 'acquired';
  }

  markDone(eventId) {
    const now = this.clock();
    this._entries.delete(eventId);
    this._prune(now, this.maxEntries);
    this._entries.set(eventId, {
      state: 'done',
      expiresAt: now + this.ttlMs,
    });
  }

  release(eventId) {
    const existing = this._entries.get(eventId);
    if (existing && existing.state === 'in_flight') {
      this._entries.delete(eventId);
    }
  }

  clear() {
    this._entries.clear();
  }

  get size() {
    return this._entries.size;
  }
}

function createBodyReadError(code) {
  const err = new Error(code);
  err.code = code;
  return err;
}

/**
 * Reads exact raw request body bytes with strict byte-size and timeout enforcement.
 * - Uses `req.rawBody` when already captured by NodeBB or our pre-bodyParser capture middleware.
 * - Reads unread Node/Express streams incrementally with immediate size abort on overflow and timeout protection.
 * - Fails closed if a body parser already turned the stream into a parsed JS object without `req.rawBody`.
 */
async function readBoundedRawBody(
  req,
  maxPayloadBytes = PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
  readOptions = {},
) {
  const timeoutMs =
    Number.isSafeInteger(readOptions.timeoutMs) && readOptions.timeoutMs > 0
      ? readOptions.timeoutMs
      : DEFAULT_BODY_READ_TIMEOUT_MS;
  const headers = req && req.headers ? req.headers : {};
  const rawContentLength = headers['content-length'];
  if (typeof rawContentLength === 'string' && /^\d+$/.test(rawContentLength.trim())) {
    const declared = Number(rawContentLength.trim());
    if (declared > maxPayloadBytes) {
      throw createBodyReadError('payload_too_large');
    }
  }

  if (req && req.rawBody !== undefined && req.rawBody !== null) {
    const buf = toRawBuffer(req.rawBody);
    if (buf === null) {
      throw createBodyReadError('raw_body_unavailable');
    }
    if (buf.byteLength > maxPayloadBytes) {
      throw createBodyReadError('payload_too_large');
    }
    return buf;
  }

  if (req && (Buffer.isBuffer(req.body) || req.body instanceof Uint8Array)) {
    const buf = toRawBuffer(req.body);
    if (buf.byteLength > maxPayloadBytes) {
      throw createBodyReadError('payload_too_large');
    }
    return buf;
  }

  if (req && req.body !== undefined && req.body !== null) {
    throw createBodyReadError('raw_body_unavailable');
  }

  if (!req || typeof req.on !== 'function' || req.readableEnded) {
    throw createBodyReadError('raw_body_unavailable');
  }

  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;
    let timer = null;

    const cleanup = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (typeof req.off === 'function') {
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('error', onError);
        req.off('aborted', onAborted);
        req.off('close', onClose);
      } else if (typeof req.removeListener === 'function') {
        req.removeListener('data', onData);
        req.removeListener('end', onEnd);
        req.removeListener('error', onError);
        req.removeListener('aborted', onAborted);
        req.removeListener('close', onClose);
      }
    };

    const fail = (err) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(err);
    };

    const onData = (chunk) => {
      if (settled) {
        return;
      }
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.byteLength;
      if (totalBytes > maxPayloadBytes) {
        if (typeof req.pause === 'function') {
          req.pause();
        }
        fail(createBodyReadError('payload_too_large'));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks, totalBytes));
    };

    const onError = () => {
      fail(createBodyReadError('stream_read_failed'));
    };

    const onAborted = () => {
      fail(createBodyReadError('stream_aborted'));
    };

    const onClose = () => {
      if (!settled && req.complete !== true) {
        fail(createBodyReadError('stream_aborted'));
      }
    };

    timer = setTimeout(() => {
      if (typeof req.pause === 'function') {
        req.pause();
      }
      fail(createBodyReadError('stream_timeout'));
    }, timeoutMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    req.on('close', onClose);
  });
}

function inferExpectedIsTestFromApiKey(apiKey) {
  if (typeof apiKey !== 'string') {
    return null;
  }
  const trimmed = apiKey.trim();
  if (trimmed.startsWith('pk_live_') || trimmed.startsWith('rk_live_')) {
    return false;
  }
  if (trimmed.startsWith('pk_test_') || trimmed.startsWith('rk_test_')) {
    return true;
  }
  return null;
}

function inferExpectedIsTestFromSecret(secret) {
  if (typeof secret !== 'string') {
    return null;
  }
  const trimmed = secret.trim();
  if (trimmed.startsWith('whsec_live_')) {
    return false;
  }
  if (trimmed.startsWith('whsec_test_')) {
    return true;
  }
  return null;
}

function inferExpectedIsTestFromEnvironment(environment) {
  if (typeof environment !== 'string') {
    return null;
  }
  const normalized = environment.trim().toLowerCase();
  if (normalized === 'live' || normalized === 'production') {
    return false;
  }
  if (normalized === 'sandbox' || normalized === 'test') {
    return true;
  }
  return null;
}

function resolveExpectedWebhookIsTest({ apiKey, expectedEnvironment, webhookSecret } = {}) {
  const fromKey = inferExpectedIsTestFromApiKey(apiKey);
  const hasExplicitEnv =
    expectedEnvironment !== undefined &&
    expectedEnvironment !== null &&
    String(expectedEnvironment).trim() !== '';
  const fromEnv = inferExpectedIsTestFromEnvironment(expectedEnvironment);
  if (hasExplicitEnv && fromEnv === null) {
    return { ok: false, reason: 'invalid_environment' };
  }
  const fromSecret = inferExpectedIsTestFromSecret(webhookSecret);

  const sources = [fromKey, fromEnv, fromSecret].filter((v) => v !== null);
  if (sources.length === 0) {
    return { ok: true, expectedIsTest: null };
  }
  const expected = sources[0];
  for (let i = 1; i < sources.length; i += 1) {
    if (sources[i] !== expected) {
      return { ok: false, reason: 'conflicting_credentials' };
    }
  }
  return { ok: true, expectedIsTest: expected };
}

function clampMaxPayloadBytes(value) {
  if (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value >= PAYMOS_MIN_WEBHOOK_MAX_PAYLOAD_BYTES &&
    value <= PAYMOS_MAX_WEBHOOK_MAX_PAYLOAD_BYTES
  ) {
    return value;
  }
  return PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES;
}

function clampToleranceSeconds(value) {
  if (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value >= PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS &&
    value <= PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return value;
  }
  return PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
}

/**
 * Creates a fail-closed Express / NodeBB webhook route handler that:
 * 1. Enforces HTTP POST.
 * 2. Reads bounded exact raw body bytes (413 on overflow, 400 if raw bytes unavailable).
 * 3. Rejects duplicate `X-Webhook-Signature` headers and verifies HMAC-SHA256 + replay window.
 * 4. Validates the Paymos event envelope.
 * 5. Enforces deduplication (idempotent 200 on replay, 409 when in-flight, releases on failure).
 * 6. Emits strictly RFC 9457 ProblemDetails on every failure with zero secret or exception leaks.
 */
function createWebhookHandler(options = {}) {
  const getConfig = typeof options.getConfig === 'function' ? options.getConfig : null;
  const dedupStore =
    options.dedupStore === false
      ? null
      : options.dedupStore || new InMemoryDedupStore();
  const onEvent = typeof options.onEvent === 'function' ? options.onEvent : async () => {};
  const logger = options.logger || null;
  const nowSecondsFn =
    typeof options.nowSeconds === 'function'
      ? options.nowSeconds
      : () => Math.floor(Date.now() / 1000);

  const bodyReadTimeoutMs =
    Number.isSafeInteger(options.bodyReadTimeoutMs) && options.bodyReadTimeoutMs > 0
      ? options.bodyReadTimeoutMs
      : DEFAULT_BODY_READ_TIMEOUT_MS;

  async function executeHandler(req, res) {
    const method = typeof req.method === 'string' ? req.method.toUpperCase() : 'POST';
    if (method !== 'POST') {
      sendProblemDetails(
        res,
        {
          status: 405,
          code: 'method_not_allowed',
          detail: 'Paymos webhook endpoint accepts POST requests only.',
        },
        { Allow: 'POST' },
      );
      return;
    }

    let resolvedConfig = options;
    if (getConfig) {
      try {
        const dynamicCfg = await getConfig(req);
        if (dynamicCfg && typeof dynamicCfg === 'object') {
          resolvedConfig = { ...options, ...dynamicCfg };
        }
      } catch {
        sendProblemDetails(res, {
          status: 500,
          code: 'webhook_configuration_error',
          detail: 'Unable to load Paymos webhook configuration.',
        });
        return;
      }
    }

    const maxPayloadBytes = clampMaxPayloadBytes(resolvedConfig.maxPayloadBytes);
    const toleranceSeconds = clampToleranceSeconds(resolvedConfig.toleranceSeconds);
    const allowUnknownEventTypes = Boolean(resolvedConfig.allowUnknownEventTypes);
    const webhookSecret =
      typeof resolvedConfig.webhookSecret === 'string' ? resolvedConfig.webhookSecret.trim() : '';

    let rawBody;
    try {
      rawBody = await readBoundedRawBody(req, maxPayloadBytes, { timeoutMs: bodyReadTimeoutMs });
    } catch (readErr) {
      if (readErr && readErr.code === 'payload_too_large') {
        sendProblemDetails(
          res,
          {
            status: 413,
            code: 'payload_too_large',
            detail: 'Webhook payload exceeds the configured maximum size.',
          },
          { Connection: 'close' },
        );
        return;
      }
      if (readErr && readErr.code === 'stream_timeout') {
        sendProblemDetails(
          res,
          {
            status: 408,
            code: 'request_timeout',
            detail: 'Timed out while reading webhook request body.',
          },
          { Connection: 'close' },
        );
        return;
      }
      sendProblemDetails(res, {
        status: 400,
        code: 'raw_body_unavailable',
        detail: 'Exact raw webhook request body is required for signature verification.',
      });
      return;
    }

    if (webhookSecret === '') {
      sendProblemDetails(res, {
        status: 401,
        code: 'invalid_signature',
        detail: 'Webhook signature verification failed.',
      });
      return;
    }

    const headers = req && req.headers ? req.headers : {};
    if (hasDuplicateRawHeader(req.rawHeaders, 'x-webhook-signature')) {
      sendProblemDetails(res, {
        status: 401,
        code: 'invalid_signature',
        detail: 'Duplicate X-Webhook-Signature headers are not allowed.',
      });
      return;
    }

    const signatureHeader = headers['x-webhook-signature'];
    if (Array.isArray(signatureHeader)) {
      sendProblemDetails(res, {
        status: 401,
        code: 'invalid_signature',
        detail: 'Duplicate X-Webhook-Signature headers are not allowed.',
      });
      return;
    }

    let event;
    try {
      event = constructWebhookEvent(rawBody, signatureHeader, webhookSecret, {
        toleranceSeconds,
        nowSeconds: nowSecondsFn(),
        allowUnknownEventTypes,
      });
    } catch (err) {
      if (err instanceof PaymosWebhookSignatureError) {
        const problemCode =
          err.code === 'timestamp_out_of_range' ? 'timestamp_out_of_range' : 'invalid_signature';
        const problemDetail =
          err.code === 'timestamp_out_of_range'
            ? 'Webhook timestamp is outside the allowed replay window.'
            : 'Webhook signature verification failed.';
        sendProblemDetails(res, {
          status: 401,
          code: problemCode,
          detail: problemDetail,
        });
        return;
      }
      if (err instanceof PaymosWebhookPayloadError) {
        sendProblemDetails(res, {
          status: 400,
          code: err.code || 'invalid_payload',
          detail: 'Webhook payload is malformed or missing required envelope fields.',
        });
        return;
      }
      sendProblemDetails(res, {
        status: 400,
        code: 'invalid_payload',
        detail: 'Webhook payload could not be verified.',
      });
      return;
    }

    const envResolution = resolveExpectedWebhookIsTest({
      apiKey: resolvedConfig.apiKey,
      expectedEnvironment: resolvedConfig.expectedEnvironment,
      webhookSecret,
    });
    if (!envResolution.ok) {
      sendProblemDetails(res, {
        status: 403,
        code: 'environment_mismatch',
        detail: 'Webhook signing secret conflicts with configured Paymos environment.',
      });
      return;
    }
    if (envResolution.expectedIsTest !== null) {
      const hasOwnIsTest = Object.prototype.hasOwnProperty.call(event.data, 'is_test');
      if (
        !hasOwnIsTest ||
        typeof event.data.is_test !== 'boolean' ||
        event.data.is_test !== envResolution.expectedIsTest
      ) {
        sendProblemDetails(res, {
          status: 403,
          code: 'environment_mismatch',
          detail: 'Webhook event environment does not match configured Paymos environment.',
        });
        return;
      }
    }

    if (dedupStore) {
      let state;
      try {
        state = await dedupStore.tryAcquire(event.event_id);
      } catch {
        sendProblemDetails(res, {
          status: 500,
          code: 'webhook_dedup_error',
          detail: 'Unable to record webhook delivery state.',
        });
        return;
      }

      if (state === 'duplicate') {
        sendJsonSuccess(res, 200, {
          received: true,
          duplicate: true,
          event_id: event.event_id,
          event_type: event.event_type,
        });
        return;
      }
      if (state === 'in_flight') {
        sendProblemDetails(res, {
          status: 409,
          code: 'event_in_progress',
          detail: 'Webhook event is already being processed.',
        });
        return;
      }
    }

    try {
      await onEvent(event, { req, rawBody });
    } catch {
      if (dedupStore) {
        try {
          await dedupStore.release(event.event_id);
        } catch {
          // Ignore secondary cleanup error.
        }
      }
      if (logger && typeof logger.error === 'function') {
        logger.error(`[plugins/paymos] Webhook handler failed for event ${event.event_id} (${event.event_type}).`);
      }
      sendProblemDetails(res, {
        status: 500,
        code: 'webhook_processing_failed',
        detail: 'Webhook event could not be processed.',
      });
      return;
    }

    if (dedupStore) {
      try {
        await dedupStore.markDone(event.event_id);
      } catch {
        if (logger && typeof logger.warn === 'function') {
          logger.warn(`[plugins/paymos] Failed to finalize dedup state for event ${event.event_id}.`);
        }
      }
    }

    sendJsonSuccess(res, 200, {
      received: true,
      duplicate: false,
      event_id: event.event_id,
      event_type: event.event_type,
    });
  }

  return async function paymosWebhookHandler(req, res) {
    try {
      await executeHandler(req, res);
    } catch {
      if (logger && typeof logger.error === 'function') {
        logger.error('[plugins/paymos] Unhandled error in Paymos webhook handler.');
      }
      if (res && !res.headersSent) {
        sendProblemDetails(res, {
          status: 500,
          code: 'internal_error',
          detail: 'An unexpected internal error occurred.',
        });
      }
    }
  };
}

module.exports = {
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  parseWebhookSignatureHeader,
  computeWebhookSignatureHeader,
  assertValidWebhookSignature,
  verifyWebhookSignature,
  parseWebhookPayload,
  constructWebhookEvent,
  inferExpectedIsTestFromApiKey,
  inferExpectedIsTestFromSecret,
  inferExpectedIsTestFromEnvironment,
  resolveExpectedWebhookIsTest,
  InMemoryDedupStore,
  readBoundedRawBody,
  createWebhookHandler,
};
