'use strict';

const catalog = require('./lib/catalog');
const problem = require('./lib/problem');
const signer = require('./lib/signer');
const webhook = require('./lib/webhook');
const { PaymosClient, isValidBaseUrl, normalizeBaseUrl } = require('./lib/client');

const SETTINGS_HASH = 'paymos';
const SECRETS_DB_KEY = 'plugin:paymos:secrets';
const SECRET_SETTING_KEYS = Object.freeze(['apiSecret', 'payoutApiSecret', 'webhookSecret']);
const SECRET_MASK = '••••••••••••';
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const PAYMENT_KEY_RE = /^pk_(?:live|test)_[A-Za-z0-9_-]{4,128}$/;
const PAYOUT_KEY_RE = /^rk_(?:live|test)_[A-Za-z0-9_-]{4,128}$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9_-]{1,128}$/;
const DEFAULT_WEBHOOK_PATH = '/api/paymos/webhook';
const DEFAULT_API_WEBHOOK_PATH = '/api/v3/plugins/paymos/webhook';

const DEFAULT_PUBLIC_SETTINGS = Object.freeze({
  baseUrl: catalog.PAYMOS_DEFAULT_BASE_URL,
  apiKey: '',
  payoutApiKey: '',
  projectId: '',
  defaultCurrency: 'USD',
  webhookToleranceSeconds: catalog.PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  webhookMaxPayloadBytes: catalog.PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
  allowUnknownWebhookEvents: false,
});

const DEFAULT_SECRET_SETTINGS = Object.freeze({
  apiSecret: '',
  payoutApiSecret: '',
  webhookSecret: '',
});

function tryRequireNodeBB(moduleId) {
  if (
    typeof globalThis.nodebb === 'object' &&
    globalThis.nodebb !== null &&
    typeof globalThis.nodebb.require === 'function'
  ) {
    try {
      return globalThis.nodebb.require(moduleId);
    } catch {
      // Fall through to require.main.require
    }
  }
  if (require.main && typeof require.main.require === 'function') {
    try {
      return require.main.require(moduleId);
    } catch {
      // Running outside NodeBB host (e.g. unit tests or standalone library use)
    }
  }
  return null;
}

const runtime = {
  meta: null,
  db: null,
  plugins: null,
  privileges: null,
  user: null,
  nconf: null,
  routeHelpers: null,
  logger: null,
  dedupStore: new webhook.InMemoryDedupStore(),
  nowSeconds: () => Math.floor(Date.now() / 1000),
  fetch: null,
  fallbackSettings: { ...DEFAULT_PUBLIC_SETTINGS },
  fallbackSecrets: { ...DEFAULT_SECRET_SETTINGS },
};

function getMeta() {
  if (!runtime.meta) {
    runtime.meta = tryRequireNodeBB('./src/meta');
  }
  return runtime.meta;
}

function getDb() {
  if (!runtime.db) {
    runtime.db = tryRequireNodeBB('./src/database');
  }
  return runtime.db;
}

function getPlugins() {
  if (!runtime.plugins) {
    runtime.plugins = tryRequireNodeBB('./src/plugins');
  }
  return runtime.plugins;
}

function getPrivileges() {
  if (!runtime.privileges) {
    runtime.privileges = tryRequireNodeBB('./src/privileges');
  }
  return runtime.privileges;
}

function getUser() {
  if (!runtime.user) {
    runtime.user = tryRequireNodeBB('./src/user');
  }
  return runtime.user;
}

function getNconf() {
  if (!runtime.nconf) {
    runtime.nconf = tryRequireNodeBB('nconf');
  }
  return runtime.nconf;
}

function getRouteHelpers() {
  if (!runtime.routeHelpers) {
    runtime.routeHelpers = tryRequireNodeBB('./src/routes/helpers');
  }
  return runtime.routeHelpers;
}

function getLogger() {
  if (!runtime.logger) {
    runtime.logger = tryRequireNodeBB('winston');
  }
  return runtime.logger;
}

function getRelativePath() {
  const nconf = getNconf();
  const raw = nconf && typeof nconf.get === 'function' ? nconf.get('relative_path') : '';
  if (typeof raw !== 'string') {
    return '';
  }
  const trimmed = raw.trim().replace(/\/+$/, '');
  return trimmed === '' || trimmed === '/' ? '' : trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

/**
 * Allows NodeBB integrations or test harnesses to inject custom stores, loggers, or clocks.
 */
function configureRuntime(deps = {}) {
  if (Object.prototype.hasOwnProperty.call(deps, 'meta')) runtime.meta = deps.meta;
  if (Object.prototype.hasOwnProperty.call(deps, 'db')) runtime.db = deps.db;
  if (Object.prototype.hasOwnProperty.call(deps, 'plugins')) runtime.plugins = deps.plugins;
  if (Object.prototype.hasOwnProperty.call(deps, 'privileges')) runtime.privileges = deps.privileges;
  if (Object.prototype.hasOwnProperty.call(deps, 'user')) runtime.user = deps.user;
  if (Object.prototype.hasOwnProperty.call(deps, 'nconf')) runtime.nconf = deps.nconf;
  if (Object.prototype.hasOwnProperty.call(deps, 'routeHelpers')) runtime.routeHelpers = deps.routeHelpers;
  if (Object.prototype.hasOwnProperty.call(deps, 'logger')) runtime.logger = deps.logger;
  if (Object.prototype.hasOwnProperty.call(deps, 'dedupStore')) {
    runtime.dedupStore = deps.dedupStore;
  }
  if (Object.prototype.hasOwnProperty.call(deps, 'nowSeconds')) {
    runtime.nowSeconds = deps.nowSeconds || (() => Math.floor(Date.now() / 1000));
  }
  if (Object.prototype.hasOwnProperty.call(deps, 'fetch')) runtime.fetch = deps.fetch;
}

function resetRuntime() {
  runtime.meta = null;
  runtime.db = null;
  runtime.plugins = null;
  runtime.privileges = null;
  runtime.user = null;
  runtime.nconf = null;
  runtime.routeHelpers = null;
  runtime.logger = null;
  runtime.dedupStore = new webhook.InMemoryDedupStore();
  runtime.nowSeconds = () => Math.floor(Date.now() / 1000);
  runtime.fetch = null;
  runtime.fallbackSettings = { ...DEFAULT_PUBLIC_SETTINGS };
  runtime.fallbackSecrets = { ...DEFAULT_SECRET_SETTINGS };
}

function parseBooleanFlag(value, fallback = false) {
  if (typeof value === 'boolean') return value;
  if (value === 'on' || value === 'true' || value === '1') return true;
  if (value === 'off' || value === 'false' || value === '0' || value === '') return false;
  return fallback;
}

function parseBoundedIntOrDefault(value, min, max, fallback) {
  let parsed = Number.NaN;
  if (typeof value === 'number' && Number.isSafeInteger(value)) {
    parsed = value;
  } else if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    parsed = Number(value.trim());
  }
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    return fallback;
  }
  return parsed;
}

function sanitizeStoredSecret(value) {
  if (typeof value !== 'string') {
    return '';
  }
  const trimmed = value.trim();
  if (trimmed === '' || CONTROL_CHAR_RE.test(trimmed)) {
    return '';
  }
  return trimmed;
}

/**
 * Defensively validates and clamps every setting field on read so corrupted or
 * manually-edited database rows never weaken SSRF, key, currency, or payload bounds.
 */
function normalizeStoredSettings(rawPublic = {}, rawSecrets = {}) {
  const pub = rawPublic && typeof rawPublic === 'object' ? rawPublic : {};
  const sec = rawSecrets && typeof rawSecrets === 'object' ? rawSecrets : {};

  const rawBaseUrl = typeof pub.baseUrl === 'string' ? pub.baseUrl.trim() : '';
  const baseUrl = isValidBaseUrl(rawBaseUrl, { allowLoopback: false })
    ? normalizeBaseUrl(rawBaseUrl, { allowLoopback: false })
    : catalog.PAYMOS_DEFAULT_BASE_URL;

  const rawApiKey = typeof pub.apiKey === 'string' ? pub.apiKey.trim() : '';
  const apiKey = PAYMENT_KEY_RE.test(rawApiKey) ? rawApiKey : '';

  const rawPayoutKey = typeof pub.payoutApiKey === 'string' ? pub.payoutApiKey.trim() : '';
  const payoutApiKey = PAYOUT_KEY_RE.test(rawPayoutKey) ? rawPayoutKey : '';

  const rawProjectId = typeof pub.projectId === 'string' ? pub.projectId.trim() : '';
  const projectId = PROJECT_ID_RE.test(rawProjectId) ? rawProjectId : '';

  const rawCurrency =
    typeof pub.defaultCurrency === 'string' ? pub.defaultCurrency.trim().toUpperCase() : '';
  const defaultCurrency =
    catalog.isSupportedFiat(rawCurrency) || catalog.isAcceptedAsset(rawCurrency)
      ? rawCurrency
      : 'USD';

  return {
    baseUrl,
    apiKey,
    apiSecret: sanitizeStoredSecret(sec.apiSecret),
    payoutApiKey,
    payoutApiSecret: sanitizeStoredSecret(sec.payoutApiSecret),
    projectId,
    defaultCurrency,
    webhookSecret: sanitizeStoredSecret(sec.webhookSecret),
    webhookToleranceSeconds: parseBoundedIntOrDefault(
      pub.webhookToleranceSeconds,
      catalog.PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS,
      catalog.PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS,
      catalog.PAYMOS_DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    ),
    webhookMaxPayloadBytes: parseBoundedIntOrDefault(
      pub.webhookMaxPayloadBytes,
      catalog.PAYMOS_MIN_WEBHOOK_MAX_PAYLOAD_BYTES,
      catalog.PAYMOS_MAX_WEBHOOK_MAX_PAYLOAD_BYTES,
      catalog.PAYMOS_DEFAULT_WEBHOOK_MAX_PAYLOAD_BYTES,
    ),
    allowUnknownWebhookEvents: parseBooleanFlag(pub.allowUnknownWebhookEvents, false),
  };
}

function splitPublicAndSecretSettings(settings) {
  return {
    publicSettings: {
      baseUrl: settings.baseUrl,
      apiKey: settings.apiKey,
      payoutApiKey: settings.payoutApiKey,
      projectId: settings.projectId,
      defaultCurrency: settings.defaultCurrency,
      webhookToleranceSeconds: settings.webhookToleranceSeconds,
      webhookMaxPayloadBytes: settings.webhookMaxPayloadBytes,
      allowUnknownWebhookEvents: settings.allowUnknownWebhookEvents,
    },
    secretSettings: {
      apiSecret: settings.apiSecret,
      payoutApiSecret: settings.payoutApiSecret,
      webhookSecret: settings.webhookSecret,
    },
  };
}

async function getSettings() {
  const meta = getMeta();
  const db = getDb();

  const storedPublic =
    meta && meta.settings && typeof meta.settings.get === 'function'
      ? await meta.settings.get(SETTINGS_HASH)
      : runtime.fallbackSettings;

  // Secrets are stored strictly in private DB object `plugin:paymos:secrets`, never in `meta.settings`.
  const storedSecrets =
    db && typeof db.getObject === 'function'
      ? await db.getObject(SECRETS_DB_KEY)
      : runtime.fallbackSecrets;

  return normalizeStoredSettings(storedPublic, storedSecrets);
}

function detectEnvironmentMode(apiKey) {
  if (typeof apiKey !== 'string' || apiKey === '') {
    return 'unconfigured';
  }
  if (apiKey.startsWith('pk_live_') || apiKey.startsWith('rk_live_')) {
    return 'production';
  }
  if (apiKey.startsWith('pk_test_') || apiKey.startsWith('rk_test_')) {
    return 'sandbox';
  }
  return 'unconfigured';
}

/**
 * Produces a strictly sanitized ACP view model.
 * NEVER echoes `apiSecret`, `payoutApiSecret`, or `webhookSecret` back to any browser or API client.
 */
function maskSettingsForAdmin(rawSettings) {
  const s = normalizeStoredSettings(rawSettings, rawSettings);
  const hasApiSecret = s.apiSecret.length > 0;
  const hasPayoutApiSecret = s.payoutApiSecret.length > 0;
  const hasWebhookSecret = s.webhookSecret.length > 0;

  return {
    baseUrl: s.baseUrl,
    apiKey: s.apiKey,
    hasApiSecret,
    apiSecretMask: hasApiSecret ? SECRET_MASK : '',
    payoutApiKey: s.payoutApiKey,
    hasPayoutApiSecret,
    payoutApiSecretMask: hasPayoutApiSecret ? SECRET_MASK : '',
    projectId: s.projectId,
    defaultCurrency: s.defaultCurrency,
    hasWebhookSecret,
    webhookSecretMask: hasWebhookSecret ? SECRET_MASK : '',
    webhookToleranceSeconds: s.webhookToleranceSeconds,
    webhookMaxPayloadBytes: s.webhookMaxPayloadBytes,
    allowUnknownWebhookEvents: s.allowUnknownWebhookEvents,
    mode: detectEnvironmentMode(s.apiKey),
    payoutMode: detectEnvironmentMode(s.payoutApiKey),
    webhookPath: DEFAULT_WEBHOOK_PATH,
    apiWebhookPath: DEFAULT_API_WEBHOOK_PATH,
  };
}

function validateAndMergeSettings(existing, patch) {
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) {
    return {
      ok: false,
      field: 'body',
      code: 'invalid_settings_payload',
      detail: 'Settings update payload must be a JSON object.',
    };
  }

  const next = { ...normalizeStoredSettings(existing, existing) };

  if (Object.prototype.hasOwnProperty.call(patch, 'baseUrl')) {
    const raw = typeof patch.baseUrl === 'string' ? patch.baseUrl.trim() : '';
    if (raw === '') {
      next.baseUrl = catalog.PAYMOS_DEFAULT_BASE_URL;
    } else if (!isValidBaseUrl(raw, { allowLoopback: false })) {
      return {
        ok: false,
        field: 'baseUrl',
        code: 'invalid_base_url',
        detail: 'API base URL must be https://api.paymos.io or a valid public HTTPS root origin.',
      };
    } else {
      next.baseUrl = normalizeBaseUrl(raw, { allowLoopback: false });
    }
  }

  if (Object.prototype.hasOwnProperty.call(patch, 'apiKey')) {
    const raw = typeof patch.apiKey === 'string' ? patch.apiKey.trim() : '';
    if (raw !== '' && !PAYMENT_KEY_RE.test(raw)) {
      return {
        ok: false,
        field: 'apiKey',
        code: 'invalid_api_key',
        detail: 'Payment API key must start with pk_live_ or pk_test_ and contain no spaces or control characters.',
      };
    }
    next.apiKey = raw;
  }

  if (patch.clearApiSecret === true) {
    next.apiSecret = '';
  } else if (typeof patch.apiSecret === 'string' && patch.apiSecret.trim() !== '') {
    const raw = patch.apiSecret.trim();
    if (CONTROL_CHAR_RE.test(raw)) {
      return {
        ok: false,
        field: 'apiSecret',
        code: 'invalid_api_secret',
        detail: 'Payment API secret must not contain control characters.',
      };
    }
    next.apiSecret = raw;
  }

  if (Object.prototype.hasOwnProperty.call(patch, 'payoutApiKey')) {
    const raw = typeof patch.payoutApiKey === 'string' ? patch.payoutApiKey.trim() : '';
    if (raw !== '' && !PAYOUT_KEY_RE.test(raw)) {
      return {
        ok: false,
        field: 'payoutApiKey',
        code: 'invalid_payout_api_key',
        detail: 'Payout API key must start with rk_live_ or rk_test_ and contain no spaces or control characters.',
      };
    }
    next.payoutApiKey = raw;
  }

  if (patch.clearPayoutApiSecret === true) {
    next.payoutApiSecret = '';
  } else if (typeof patch.payoutApiSecret === 'string' && patch.payoutApiSecret.trim() !== '') {
    const raw = patch.payoutApiSecret.trim();
    if (CONTROL_CHAR_RE.test(raw)) {
      return {
        ok: false,
        field: 'payoutApiSecret',
        code: 'invalid_payout_api_secret',
        detail: 'Payout API secret must not contain control characters.',
      };
    }
    next.payoutApiSecret = raw;
  }

  if (Object.prototype.hasOwnProperty.call(patch, 'projectId')) {
    const raw = typeof patch.projectId === 'string' ? patch.projectId.trim() : '';
    if (raw !== '' && !PROJECT_ID_RE.test(raw)) {
      return {
        ok: false,
        field: 'projectId',
        code: 'invalid_project_id',
        detail: 'Project ID must match the prj_<id> format.',
      };
    }
    next.projectId = raw;
  }

  if (Object.prototype.hasOwnProperty.call(patch, 'defaultCurrency')) {
    const raw = typeof patch.defaultCurrency === 'string' ? patch.defaultCurrency.trim().toUpperCase() : '';
    if (!catalog.isSupportedFiat(raw) && !catalog.isAcceptedAsset(raw)) {
      return {
        ok: false,
        field: 'defaultCurrency',
        code: 'invalid_currency',
        detail: 'Default currency must be one of the 45 supported ISO 4217 fiats or 5 accepted Paymos crypto assets.',
      };
    }
    next.defaultCurrency = raw;
  }

  if (patch.clearWebhookSecret === true) {
    next.webhookSecret = '';
  } else if (typeof patch.webhookSecret === 'string' && patch.webhookSecret.trim() !== '') {
    const raw = patch.webhookSecret.trim();
    if (CONTROL_CHAR_RE.test(raw)) {
      return {
        ok: false,
        field: 'webhookSecret',
        code: 'invalid_webhook_secret',
        detail: 'Webhook signing secret must not contain control characters.',
      };
    }
    next.webhookSecret = raw;
  }

  if (Object.prototype.hasOwnProperty.call(patch, 'webhookToleranceSeconds')) {
    const parsed = parseBoundedIntOrDefault(
      patch.webhookToleranceSeconds,
      catalog.PAYMOS_MIN_WEBHOOK_TOLERANCE_SECONDS,
      catalog.PAYMOS_MAX_WEBHOOK_TOLERANCE_SECONDS,
      Number.NaN,
    );
    if (!Number.isSafeInteger(parsed)) {
      return {
        ok: false,
        field: 'webhookToleranceSeconds',
        code: 'invalid_webhook_tolerance',
        detail: 'Webhook replay tolerance must be an integer between 0 and 86400 seconds.',
      };
    }
    next.webhookToleranceSeconds = parsed;
  }

  if (Object.prototype.hasOwnProperty.call(patch, 'webhookMaxPayloadBytes')) {
    const parsed = parseBoundedIntOrDefault(
      patch.webhookMaxPayloadBytes,
      catalog.PAYMOS_MIN_WEBHOOK_MAX_PAYLOAD_BYTES,
      catalog.PAYMOS_MAX_WEBHOOK_MAX_PAYLOAD_BYTES,
      Number.NaN,
    );
    if (!Number.isSafeInteger(parsed)) {
      return {
        ok: false,
        field: 'webhookMaxPayloadBytes',
        code: 'invalid_webhook_max_bytes',
        detail: 'Webhook max payload size must be an integer between 1024 and 10485760 bytes.',
      };
    }
    next.webhookMaxPayloadBytes = parsed;
  }

  if (Object.prototype.hasOwnProperty.call(patch, 'allowUnknownWebhookEvents')) {
    next.allowUnknownWebhookEvents = parseBooleanFlag(patch.allowUnknownWebhookEvents, false);
  }

  const envCheck = webhook.resolveExpectedWebhookIsTest({
    apiKey: next.apiKey || next.payoutApiKey,
    webhookSecret: next.webhookSecret,
  });
  if (!envCheck.ok) {
    return {
      ok: false,
      field: 'webhookSecret',
      code: 'environment_mismatch',
      detail: 'Webhook signing secret prefix conflicts with configured Paymos API key environment.',
    };
  }

  return { ok: true, settings: next };
}

async function saveSettings(patch) {
  const existing = await getSettings();
  const merged = validateAndMergeSettings(existing, patch);
  if (!merged.ok) {
    return merged;
  }

  const { publicSettings, secretSettings } = splitPublicAndSecretSettings(merged.settings);
  const meta = getMeta();
  const db = getDb();

  // Persist ONLY non-secret fields to meta.settings with quiet=true (avoids false restart banner).
  if (meta && meta.settings && typeof meta.settings.set === 'function') {
    await meta.settings.set(SETTINGS_HASH, publicSettings, true);
  } else {
    runtime.fallbackSettings = { ...publicSettings };
  }

  // Strip any legacy secret fields from settings:paymos and store secrets exclusively in private DB object.
  if (db && typeof db.deleteObjectFields === 'function') {
    await db.deleteObjectFields(`settings:${SETTINGS_HASH}`, [...SECRET_SETTING_KEYS]);
  }
  if (db && typeof db.setObject === 'function') {
    await db.setObject(SECRETS_DB_KEY, secretSettings);
  } else {
    runtime.fallbackSecrets = { ...secretSettings };
  }

  return {
    ok: true,
    settings: merged.settings,
    masked: maskSettingsForAdmin(merged.settings),
  };
}

/**
 * Creates a configured Paymos Payment API client (`pk_*` + `sk_*`) from stored or overridden settings.
 */
async function getClient(overrides = {}) {
  const stored = await getSettings();
  const merged = { ...stored, ...overrides };
  return new PaymosClient({
    apiKey: merged.apiKey,
    apiSecret: merged.apiSecret,
    baseUrl: merged.baseUrl,
    allowLoopback: Boolean(overrides.allowLoopback === true),
    fetch: overrides.fetch || runtime.fetch || undefined,
    clock: overrides.clock,
    sleep: overrides.sleep,
  });
}

/**
 * Creates an isolated Paymos Payout API client (`rk_*` + `sk_*`) for withdrawals and balances.
 */
async function getPayoutClient(overrides = {}) {
  const stored = await getSettings();
  const merged = { ...stored, ...overrides };
  return new PaymosClient({
    apiKey: merged.payoutApiKey,
    apiSecret: merged.payoutApiSecret,
    baseUrl: merged.baseUrl,
    allowLoopback: Boolean(overrides.allowLoopback === true),
    fetch: overrides.fetch || runtime.fetch || undefined,
    clock: overrides.clock,
    sleep: overrides.sleep,
  });
}

/**
 * Fires transactional `static:paymos.*` hooks FIRST (propagating errors so the webhook handler
 * releases the dedup lock and returns HTTP 500 for Paymos retry), followed by fire-and-forget
 * `action:paymos.*` observer hooks.
 */
async function dispatchNodeBBWebhookHooks(event, context) {
  const plugins = getPlugins();
  if (!plugins || !plugins.hooks || typeof plugins.hooks.fire !== 'function') {
    return;
  }
  const hookPayload = {
    event,
    event_id: event.event_id,
    event_type: event.event_type,
    version: event.version,
    occurred_at: event.occurred_at,
    data: event.data,
    rawBody: context.rawBody,
  };
  await plugins.hooks.fire('static:paymos.webhook', hookPayload);
  await plugins.hooks.fire(`static:paymos.${event.event_type}`, hookPayload);
  await plugins.hooks.fire('action:paymos.webhook', hookPayload);
  await plugins.hooks.fire(`action:paymos.${event.event_type}`, hookPayload);
}

function createWebhookMiddleware(options = {}) {
  const customOnEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
  return webhook.createWebhookHandler({
    dedupStore: Object.prototype.hasOwnProperty.call(options, 'dedupStore')
      ? options.dedupStore
      : runtime.dedupStore,
    logger: options.logger || getLogger(),
    nowSeconds: options.nowSeconds || (() => runtime.nowSeconds()),
    bodyReadTimeoutMs: options.bodyReadTimeoutMs,
    getConfig: async () => {
      const stored = await getSettings();
      return {
        webhookSecret:
          options.webhookSecret !== undefined ? options.webhookSecret : stored.webhookSecret,
        apiKey:
          options.apiKey !== undefined ? options.apiKey : stored.apiKey || stored.payoutApiKey,
        expectedEnvironment:
          options.expectedEnvironment !== undefined ? options.expectedEnvironment : undefined,
        toleranceSeconds:
          options.toleranceSeconds !== undefined
            ? options.toleranceSeconds
            : stored.webhookToleranceSeconds,
        maxPayloadBytes:
          options.maxPayloadBytes !== undefined
            ? options.maxPayloadBytes
            : stored.webhookMaxPayloadBytes,
        allowUnknownEventTypes:
          options.allowUnknownWebhookEvents !== undefined
            ? options.allowUnknownWebhookEvents
            : stored.allowUnknownWebhookEvents,
      };
    },
    onEvent: async (event, context) => {
      await dispatchNodeBBWebhookHooks(event, context);
      if (customOnEvent) {
        await customOnEvent(event, context);
      }
    },
  });
}

function normalizeRequestPathname(req) {
  const raw =
    (typeof req.originalUrl === 'string' && req.originalUrl !== '' ? req.originalUrl : req.url) || '';
  const queryIdx = raw.indexOf('?');
  const pathOnly = queryIdx === -1 ? raw : raw.slice(0, queryIdx);
  const trimmed = pathOnly.replace(/\/+$/, '');
  return trimmed === '' ? '/' : trimmed;
}

/**
 * Inserts a path-scoped raw-body capture middleware directly ahead of Express's global
 * `jsonParser` in `app._router.stack` so NodeBB 3.x and 4.x preserve exact raw bytes on
 * `/api/paymos/webhook` and `/api/v3/plugins/paymos/webhook` without `bodyParser.json`
 * consuming, re-parsing, or truncating the request stream.
 */
function installWebhookRawBodyMiddleware(app, options = {}) {
  if (!app || typeof app.use !== 'function' || !app._router || !Array.isArray(app._router.stack)) {
    return false;
  }

  const alreadyInstalled = app._router.stack.some(
    (layer) => layer && layer.handle && layer.handle._isPaymosRawBodyCapture === true,
  );
  if (alreadyInstalled) {
    return false;
  }

  const relativePath =
    typeof options.relativePath === 'string'
      ? options.relativePath.trim().replace(/\/+$/, '')
      : getRelativePath();
  const matchedPaths = new Set([
    DEFAULT_WEBHOOK_PATH,
    DEFAULT_API_WEBHOOK_PATH,
    `${relativePath}${DEFAULT_WEBHOOK_PATH}`,
    `${relativePath}${DEFAULT_API_WEBHOOK_PATH}`,
  ]);

  const paymosWebhookRawBodyCapture = function paymosWebhookRawBodyCapture(req, res, next) {
    const method = req && typeof req.method === 'string' ? req.method.toUpperCase() : '';
    if (method !== 'POST' || !matchedPaths.has(normalizeRequestPathname(req))) {
      next();
      return;
    }

    (async () => {
      try {
        const stored = await getSettings();
        const maxPayloadBytes =
          Number.isSafeInteger(options.maxPayloadBytes) &&
          options.maxPayloadBytes >= catalog.PAYMOS_MIN_WEBHOOK_MAX_PAYLOAD_BYTES &&
          options.maxPayloadBytes <= catalog.PAYMOS_MAX_WEBHOOK_MAX_PAYLOAD_BYTES
            ? options.maxPayloadBytes
            : stored.webhookMaxPayloadBytes;

        let buf;
        try {
          buf = await webhook.readBoundedRawBody(req, maxPayloadBytes, {
            timeoutMs: options.bodyReadTimeoutMs,
          });
        } catch (readErr) {
          if (readErr && readErr.code === 'payload_too_large') {
            problem.sendProblemDetails(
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
            problem.sendProblemDetails(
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
          problem.sendProblemDetails(res, {
            status: 400,
            code: 'raw_body_unavailable',
            detail: 'Exact raw webhook request body is required for signature verification.',
          });
          return;
        }

        req.rawBody = buf;
        req._body = true;
        next();
      } catch {
        if (res && !res.headersSent) {
          problem.sendProblemDetails(res, {
            status: 500,
            code: 'internal_error',
            detail: 'An unexpected internal error occurred.',
          });
        }
      }
    })();
  };

  paymosWebhookRawBodyCapture._isPaymosRawBodyCapture = true;

  app.use(paymosWebhookRawBodyCapture);
  const insertedLayer = app._router.stack.pop();
  const parserIdx = app._router.stack.findIndex(
    (layer) => layer && (layer.name === 'jsonParser' || layer.name === 'urlencodedParser'),
  );
  app._router.stack.splice(parserIdx >= 0 ? parserIdx : 0, 0, insertedLayer);
  return true;
}

function buildAdminTemplateData(storedSettings) {
  const masked = maskSettingsForAdmin(storedSettings);
  return {
    title: '[[paymos:title]]',
    relative_path: getRelativePath(),
    settings: masked,
    supportedFiatCurrencies: catalog.PAYMOS_FIAT_CURRENCIES.map((code) => ({
      code,
      selected: code === masked.defaultCurrency,
    })),
    supportedStablecoins: catalog.PAYMOS_STABLECOINS.map((code) => ({
      code,
      selected: code === masked.defaultCurrency,
    })),
    supportedGoldAssets: catalog.PAYMOS_GOLD_ASSETS.map((code) => ({
      code,
      selected: code === masked.defaultCurrency,
    })),
    depositNetworks: catalog.PAYMOS_DEPOSIT_NETWORKS,
    withdrawalNetworks: catalog.PAYMOS_WITHDRAWAL_NETWORKS,
    canonicalBaseUrl: catalog.PAYMOS_DEFAULT_BASE_URL,
  };
}

async function renderAdminPage(req, res, next) {
  try {
    const stored = await getSettings();
    res.render('admin/plugins/paymos', buildAdminTemplateData(stored));
  } catch (err) {
    if (typeof next === 'function') {
      next(err);
      return;
    }
    if (res && !res.headersSent) {
      problem.sendProblemDetails(res, {
        status: 500,
        code: 'internal_error',
        detail: 'Unable to render Paymos admin page.',
      });
    }
  }
}

function isAdminRequest(req) {
  if (!req || typeof req !== 'object') {
    return false;
  }
  if (req._paymosAdminVerified === true || req.isAdmin === true) {
    return true;
  }
  if (req.user && req.user.isAdmin === true) {
    return true;
  }
  return false;
}

function isAuthenticatedRequest(req) {
  if (!req || typeof req !== 'object') {
    return false;
  }
  if (typeof req.uid === 'number' && req.uid > 0) {
    return true;
  }
  if (req.loggedIn === true) {
    return true;
  }
  return isAdminRequest(req);
}

/**
 * NodeBB 3.x & 4.x compatible admin settings authorization middleware emitting strict RFC 9457
 * ProblemDetails on 401/403/500. Supports delegated `admin:settings` privileges and enforces
 * ACP `adminReloginDuration` when running inside NodeBB.
 */
async function verifyAdminAccess(req, res, next) {
  try {
    if (!isAuthenticatedRequest(req)) {
      problem.sendProblemDetails(res, {
        status: 401,
        code: 'authentication_required',
        detail: 'Administrator authentication is required.',
      });
      return;
    }

    if (isAdminRequest(req)) {
      req._paymosAdminVerified = true;
      if (typeof next === 'function') next();
      return;
    }

    const privileges = getPrivileges();
    if (!privileges || !privileges.admin || typeof privileges.admin.can !== 'function') {
      problem.sendProblemDetails(res, {
        status: 403,
        code: 'admin_required',
        detail: 'Administrator privileges are required.',
      });
      return;
    }

    const canManageSettings = await privileges.admin.can('admin:settings', req.uid);
    if (!canManageSettings) {
      problem.sendProblemDetails(res, {
        status: 403,
        code: 'admin_required',
        detail: 'Administrator settings privilege is required.',
      });
      return;
    }

    const user = getUser();
    const meta = getMeta();
    if (user && typeof user.hasPassword === 'function') {
      const hasPassword = await user.hasPassword(req.uid);
      const reloginMinutes = Number(meta && meta.config && meta.config.adminReloginDuration);
      if (hasPassword && Number.isFinite(reloginMinutes) && reloginMinutes > 0) {
        const loginTime = Number(req.session && req.session.meta && req.session.meta.datetime) || 0;
        const cutoff = Date.now() - reloginMinutes * 60000;
        if (!loginTime || loginTime <= cutoff) {
          problem.sendProblemDetails(res, {
            status: 401,
            code: 'admin_relogin_required',
            detail: 'Administrator session has expired; please re-authenticate in the ACP.',
          });
          return;
        }
      }
    }

    req._paymosAdminVerified = true;
    if (typeof next === 'function') next();
  } catch {
    if (res && !res.headersSent) {
      problem.sendProblemDetails(res, {
        status: 500,
        code: 'internal_error',
        detail: 'An unexpected internal error occurred.',
      });
    }
  }
}

async function readJsonSettingsBody(req, maxBytes = 65536) {
  if (req && req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body) && !Array.isArray(req.body)) {
    return req.body;
  }
  const raw = await webhook.readBoundedRawBody(req, maxBytes);
  if (!raw || raw.byteLength === 0) {
    return {};
  }
  return JSON.parse(raw.toString('utf8'));
}

async function handleGetSettingsApi(req, res) {
  try {
    if (!isAuthenticatedRequest(req)) {
      problem.sendProblemDetails(res, {
        status: 401,
        code: 'authentication_required',
        detail: 'Administrator authentication is required.',
      });
      return;
    }
    if (!isAdminRequest(req)) {
      problem.sendProblemDetails(res, {
        status: 403,
        code: 'admin_required',
        detail: 'Administrator privileges are required to view Paymos settings.',
      });
      return;
    }
    const stored = await getSettings();
    problem.sendJsonSuccess(res, 200, maskSettingsForAdmin(stored));
  } catch {
    if (res && !res.headersSent) {
      problem.sendProblemDetails(res, {
        status: 500,
        code: 'internal_error',
        detail: 'An unexpected internal error occurred.',
      });
    }
  }
}

async function handlePutSettingsApi(req, res) {
  try {
    if (!isAuthenticatedRequest(req)) {
      problem.sendProblemDetails(res, {
        status: 401,
        code: 'authentication_required',
        detail: 'Administrator authentication is required.',
      });
      return;
    }
    if (!isAdminRequest(req)) {
      problem.sendProblemDetails(res, {
        status: 403,
        code: 'admin_required',
        detail: 'Administrator privileges are required to update Paymos settings.',
      });
      return;
    }

    let body;
    try {
      body = await readJsonSettingsBody(req);
    } catch (err) {
      if (err && err.code === 'payload_too_large') {
        problem.sendProblemDetails(
          res,
          {
            status: 413,
            code: 'payload_too_large',
            detail: 'Settings payload exceeds the maximum allowed size.',
          },
          { Connection: 'close' },
        );
        return;
      }
      problem.sendProblemDetails(res, {
        status: 400,
        code: 'invalid_json',
        detail: 'Settings payload must be a valid JSON object.',
      });
      return;
    }

    const result = await saveSettings(body);
    if (!result.ok) {
      problem.sendProblemDetails(res, {
        status: 400,
        code: result.code,
        detail: result.detail,
        field: result.field,
      });
      return;
    }

    problem.sendJsonSuccess(res, 200, result.masked);
  } catch {
    if (res && !res.headersSent) {
      problem.sendProblemDetails(res, {
        status: 500,
        code: 'internal_error',
        detail: 'An unexpected internal error occurred.',
      });
    }
  }
}

async function handleStatusApi(req, res) {
  try {
    if (!isAuthenticatedRequest(req)) {
      problem.sendProblemDetails(res, {
        status: 401,
        code: 'authentication_required',
        detail: 'Administrator authentication is required.',
      });
      return;
    }
    if (!isAdminRequest(req)) {
      problem.sendProblemDetails(res, {
        status: 403,
        code: 'admin_required',
        detail: 'Administrator privileges are required to view Paymos status.',
      });
      return;
    }
    const masked = maskSettingsForAdmin(await getSettings());
    problem.sendJsonSuccess(res, 200, {
      plugin: 'nodebb-plugin-paymos',
      version: '1.0.0',
      baseUrl: masked.baseUrl,
      mode: masked.mode,
      payoutMode: masked.payoutMode,
      hasApiKey: masked.apiKey.length > 0,
      hasApiSecret: masked.hasApiSecret,
      hasPayoutApiKey: masked.payoutApiKey.length > 0,
      hasPayoutApiSecret: masked.hasPayoutApiSecret,
      hasWebhookSecret: masked.hasWebhookSecret,
      webhookPath: masked.webhookPath,
      apiWebhookPath: masked.apiWebhookPath,
      supportedStablecoinsCount: catalog.PAYMOS_STABLECOINS.length,
      supportedGoldAssetsCount: catalog.PAYMOS_GOLD_ASSETS.length,
      supportedDepositNetworksCount: catalog.PAYMOS_DEPOSIT_NETWORKS.length,
      supportedWithdrawalNetworksCount: catalog.PAYMOS_WITHDRAWAL_NETWORKS.length,
      supportedFiatCurrenciesCount: catalog.PAYMOS_FIAT_CURRENCIES.length,
    });
  } catch {
    if (res && !res.headersSent) {
      problem.sendProblemDetails(res, {
        status: 500,
        code: 'internal_error',
        detail: 'An unexpected internal error occurred.',
      });
    }
  }
}

function buildAdminMiddlewares(middleware) {
  const list = [];
  if (middleware && typeof middleware.authenticateRequest === 'function') {
    list.push(middleware.authenticateRequest);
  }
  list.push(verifyAdminAccess);
  return list;
}

/**
 * NodeBB hook: `static:app.load`
 * Installs raw-body capture ahead of `jsonParser`, mounts ACP page `/admin/plugins/paymos`,
 * and mounts raw-body webhook receiver `/api/paymos/webhook`.
 */
async function init(params = {}) {
  const { app, router } = params;
  if (app) {
    installWebhookRawBodyMiddleware(app);
  }
  if (!router) {
    return;
  }

  const routeHelpers = getRouteHelpers();
  if (routeHelpers && typeof routeHelpers.setupAdminPageRoute === 'function') {
    routeHelpers.setupAdminPageRoute(router, '/admin/plugins/paymos', renderAdminPage);
  } else if (typeof router.get === 'function') {
    router.get('/admin/plugins/paymos', renderAdminPage);
  }

  const webhookHandler = createWebhookMiddleware();
  if (typeof router.all === 'function') {
    router.all(DEFAULT_WEBHOOK_PATH, webhookHandler);
  } else if (typeof router.post === 'function') {
    router.post(DEFAULT_WEBHOOK_PATH, webhookHandler);
  }
}

/**
 * NodeBB hook: `filter:admin.header.build`
 * Adds Paymos to the NodeBB Admin Control Panel Plugins navigation.
 */
function addAdminNavigation(header) {
  if (!header || typeof header !== 'object') {
    return header;
  }
  if (!Array.isArray(header.plugins)) {
    header.plugins = [];
  }
  header.plugins.push({
    route: '/plugins/paymos',
    icon: 'fa-credit-card',
    name: 'Paymos',
  });
  return header;
}

/**
 * NodeBB hook: `static:api.routes`
 * Exposes `/api/v3/plugins/paymos/webhook`, `/api/v3/plugins/paymos/settings`, and `/api/v3/plugins/paymos/status`.
 */
async function addRoutes(params = {}) {
  const { router, middleware } = params;
  if (!router) {
    return;
  }

  const webhookHandler = createWebhookMiddleware();
  if (typeof router.all === 'function') {
    router.all('/paymos/webhook', webhookHandler);
  } else if (typeof router.post === 'function') {
    router.post('/paymos/webhook', webhookHandler);
  }

  const adminMiddlewares = buildAdminMiddlewares(middleware);
  if (typeof router.get === 'function') {
    router.get('/paymos/settings', ...adminMiddlewares, handleGetSettingsApi);
    router.get('/paymos/status', ...adminMiddlewares, handleStatusApi);
  }
  if (typeof router.put === 'function') {
    router.put('/paymos/settings', ...adminMiddlewares, handlePutSettingsApi);
  }
}

module.exports = {
  // NodeBB hooks
  init,
  addAdminNavigation,
  addRoutes,

  // Runtime & settings management
  SETTINGS_HASH,
  SECRETS_DB_KEY,
  SECRET_SETTING_KEYS,
  DEFAULT_WEBHOOK_PATH,
  DEFAULT_API_WEBHOOK_PATH,
  configureRuntime,
  resetRuntime,
  getSettings,
  saveSettings,
  maskSettingsForAdmin,
  buildAdminTemplateData,
  renderAdminPage,
  getClient,
  getPayoutClient,
  createWebhookMiddleware,
  installWebhookRawBodyMiddleware,
  verifyAdminAccess,

  // Direct programmatic exports
  PaymosClient,
  isValidBaseUrl,
  normalizeBaseUrl,
  catalog,
  problem,
  signer,
  webhook,
};
