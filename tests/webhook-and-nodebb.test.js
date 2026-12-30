'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { Readable } = require('node:stream');

const plugin = require('../library');
const webhook = require('../lib/webhook');

function createMockRouter() {
  const routes = [];
  const register = (method, routePath, ...handlers) => {
    routes.push({ method, path: routePath, handlers });
  };
  return {
    routes,
    get: (p, ...h) => register('GET', p, ...h),
    post: (p, ...h) => register('POST', p, ...h),
    put: (p, ...h) => register('PUT', p, ...h),
    all: (p, ...h) => register('ALL', p, ...h),
  };
}

function createMockExpressApp() {
  const stack = [
    { name: 'query', handle: (_req, _res, next) => next() },
    { name: 'urlencodedParser', handle: (_req, _res, next) => next() },
    {
      name: 'jsonParser',
      handle: (req, _res, next) => {
        if (!req._body) {
          req.jsonParserRan = true;
        }
        next();
      },
    },
  ];
  return {
    _router: { stack },
    use(fn) {
      stack.push({ name: fn.name || '<anonymous>', handle: fn });
    },
  };
}

function createMockResponse() {
  const headers = {};
  const state = { statusCode: 200, body: '', headers, headersSent: false };
  return {
    state,
    get headersSent() {
      return state.headersSent;
    },
    setHeader(name, value) {
      headers[name.toLowerCase()] = value;
    },
    status(code) {
      state.statusCode = code;
      return this;
    },
    send(payload) {
      state.body = String(payload);
      state.headersSent = true;
      return this;
    },
    render(template, data) {
      state.renderedTemplate = template;
      state.renderedData = data;
      state.headersSent = true;
      return this;
    },
  };
}

async function runHandlers(handlers, req, res) {
  let index = 0;
  const pending = [];
  function next() {
    if (index >= handlers.length) return;
    const fn = handlers[index];
    index += 1;
    pending.push(Promise.resolve(fn(req, res, next)));
  }
  next();
  while (pending.length > 0) {
    await pending.shift();
  }
}

function assertProblemHeaders(headers) {
  assert.equal(headers['content-type'], 'application/problem+json; charset=utf-8');
  assert.equal(headers['x-content-type-options'], 'nosniff');
  assert.equal(headers['cache-control'], 'no-store');
}

function makeSignedEvent(secret, now, overrides = {}) {
  const payload = {
    event_id: overrides.event_id || 'evt_nodebb_1',
    event_type: overrides.event_type || 'invoice.paid',
    version: 1,
    occurred_at: now,
    data: overrides.data || { invoice_id: 'inv_nodebb_1', status: 'paid', is_test: true },
  };
  const raw = JSON.stringify(payload);
  const sig = webhook.computeWebhookSignatureHeader(raw, secret, now);
  return { payload, raw, sig };
}

test('CRITICAL-1: installWebhookRawBodyMiddleware inserts ahead of jsonParser, captures exact raw bytes + sets req._body=true, respects relative_path, returns 413 Connection: close', async () => {
  plugin.resetRuntime();
  plugin.configureRuntime({
    nconf: { get: (k) => (k === 'relative_path' ? '/forum' : '') },
    db: {
      getObject: async () => ({ webhookSecret: 'whsec_test_cap' }),
      setObject: async () => {},
      deleteObjectFields: async () => {},
    },
    meta: {
      settings: {
        get: async () => ({ webhookMaxPayloadBytes: 1024 }),
        set: async () => {},
      },
    },
  });

  const app = createMockExpressApp();
  const router = createMockRouter();

  await plugin.init({ app, router });

  // Idempotent on second call
  assert.equal(plugin.installWebhookRawBodyMiddleware(app), false);

  const captureIdx = app._router.stack.findIndex(
    (l) => l && l.handle && l.handle._isPaymosRawBodyCapture === true,
  );
  const jsonIdx = app._router.stack.findIndex((l) => l && l.name === 'jsonParser');
  assert.ok(captureIdx >= 0 && captureIdx < jsonIdx, 'Raw body capture must sit ahead of jsonParser');

  const captureFn = app._router.stack[captureIdx].handle;

  // 1. POST on /forum/api/paymos/webhook captures raw bytes and sets req._body = true
  const bodyStr = '{"event_id":"evt_cap","event_type":"invoice.paid","version":1,"occurred_at":1,"data":{}}';
  const req1 = Readable.from([Buffer.from(bodyStr, 'utf8')]);
  req1.method = 'POST';
  req1.originalUrl = '/forum/api/paymos/webhook?ignored=1';
  req1.headers = {};
  const res1 = createMockResponse();
  let nextCalled1 = false;
  await new Promise((resolve) => {
    captureFn(req1, res1, () => {
      nextCalled1 = true;
      resolve();
    });
  });
  assert.equal(nextCalled1, true);
  assert.equal(req1._body, true);
  assert.equal(req1.rawBody.toString('utf8'), bodyStr);

  // 2. Unrelated route passes straight through without setting req._body
  const req2 = { method: 'POST', originalUrl: '/forum/api/v3/topics', headers: {} };
  let nextCalled2 = false;
  captureFn(req2, createMockResponse(), () => {
    nextCalled2 = true;
  });
  assert.equal(nextCalled2, true);
  assert.equal(req2._body, undefined);

  // 3. Oversized webhook body fails immediately with 413 + Connection: close
  const reqBig = Readable.from([Buffer.alloc(600, 0x61), Buffer.alloc(600, 0x62)]);
  reqBig.method = 'POST';
  reqBig.originalUrl = '/forum/api/v3/plugins/paymos/webhook';
  reqBig.headers = {};
  const resBig = createMockResponse();
  await new Promise((resolve) => {
    const origSend = resBig.send.bind(resBig);
    resBig.send = (payload) => {
      origSend(payload);
      resolve();
      return resBig;
    };
    captureFn(reqBig, resBig, () => {
      assert.fail('next() must not be called on 413 overflow');
    });
  });
  assert.equal(resBig.state.statusCode, 413);
  assertProblemHeaders(resBig.state.headers);
  assert.equal(resBig.state.headers.connection, 'close');
});

test('NodeBB hooks: filter:admin.header.build, static:app.load, and static:api.routes', async () => {
  plugin.resetRuntime();

  const header = { plugins: [] };
  const updatedHeader = plugin.addAdminNavigation(header);
  assert.equal(updatedHeader.plugins.length, 1);
  assert.deepEqual(updatedHeader.plugins[0], {
    route: '/plugins/paymos',
    icon: 'fa-credit-card',
    name: 'Paymos',
  });

  const adminRoutes = [];
  const mainRouter = createMockRouter();
  const apiRouter = createMockRouter();
  plugin.configureRuntime({
    routeHelpers: {
      setupAdminPageRoute(router, routePath, controller) {
        adminRoutes.push({ router, routePath, controller });
      },
    },
  });

  await plugin.init({ router: mainRouter });
  assert.equal(adminRoutes.length, 1);
  assert.equal(adminRoutes[0].routePath, '/admin/plugins/paymos');
  assert.ok(mainRouter.routes.some((r) => r.path === '/api/paymos/webhook'));

  await plugin.addRoutes({ router: apiRouter, middleware: {} });
  assert.ok(apiRouter.routes.some((r) => r.path === '/paymos/webhook'));
  assert.ok(apiRouter.routes.some((r) => r.method === 'GET' && r.path === '/paymos/settings'));
  assert.ok(apiRouter.routes.some((r) => r.method === 'PUT' && r.path === '/paymos/settings'));
  assert.ok(apiRouter.routes.some((r) => r.method === 'GET' && r.path === '/paymos/status'));
});

test('CRITICAL-3 & HTTP Webhook endpoint: static:paymos.* fires before action:paymos.*, errors release dedup lock, 413 Connection: close, 405, 500 zero leak', async () => {
  plugin.resetRuntime();
  const firedHooks = [];
  const secret = 'whsec_test_nodebb';
  const now = 1700000000;
  let shouldFailStaticHook = false;

  const publicStore = {
    webhookToleranceSeconds: 300,
    webhookMaxPayloadBytes: 2048,
  };
  const secretStore = {
    webhookSecret: secret,
  };

  plugin.configureRuntime({
    meta: {
      settings: {
        get: async () => ({ ...publicStore }),
        set: async (_hash, next) => Object.assign(publicStore, next),
      },
    },
    db: {
      getObject: async (key) => (key === plugin.SECRETS_DB_KEY ? { ...secretStore } : null),
      setObject: async (key, obj) => {
        if (key === plugin.SECRETS_DB_KEY) Object.assign(secretStore, obj);
      },
      deleteObjectFields: async () => {},
    },
    plugins: {
      hooks: {
        fire: async (hookName, data) => {
          if (shouldFailStaticHook && hookName === 'static:paymos.invoice.paid') {
            throw new Error(`internal crash leaking ${secret} and db_password_999`);
          }
          firedHooks.push({ hookName, data });
        },
      },
    },
    dedupStore: new webhook.InMemoryDedupStore(),
    nowSeconds: () => now,
  });

  const handler = plugin.createWebhookMiddleware();
  const server = http.createServer((req, res) => {
    handler(req, res);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/api/paymos/webhook`;

  try {
    // 1. Valid signed delivery fires static:paymos.* FIRST, then action:paymos.*
    const ev1 = makeSignedEvent(secret, now, { event_id: 'evt_ok_1' });
    const r1 = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': ev1.sig,
      },
      body: ev1.raw,
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r1.headers.get('cache-control'), 'no-store');
    const b1 = await r1.json();
    assert.equal(b1.received, true);
    assert.equal(b1.duplicate, false);
    assert.deepEqual(
      firedHooks.map((h) => h.hookName),
      [
        'static:paymos.webhook',
        'static:paymos.invoice.paid',
        'action:paymos.webhook',
        'action:paymos.invoice.paid',
      ],
    );

    // 2. Duplicate event_id -> 200 duplicate:true and does NOT fire hooks again
    const rDup = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': ev1.sig,
      },
      body: ev1.raw,
    });
    assert.equal(rDup.status, 200);
    assert.equal((await rDup.json()).duplicate, true);
    assert.equal(firedHooks.length, 4);

    // 3. Multi-v1 signature rotation -> 200
    const evRot = makeSignedEvent(secret, now, { event_id: 'evt_rot_2' });
    const goodSigHex = evRot.sig.split('v1=')[1];
    const rotatedHeader = `t=${now},v1=${'0'.repeat(64)},v1=${goodSigHex}`;
    const rRot = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': rotatedHeader,
      },
      body: evRot.raw,
    });
    assert.equal(rRot.status, 200);

    // 4. Bad signature -> 401 RFC 9457 ProblemDetails
    const rBad = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': `t=${now},v1=${'a'.repeat(64)}`,
      },
      body: ev1.raw,
    });
    assert.equal(rBad.status, 401);
    assert.equal(rBad.headers.get('content-type'), 'application/problem+json; charset=utf-8');
    const bBad = await rBad.json();
    assert.equal(bBad.code, 'invalid_signature');
    assert.equal(Object.prototype.hasOwnProperty.call(bBad, 'error'), false);

    // 5. Expired timestamp -> 401 timestamp_out_of_range
    const evOld = makeSignedEvent(secret, now - 600, { event_id: 'evt_old_3' });
    const rOld = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': evOld.sig,
      },
      body: evOld.raw,
    });
    assert.equal(rOld.status, 401);
    assert.equal((await rOld.json()).code, 'timestamp_out_of_range');

    // 6. Oversized body (> 2048 bytes) -> 413 with Connection: close
    const bigRaw = JSON.stringify({
      event_id: 'evt_big_4',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: now,
      data: { padding: 'x'.repeat(3000) },
    });
    const rBig = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': webhook.computeWebhookSignatureHeader(bigRaw, secret, now),
      },
      body: bigRaw,
    });
    assert.equal(rBig.status, 413);
    assert.equal(rBig.headers.get('connection'), 'close');
    assert.equal((await rBig.json()).code, 'payload_too_large');

    // 7. Non-POST -> 405 Method Not Allowed with Allow: POST
    const rGet = await fetch(url, { method: 'GET' });
    assert.equal(rGet.status, 405);
    assert.equal(rGet.headers.get('allow'), 'POST');

    // 8. static:paymos.invoice.paid failure aborts before action:* hooks, releases dedup lock, returns 500 with ZERO leak
    const beforeFailCount = firedHooks.length;
    shouldFailStaticHook = true;
    const evFail = makeSignedEvent(secret, now, { event_id: 'evt_retryable_5' });
    const rFail = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': evFail.sig,
      },
      body: evFail.raw,
    });
    assert.equal(rFail.status, 500);
    const bFailText = await rFail.text();
    assert.ok(!bFailText.includes(secret));
    assert.ok(!bFailText.includes('db_password_999'));
    assert.ok(!bFailText.includes('internal crash'));
    assert.equal(JSON.parse(bFailText).code, 'webhook_processing_failed');
    // Only static:paymos.webhook ran before static:paymos.invoice.paid threw; action:* did NOT run
    assert.deepEqual(
      firedHooks.slice(beforeFailCount).map((h) => h.hookName),
      ['static:paymos.webhook'],
    );

    // Retry succeeds cleanly because dedup lock was released
    shouldFailStaticHook = false;
    const rRetry = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': evFail.sig,
      },
      body: evFail.raw,
    });
    assert.equal(rRetry.status, 200);
    assert.equal((await rRetry.json()).duplicate, false);

    // 9. Missing configured secret fails closed with 401
    secretStore.webhookSecret = '';
    const rNoSec = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': ev1.sig,
      },
      body: ev1.raw,
    });
    assert.equal(rNoSec.status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('MEDIUM-1 & MEDIUM-2: stream premature close, body timeout -> 408, and InMemoryDedupStore evicts done before in_flight', async () => {
  const secret = 'whsec_test_stream';
  const now = 1700000000;

  // 1. Premature close before req.complete -> 400 raw_body_unavailable
  const prematureStream = new EventEmitter();
  prematureStream.method = 'POST';
  prematureStream.headers = {};
  prematureStream.complete = false;
  const handler = webhook.createWebhookHandler({
    webhookSecret: secret,
    nowSeconds: () => now,
    bodyReadTimeoutMs: 50,
  });
  const resClose = createMockResponse();
  const pClose = handler(prematureStream, resClose);
  setImmediate(() => prematureStream.emit('close'));
  await pClose;
  assert.equal(resClose.state.statusCode, 400);
  assertProblemHeaders(resClose.state.headers);

  // 2. Slow stream exceeds bodyReadTimeoutMs -> 408 request_timeout + Connection: close
  const hangingStream = new EventEmitter();
  hangingStream.method = 'POST';
  hangingStream.headers = {};
  hangingStream.pause = () => {};
  const resTimeout = createMockResponse();
  const keepLoopAlive = setTimeout(() => {}, 5000);
  try {
    await handler(hangingStream, resTimeout);
  } finally {
    clearTimeout(keepLoopAlive);
  }
  assert.equal(resTimeout.state.statusCode, 408);
  assertProblemHeaders(resTimeout.state.headers);
  assert.equal(resTimeout.state.headers.connection, 'close');
  assert.equal(JSON.parse(resTimeout.state.body).code, 'request_timeout');

  // 3. InMemoryDedupStore evicts 'done' entries before active 'in_flight' locks
  const store = new webhook.InMemoryDedupStore({ maxEntries: 2 });
  assert.equal(store.tryAcquire('evt_inflight_keep'), 'acquired');
  assert.equal(store.tryAcquire('evt_done_evict'), 'acquired');
  store.markDone('evt_done_evict');
  // Adding a 3rd entry must evict evt_done_evict, preserving evt_inflight_keep
  assert.equal(store.tryAcquire('evt_new_3'), 'acquired');
  assert.equal(store.tryAcquire('evt_inflight_keep'), 'in_flight');
  assert.equal(store.size, 2);
});

test('CRITICAL-2, CRITICAL-4, HIGH-3, HIGH-5, MEDIUM-5: secret isolation in plugin:paymos:secrets, quiet=true, NodeBB 3.x delegated privileges, SSRF lockdown, and Express 4 rejection safety', async () => {
  plugin.resetRuntime();

  let metaSetArgs = null;
  let deletedLegacyFields = null;
  const metaStore = {
    baseUrl: 'https://api.paymos.io',
    apiKey: 'pk_test_demo1234',
    payoutApiKey: 'rk_test_payout99',
    projectId: 'prj_forum01',
    defaultCurrency: 'USD',
    webhookToleranceSeconds: 300,
    webhookMaxPayloadBytes: 1048576,
    allowUnknownWebhookEvents: false,
  };
  const dbStore = {
    [plugin.SECRETS_DB_KEY]: {
      apiSecret: 'sk_test_secret_alpha',
      payoutApiSecret: 'sk_test_payout_beta',
      webhookSecret: 'whsec_gamma_999',
    },
  };

  let delegatedCanSettings = false;
  let userHasPassword = true;
  let adminReloginDuration = 60;

  plugin.configureRuntime({
    meta: {
      config: {
        get adminReloginDuration() {
          return adminReloginDuration;
        },
      },
      settings: {
        get: async () => ({ ...metaStore }),
        set: async (hash, data, quiet) => {
          metaSetArgs = { hash, data: { ...data }, quiet };
          Object.assign(metaStore, data);
        },
      },
    },
    db: {
      getObject: async (key) => (dbStore[key] ? { ...dbStore[key] } : null),
      setObject: async (key, data) => {
        dbStore[key] = { ...data };
      },
      deleteObjectFields: async (key, fields) => {
        deletedLegacyFields = { key, fields };
      },
    },
    privileges: {
      admin: {
        can: async (priv, uid) => priv === 'admin:settings' && uid === 7 && delegatedCanSettings,
      },
    },
    user: {
      hasPassword: async () => userHasPassword,
    },
  });

  // 1. renderAdminPage never echoes raw secrets
  const renderRes = createMockResponse();
  await plugin.renderAdminPage({}, renderRes);
  const serializedView = JSON.stringify(renderRes.state.renderedData);
  assert.ok(!serializedView.includes('sk_test_secret_alpha'));
  assert.ok(!serializedView.includes('sk_test_payout_beta'));
  assert.ok(!serializedView.includes('whsec_gamma_999'));
  assert.equal(renderRes.state.renderedData.settings.hasApiSecret, true);
  assert.equal(renderRes.state.renderedData.settings.hasWebhookSecret, true);

  // 2. Template HTML never binds raw secret fields
  const tplPath = path.join(__dirname, '..', 'static', 'templates', 'admin', 'plugins', 'paymos.tpl');
  const tpl = fs.readFileSync(tplPath, 'utf8');
  assert.ok(!tpl.includes('{settings.apiSecret}'));
  assert.ok(!tpl.includes('{settings.payoutApiSecret}'));
  assert.ok(!tpl.includes('{settings.webhookSecret}'));

  // 3. saveSettings isolates secrets out of meta.settings, passes quiet=true, and strips legacy secret fields
  const saveResult = await plugin.saveSettings({
    defaultCurrency: 'EUR',
    apiSecret: 'sk_test_rotated_1',
    webhookSecret: '',
  });
  assert.equal(saveResult.ok, true);
  assert.equal(metaSetArgs.hash, 'paymos');
  assert.equal(metaSetArgs.quiet, true);
  assert.equal(Object.prototype.hasOwnProperty.call(metaSetArgs.data, 'apiSecret'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(metaSetArgs.data, 'payoutApiSecret'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(metaSetArgs.data, 'webhookSecret'), false);
  assert.deepEqual(deletedLegacyFields, {
    key: 'settings:paymos',
    fields: ['apiSecret', 'payoutApiSecret', 'webhookSecret'],
  });
  assert.equal(dbStore[plugin.SECRETS_DB_KEY].apiSecret, 'sk_test_rotated_1');
  assert.equal(dbStore[plugin.SECRETS_DB_KEY].webhookSecret, 'whsec_gamma_999');

  // 4. API routes: NodeBB 3.x delegated admin privilege + adminReloginDuration + RFC 9457 401/403
  const apiRouter = createMockRouter();
  await plugin.addRoutes({ router: apiRouter, middleware: {} });
  const getSettingsRoute = apiRouter.routes.find((r) => r.method === 'GET' && r.path === '/paymos/settings');
  const putSettingsRoute = apiRouter.routes.find((r) => r.method === 'PUT' && r.path === '/paymos/settings');

  // Guest -> 401 RFC 9457
  const resGuest = createMockResponse();
  await runHandlers(getSettingsRoute.handlers, { uid: 0 }, resGuest);
  assert.equal(resGuest.state.statusCode, 401);
  assertProblemHeaders(resGuest.state.headers);

  // Non-privileged user -> 403 RFC 9457
  delegatedCanSettings = false;
  const resDenied = createMockResponse();
  await runHandlers(getSettingsRoute.handlers, { uid: 7 }, resDenied);
  assert.equal(resDenied.state.statusCode, 403);
  assertProblemHeaders(resDenied.state.headers);

  // Delegated admin with expired ACP session -> 401 admin_relogin_required
  delegatedCanSettings = true;
  const resRelogin = createMockResponse();
  await runHandlers(
    getSettingsRoute.handlers,
    { uid: 7, session: { meta: { datetime: Date.now() - 120 * 60000 } } },
    resRelogin,
  );
  assert.equal(resRelogin.state.statusCode, 401);
  assertProblemHeaders(resRelogin.state.headers);
  assert.equal(JSON.parse(resRelogin.state.body).code, 'admin_relogin_required');

  // Delegated admin with fresh ACP session -> 200 masked, zero secret leak
  const resDelegatedOk = createMockResponse();
  await runHandlers(
    getSettingsRoute.handlers,
    { uid: 7, session: { meta: { datetime: Date.now() } } },
    resDelegatedOk,
  );
  assert.equal(resDelegatedOk.state.statusCode, 200);
  assert.ok(!resDelegatedOk.state.body.includes('sk_test_rotated_1'));
  assert.ok(!resDelegatedOk.state.body.includes('whsec_gamma_999'));

  // 5. HIGH-5: ACP PUT rejects loopback and non-canonical paymos.io origins
  for (const badOrigin of ['http://127.0.0.1:8080', 'https://localhost', 'https://app.paymos.io']) {
    const resBadUrl = createMockResponse();
    await runHandlers(
      putSettingsRoute.handlers,
      {
        uid: 1,
        isAdmin: true,
        body: { baseUrl: badOrigin },
      },
      resBadUrl,
    );
    assert.equal(resBadUrl.state.statusCode, 400);
    assertProblemHeaders(resBadUrl.state.headers);
    assert.equal(JSON.parse(resBadUrl.state.body).code, 'invalid_base_url');
  }

  // 6. MEDIUM-5: Corrupted DB settings clamped defensively on read
  metaStore.baseUrl = 'http://127.0.0.1:8080';
  metaStore.webhookToleranceSeconds = 9999999;
  metaStore.webhookMaxPayloadBytes = 50;
  metaStore.defaultCurrency = 'INVALID';
  metaStore.apiKey = 'bad key with spaces';
  const clamped = await plugin.getSettings();
  assert.equal(clamped.baseUrl, 'https://api.paymos.io');
  assert.equal(clamped.webhookToleranceSeconds, 300);
  assert.equal(clamped.webhookMaxPayloadBytes, 1048576);
  assert.equal(clamped.defaultCurrency, 'USD');
  assert.equal(clamped.apiKey, '');

  // 7. CRITICAL-4: Async DB failure caught cleanly -> RFC 9457 500 with zero leak; renderAdminPage forwards next(err)
  plugin.configureRuntime({
    meta: {
      settings: {
        get: async () => {
          throw new Error('redis_secret_connection_leak');
        },
      },
    },
  });
  const resErr500 = createMockResponse();
  await runHandlers(getSettingsRoute.handlers, { uid: 1, isAdmin: true }, resErr500);
  assert.equal(resErr500.state.statusCode, 500);
  assertProblemHeaders(resErr500.state.headers);
  assert.ok(!resErr500.state.body.includes('redis_secret_connection_leak'));
  assert.equal(JSON.parse(resErr500.state.body).code, 'internal_error');

  let forwardedErr = null;
  await plugin.renderAdminPage({}, createMockResponse(), (err) => {
    forwardedErr = err;
  });
  assert.ok(forwardedErr instanceof Error);
});

test('R10-A4-07: NodeBB webhook enforces apiKey / whsec_* prefix & strict boolean data.is_test parity before dedup and hooks', async () => {
  plugin.resetRuntime();
  const now = 1700000000;
  const firedHooks = [];
  const acquireCalls = [];

  const publicStore = {
    apiKey: 'pk_live_prod1234',
    webhookToleranceSeconds: 300,
    webhookMaxPayloadBytes: 1048576,
  };
  const secretStore = {
    webhookSecret: 'whsec_live_prod_secret',
  };

  const baseStore = new webhook.InMemoryDedupStore();
  const spyStore = {
    tryAcquire(eventId) {
      acquireCalls.push(eventId);
      return baseStore.tryAcquire(eventId);
    },
    markDone(eventId) {
      return baseStore.markDone(eventId);
    },
    release(eventId) {
      return baseStore.release(eventId);
    },
  };

  plugin.configureRuntime({
    meta: {
      settings: {
        get: async () => ({ ...publicStore }),
        set: async (_hash, next) => Object.assign(publicStore, next),
      },
    },
    db: {
      getObject: async (key) => (key === plugin.SECRETS_DB_KEY ? { ...secretStore } : null),
      setObject: async (key, obj) => {
        if (key === plugin.SECRETS_DB_KEY) Object.assign(secretStore, obj);
      },
      deleteObjectFields: async () => {},
    },
    plugins: {
      hooks: {
        fire: async (hookName, data) => {
          firedHooks.push({ hookName, data });
        },
      },
    },
    dedupStore: spyStore,
    nowSeconds: () => now,
  });

  // 1. saveSettings rejects conflicting apiKey vs whsec_* prefix
  const conflictSave = await plugin.saveSettings({
    apiKey: 'pk_live_prod1234',
    webhookSecret: 'whsec_test_wrong_env',
  });
  assert.equal(conflictSave.ok, false);
  assert.equal(conflictSave.code, 'environment_mismatch');

  const handler = plugin.createWebhookMiddleware();

  const sendPayload = async (secret, data, eventId) => {
    const raw = JSON.stringify({
      event_id: eventId,
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: now,
      data,
    });
    const sig = webhook.computeWebhookSignatureHeader(raw, secret, now);
    const req = {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': sig,
      },
      rawBody: Buffer.from(raw, 'utf8'),
    };
    const res = createMockResponse();
    await handler(req, res);
    return res;
  };

  // 2. Live config rejects sandbox (is_test: true), missing is_test, null, string, and numeric values BEFORE dedup/hooks
  const badDatas = [
    { invoice_id: 'inv_1', is_test: true },
    { invoice_id: 'inv_2' },
    { invoice_id: 'inv_3', is_test: null },
    { invoice_id: 'inv_4', is_test: 'false' },
    { invoice_id: 'inv_5', is_test: 'true' },
    { invoice_id: 'inv_6', is_test: 0 },
    { invoice_id: 'inv_7', is_test: 1 },
  ];
  for (let i = 0; i < badDatas.length; i += 1) {
    const res = await sendPayload('whsec_live_prod_secret', badDatas[i], `evt_bad_${i}`);
    assert.equal(res.state.statusCode, 403, `case ${i}`);
    assertProblemHeaders(res.state.headers);
    assert.equal(JSON.parse(res.state.body).code, 'environment_mismatch');
  }
  assert.equal(acquireCalls.length, 0);
  assert.equal(firedHooks.length, 0);

  // 3. Live config accepts strict boolean is_test: false
  const okLive = await sendPayload(
    'whsec_live_prod_secret',
    { invoice_id: 'inv_live_ok', is_test: false },
    'evt_live_ok',
  );
  assert.equal(okLive.state.statusCode, 200);
  assert.deepEqual(acquireCalls, ['evt_live_ok']);
  assert.equal(firedHooks.length, 4);

  // 4. Conflicting stored apiKey (pk_live_*) vs webhookSecret (whsec_test_*) fails closed 403 even with is_test: true or false
  secretStore.webhookSecret = 'whsec_test_conflicting';
  for (const flag of [true, false]) {
    const res = await sendPayload(
      'whsec_test_conflicting',
      { invoice_id: 'inv_conflict', is_test: flag },
      `evt_conflict_${flag}`,
    );
    assert.equal(res.state.statusCode, 403);
    assertProblemHeaders(res.state.headers);
    assert.equal(JSON.parse(res.state.body).code, 'environment_mismatch');
  }
  assert.deepEqual(acquireCalls, ['evt_live_ok']);

  // 5. Unprefixed whsec_* secret WITH pk_live_* apiKey still enforces is_test === false
  secretStore.webhookSecret = 'whsec_generic_unprefixed';
  const unprefixedSandboxRes = await sendPayload(
    'whsec_generic_unprefixed',
    { invoice_id: 'inv_unprefixed_sandbox', is_test: true },
    'evt_unprefixed_sandbox',
  );
  assert.equal(unprefixedSandboxRes.state.statusCode, 403);
  assert.equal(JSON.parse(unprefixedSandboxRes.state.body).code, 'environment_mismatch');

  const unprefixedLiveRes = await sendPayload(
    'whsec_generic_unprefixed',
    { invoice_id: 'inv_unprefixed_live', is_test: false },
    'evt_unprefixed_live',
  );
  assert.equal(unprefixedLiveRes.state.statusCode, 200);
  assert.deepEqual(acquireCalls, ['evt_live_ok', 'evt_unprefixed_live']);

  // 6. Unprefixed whsec_* secret WITHOUT apiKey stays backwards compatible when is_test is omitted
  publicStore.apiKey = '';
  const legacyRes = await sendPayload(
    'whsec_generic_unprefixed',
    { invoice_id: 'inv_legacy_ok' },
    'evt_legacy_ok',
  );
  assert.equal(legacyRes.state.statusCode, 200);
});
