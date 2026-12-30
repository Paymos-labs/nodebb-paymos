'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { inspect } = require('node:util');

const contract = require('./fixtures/conformance-vectors.json');
const catalog = require('../lib/catalog');
const signer = require('../lib/signer');
const webhook = require('../lib/webhook');
const problem = require('../lib/problem');
const { PaymosClient, isValidBaseUrl } = require('../lib/client');

function getByPath(obj, segments) {
  let current = obj;
  for (const segment of segments) {
    assert.ok(current !== null && typeof current === 'object', `Missing segment "${segment}"`);
    current = current[segment];
  }
  return current;
}

function mockResponse(status, bodyObj, headersObj = {}) {
  const text = typeof bodyObj === 'string' ? bodyObj : JSON.stringify(bodyObj);
  return new Response(text, {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      ...headersObj,
    },
  });
}

test('Conformance Vector 1/20: post_signing (POST with JSON body)', () => {
  const v = contract.vectors.post_signing;
  assert.equal(signer.sha256BodyHash(v.body), v.body_sha256);

  const signed = signer.signRequestHeaders({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
  });

  assert.equal(signed.signature, v.signature);
  assert.equal(signed.Authorization, v.authorization);
  assert.equal(signed['X-Request-Timestamp'], v.timestamp);
});

test('Conformance Vector 2/20: post_empty_body_signing (POST with empty body -> empty body_hash)', () => {
  const v = contract.vectors.post_empty_body_signing;
  assert.equal(signer.sha256BodyHash(v.body), '');
  assert.equal(signer.sha256BodyHash(new Uint8Array(0)), '');

  const signed = signer.signRequestHeaders({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
  });

  assert.equal(signed.signature, v.signature);
  assert.equal(signed.Authorization, v.authorization);
  assert.ok(signed.stringToSign.endsWith('\n'));
});

test('Conformance Vector 3/20: get_query_signing (GET with RFC 3986 sorted query + repeated keys)', () => {
  const v = contract.vectors.get_query_signing;
  const canonicalQuery = signer.buildCanonicalQuery({
    status: ['paid_over', 'paid'],
    project_id: 'prj/a',
    limit: 50,
  });
  assert.equal(canonicalQuery, v.query);

  const signed = signer.signRequestHeaders({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: canonicalQuery,
    body: v.body,
  });

  assert.equal(signed.signature, v.signature);
  assert.equal(signed.Authorization, `HMAC-SHA256 ${v.api_key}:${v.signature}`);
});

test('Conformance Vector 4/20: webhook multi-v1 signature rotation verification', () => {
  const v = contract.vectors.webhook;
  assert.equal(
    webhook.verifyWebhookSignature(v.raw_body, v.header, v.secret, {
      toleranceSeconds: v.tolerance_seconds,
      nowSeconds: v.now,
    }),
    true,
  );

  const event = webhook.constructWebhookEvent(v.raw_body, v.header, v.secret, {
    toleranceSeconds: v.tolerance_seconds,
    nowSeconds: v.now,
  });
  assert.equal(event.event_id, 'evt_123');
  assert.equal(event.event_type, 'invoice.paid');
  assert.equal(event.version, 1);
  assert.equal(event.data.invoice_id, 'inv_123');
});

test('Conformance Vectors 5-20/20: all 16 TON webhook vectors verify and decode expected fields', () => {
  const ton = contract.vectors.ton_webhooks;
  assert.equal(ton.vectors.length, 16);

  for (const vec of ton.vectors) {
    assert.equal(
      webhook.verifyWebhookSignature(vec.raw_body, vec.header, ton.secret, {
        toleranceSeconds: 300,
        nowSeconds: ton.now,
      }),
      true,
      `TON vector "${vec.name}" signature should verify`,
    );

    const parsed = webhook.constructWebhookEvent(vec.raw_body, vec.header, ton.secret, {
      toleranceSeconds: 300,
      nowSeconds: ton.now,
    });
    assert.equal(parsed.event_id, vec.event_id);
    assert.equal(parsed.event_type, vec.event_type);
    assert.equal(parsed.version, vec.version);

    for (const assertion of vec.expect) {
      assert.deepEqual(
        getByPath(parsed.data, assertion.path),
        assertion.value,
        `TON vector "${vec.name}" mismatch at ${assertion.path.join('.')}`,
      );
    }
  }
});

test('Signer & webhook strict parsing hardening: path/query validation, lowercase hex, 32-sig cap, event_id & event_type bounds', () => {
  // Signer path/query/control-char validation
  assert.throws(
    () =>
      signer.signRequestHeaders({
        apiKey: 'pk_test_key',
        apiSecret: 'sk_test_secret',
        timestamp: 1700000000,
        method: 'GET',
        path: 'v1/invoices',
      }),
    /must start with "\/"/,
  );
  assert.throws(
    () =>
      signer.signRequestHeaders({
        apiKey: 'pk_test_key',
        apiSecret: 'sk_test_secret',
        timestamp: 1700000000,
        method: 'GET',
        path: '/v1/invoices',
        query: 'limit=10',
      }),
    /must be empty or start with "\?"/,
  );
  assert.throws(
    () =>
      signer.signRequestHeaders({
        apiKey: 'pk_test_key',
        apiSecret: 'sk_test_secret',
        timestamp: 1700000000,
        method: 'GET',
        path: '/v1/invoices\nPOST',
      }),
    /control characters/,
  );

  // Uppercase hex rejected (strict lowercase 64-hex)
  const v = contract.vectors.webhook;
  const upperHeader = `t=${v.timestamp},v1=${v.signature.toUpperCase()}`;
  assert.equal(webhook.parseWebhookSignatureHeader(upperHeader), null);
  assert.equal(
    webhook.verifyWebhookSignature(v.raw_body, upperHeader, v.secret, {
      toleranceSeconds: 300,
      nowSeconds: v.now,
    }),
    false,
  );

  // Cap at 32 v1= entries per header
  const thirtyTwo = `t=${v.timestamp},${Array(31).fill(`v1=${'0'.repeat(64)}`).join(',')},v1=${v.signature}`;
  assert.equal(webhook.parseWebhookSignatureHeader(thirtyTwo).signatures.length, 32);
  const thirtyThree = `t=${v.timestamp},${Array(32).fill(`v1=${'0'.repeat(64)}`).join(',')},v1=${v.signature}`;
  assert.equal(webhook.parseWebhookSignatureHeader(thirtyThree), null);

  // event_id > 256 chars rejected
  assert.throws(
    () =>
      webhook.parseWebhookPayload(
        JSON.stringify({
          event_id: 'e'.repeat(257),
          event_type: 'invoice.paid',
          version: 1,
          occurred_at: 1700000000,
          data: {},
        }),
      ),
    /event_id/,
  );

  // Malformed event_type rejected even when allowUnknownEventTypes: true
  for (const badType of ['Invoice.Paid', 'no_dot', 'a.b.c.d.e.f.g', 'bad\n.event', 'a..b']) {
    assert.throws(
      () =>
        webhook.parseWebhookPayload(
          JSON.stringify({
            event_id: 'evt_1',
            event_type: badType,
            version: 1,
            occurred_at: 1700000000,
            data: {},
          }),
          { allowUnknownEventTypes: true },
        ),
      /event_type/,
    );
  }
  const futureEvent = webhook.parseWebhookPayload(
    JSON.stringify({
      event_id: 'evt_future_1',
      event_type: 'invoice.dispute_opened',
      version: 1,
      occurred_at: 1700000000,
      data: {},
    }),
    { allowUnknownEventTypes: true },
  );
  assert.equal(futureEvent.event_type, 'invoice.dispute_opened');
});

test('ProblemDetails contract: parses flat and multi error envelopes and maps status categories', () => {
  const flatRaw = JSON.stringify(contract.vectors.problem_details.flat);
  const flatParsed = problem.parseProblemDetails(flatRaw);
  assert.equal(flatParsed.status, 409);
  assert.equal(flatParsed.code, 'conflict');
  assert.equal(flatParsed.field, 'client_request_id');

  const multiRaw = JSON.stringify(contract.vectors.problem_details.multi);
  const multiParsed = problem.parseProblemDetails(multiRaw);
  assert.equal(multiParsed.status, 400);
  assert.equal(multiParsed.code, 'validation_failed');
  assert.equal(multiParsed.errors.length, 1);
  assert.equal(multiParsed.errors[0].field, 'address');

  for (const [statusStr, expectedCategory] of Object.entries(contract.errors)) {
    assert.equal(problem.getStatusCategory(Number(statusStr)), expectedCategory);
  }
});

test('PaymosClient wire contracts: invoices, products, cancel reasons (invoice & withdrawal), flat list, simulation stages, time, balances', async () => {
  const calls = [];
  const client = new PaymosClient({
    apiKey: 'pk_test_key',
    apiSecret: 'sk_test_secret',
    clock: () => 1700000000 * 1000,
    sleep: async () => {},
    fetch: async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers, body: init.body });

      if (url === 'https://api.paymos.io/v1/time') {
        return mockResponse(200, { server_time: 1700000000 });
      }
      if (url === 'https://api.paymos.io/v1/invoices' && init.method === 'POST') {
        const parsed = JSON.parse(init.body);
        if (parsed.external_order_id === 'order-product-single') {
          return mockResponse(201, contract.vectors.invoices.create_single_product.response);
        }
        if (parsed.external_order_id === 'order-null-products-1') {
          return mockResponse(201, contract.vectors.invoices.null_products.response);
        }
        return mockResponse(201, contract.vectors.invoices.legacy_without_products.response);
      }
      if (url.startsWith('https://api.paymos.io/v1/invoices?')) {
        return mockResponse(200, {
          items: [
            {
              invoice_id: 'inv_1',
              project_id: 'prj_1',
              external_order_id: 'ord-1',
              status: 'paid',
              is_final: true,
              is_test: true,
              amount: '10.00',
              currency: 'USD',
              created_at: 1700000000,
            },
          ],
          next_cursor: null,
        });
      }
      if (url === 'https://api.paymos.io/v1/invoices/inv_1/cancel') {
        return mockResponse(200, { invoice_id: 'inv_1', status: 'cancelled', is_final: true });
      }
      if (url === 'https://api.paymos.io/v1/withdrawals/wdr_1/cancel') {
        return mockResponse(200, { withdrawal_id: 'wdr_1', status: 'cancelled', is_final: true });
      }
      if (url === 'https://api.paymos.io/v1/sandbox/invoices/inv_1/simulate-payment') {
        return mockResponse(200, { invoice_id: 'inv_1', status: 'expired' });
      }
      if (url === 'https://api.paymos.io/v1/balances') {
        return mockResponse(200, [{ currency: 'USDT', available: '125.50' }]);
      }
      return mockResponse(404, { status: 404, title: 'Not Found', code: 'not_found' });
    },
  });

  // 1. GET /v1/time (unauthenticated)
  const timeRes = await client.system.time();
  assert.equal(timeRes.server_time, 1700000000);
  assert.equal(calls[0].headers.Authorization, undefined);

  // 2. POST /v1/invoices with products (omits network for fiat USD)
  const created = await client.invoices.create({
    ...contract.vectors.invoices.create_single_product.body,
    network: 'TRC20',
  });
  assert.equal(created.invoice_id, 'inv_prod_1');
  const sentCreate = JSON.parse(calls[1].body);
  assert.equal(sentCreate.network, undefined);
  assert.equal(sentCreate.products.length, 1);

  // Product quantity > Int32 max and non-string description rejected
  await assert.rejects(
    () =>
      client.invoices.create({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USD',
        external_order_id: 'ord-bad-qty',
        products: [{ title: 'Item', quantity: 2147483648, unit_amount: '1.00' }],
      }),
    /2147483647/,
  );
  await assert.rejects(
    () =>
      client.invoices.create({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USD',
        external_order_id: 'ord-bad-desc',
        products: [{ title: 'Item', quantity: 1, unit_amount: '1.00', description: 12345 }],
      }),
    /description must be a string or null/,
  );

  // 3. POST /v1/invoices with explicit products: null preserved
  const nullProdRes = await client.invoices.create(contract.vectors.invoices.null_products.body);
  assert.equal(nullProdRes.invoice_id, 'inv_null_1');
  assert.equal(JSON.parse(calls[2].body).products, null);

  // 4. GET /v1/invoices flat list item & canonical query
  const listRes = await client.invoices.list({
    project_id: 'prj/a',
    status: ['paid_over', 'paid'],
    limit: 50,
  });
  assert.equal(listRes.items[0].external_order_id, 'ord-1');
  assert.equal(
    calls[3].headers.Authorization,
    `HMAC-SHA256 pk_test_key:${contract.vectors.get_query_signing.signature}`,
  );

  // 5. POST /v1/invoices/{id}/cancel requires JSON {"reason": "..."} (1..500 chars)
  await assert.rejects(() => client.invoices.cancel('inv_1', ''), /Cancellation reason is required/);
  await assert.rejects(
    () => client.invoices.cancel('inv_1', 'x'.repeat(501)),
    /Cancellation reason is required/,
  );
  const cancelled = await client.invoices.cancel('inv_1', 'Customer requested cancellation');
  assert.equal(cancelled.status, 'cancelled');
  assert.deepEqual(JSON.parse(calls[4].body), { reason: 'Customer requested cancellation' });

  // 6. POST /v1/withdrawals/{id}/cancel requires JSON {"reason": "..."} (HIGH-2)
  await assert.rejects(() => client.withdrawals.cancel('wdr_1'), /Cancellation reason is required/);
  await assert.rejects(() => client.withdrawals.cancel('wdr_1', ''), /Cancellation reason is required/);
  const cancelledWdr = await client.withdrawals.cancel('wdr_1', 'Duplicate payout request');
  assert.equal(cancelledWdr.status, 'cancelled');
  assert.deepEqual(JSON.parse(calls[5].body), { reason: 'Duplicate payout request' });

  // 7. Sandbox simulation supports all 10 live stages (MEDIUM-4)
  assert.equal(catalog.PAYMOS_SIMULATE_INVOICE_STAGES.length, 10);
  for (const stage of ['expire', 'underpaid_late', 'other_token', 'other_network', 'closed_invoice']) {
    const sim = await client.invoices.simulatePayment('inv_1', stage);
    assert.equal(sim.invoice_id, 'inv_1');
  }

  // 8. GET /v1/balances
  const balances = await client.balances.get();
  assert.equal(balances[0].currency, 'USDT');

  // 9. Client inspect never leaks apiSecret
  assert.ok(!inspect(client).includes('sk_test_secret'));
});

test('PaymosClient enforces refund forbidden fields, withdrawal deposit-only block, mid-body retry/redaction, per-call maxRetries, and pagination seed', async () => {
  let getAttempts = 0;
  let bodyFailAttempts = 0;
  let post500Attempts = 0;
  let post429Attempts = 0;

  const client = new PaymosClient({
    apiKey: 'pk_test_key',
    apiSecret: 'sk_test_secret',
    clock: () => 1700000000 * 1000,
    sleep: async () => {},
    fetch: async (url, init) => {
      if (url === 'https://api.paymos.io/v1/invoices/inv_retry' && init.method === 'GET') {
        getAttempts += 1;
        if (getAttempts < 2) {
          return mockResponse(503, { status: 503, code: 'unavailable', detail: 'Try again' });
        }
        return mockResponse(200, { invoice_id: 'inv_retry', status: 'paid' });
      }
      if (url === 'https://api.paymos.io/v1/invoices/inv_stream_fail' && init.method === 'GET') {
        bodyFailAttempts += 1;
        if (bodyFailAttempts === 1) {
          return {
            status: 200,
            headers: new Headers(),
            body: {
              getReader() {
                return {
                  read: async () => {
                    throw new Error('socket reset carrying sk_test_secret');
                  },
                  cancel: async () => {},
                  releaseLock() {},
                };
              },
            },
          };
        }
        return mockResponse(200, { invoice_id: 'inv_stream_fail', status: 'paid' });
      }
      if (url === 'https://api.paymos.io/v1/invoices/inv_stream_always_fail' && init.method === 'GET') {
        return {
          status: 200,
          headers: new Headers(),
          body: {
            getReader() {
              return {
                read: async () => {
                  throw new Error('fatal body leak sk_test_secret');
                },
                cancel: async () => {},
                releaseLock() {},
              };
            },
          },
        };
      }
      if (url === 'https://api.paymos.io/v1/invoices' && init.method === 'POST') {
        const body = JSON.parse(init.body);
        if (body.external_order_id === 'ord-500') {
          post500Attempts += 1;
          return mockResponse(500, { status: 500, code: 'server_error', detail: 'Internal' });
        }
        if (body.external_order_id === 'ord-429') {
          post429Attempts += 1;
          if (post429Attempts === 1) {
            return mockResponse(
              429,
              { status: 429, code: 'rate_limited', detail: 'Slow down' },
              { 'retry-after': '0' },
            );
          }
          return mockResponse(201, { invoice_id: 'inv_429_ok' });
        }
      }
      if (url.startsWith('https://api.paymos.io/v1/refunds')) {
        return mockResponse(200, { items: [], next_cursor: 'cur_seed' });
      }
      return mockResponse(404, { status: 404, code: 'not_found' });
    },
  });

  // Per-call invalid maxRetries rejected (MEDIUM-4)
  await assert.rejects(
    () => client.request({ method: 'GET', path: '/v1/time', maxRetries: 99, authenticated: false }),
    /maxRetries/,
  );
  await assert.rejects(
    () => client.request({ method: 'GET', path: '/v1/time', maxRetries: -1, authenticated: false }),
    /maxRetries/,
  );

  // Refund forbidden fields rejected before network
  for (const field of contract.vectors.refunds.create.rejected_fields) {
    await assert.rejects(
      () =>
        client.refunds.create({
          invoice_id: 'inv_1',
          mode: 'full',
          external_order_id: 'ref-1',
          [field]: 'forbidden',
        }),
      /does not accept/,
    );
  }

  // Deposit-only networks NEAR & SUI rejected on withdrawal creation
  for (const net of ['NEAR', 'SUI']) {
    await assert.rejects(
      () =>
        client.withdrawals.create({
          destination_address: 'addr_1',
          network: net,
          currency: 'USDT',
          amount: '10.00',
          external_order_id: 'wdr-1',
        }),
      /deposit-only/,
    );
  }

  // GET retries on 503
  const retriedGet = await client.invoices.get('inv_retry');
  assert.equal(retriedGet.invoice_id, 'inv_retry');
  assert.equal(getAttempts, 2);

  // Mid-body read failure retries safe GET (HIGH-6)
  const recoveredBody = await client.invoices.get('inv_stream_fail');
  assert.equal(recoveredBody.invoice_id, 'inv_stream_fail');
  assert.equal(bodyFailAttempts, 2);

  // Terminal mid-body failure wraps in redacted PaymosError (HIGH-6)
  await assert.rejects(
    () => client.invoices.get('inv_stream_always_fail'),
    (err) =>
      err instanceof problem.PaymosError &&
      err.code === 'transport_error' &&
      !err.message.includes('sk_test_secret') &&
      err.message.includes('[REDACTED]'),
  );

  // POST does NOT retry on 500
  await assert.rejects(
    () =>
      client.invoices.create({
        project_id: 'prj_1',
        amount: '10.00',
        currency: 'USD',
        external_order_id: 'ord-500',
      }),
    (err) => err instanceof problem.PaymosApiError && err.status === 500,
  );
  assert.equal(post500Attempts, 1);

  // POST DOES retry on 429
  const ok429 = await client.invoices.create({
    project_id: 'prj_1',
    amount: '10.00',
    currency: 'USD',
    external_order_id: 'ord-429',
  });
  assert.equal(ok429.invoice_id, 'inv_429_ok');
  assert.equal(post429Attempts, 2);

  // Pagination pre-seeds initial cursor and rejects returning the seed cursor on page 1 (LOW-4)
  await assert.rejects(async () => {
    for await (const _page of client.paginate((p) => client.refunds.list(p), { cursor: 'cur_seed' })) {
      // loop guard must trigger immediately when page 1 echoes cur_seed
    }
  }, /repeated pagination cursor/);
});

test('isValidBaseUrl enforces strict HTTPS public origins, rejects loopback by default, and restricts paymos.io to api.paymos.io (HIGH-5)', () => {
  assert.equal(isValidBaseUrl('https://api.paymos.io'), true);
  // Loopback rejected by default, allowed ONLY with opt-in allowLoopback: true
  assert.equal(isValidBaseUrl('http://127.0.0.1:8080'), false);
  assert.equal(isValidBaseUrl('http://localhost:3000'), false);
  assert.equal(isValidBaseUrl('https://localhost'), false);
  assert.equal(isValidBaseUrl('http://127.0.0.1:8080', { allowLoopback: true }), true);
  assert.equal(isValidBaseUrl('http://localhost:3000', { allowLoopback: true }), true);
  // Any paymos.io host other than exact api.paymos.io is rejected
  assert.equal(isValidBaseUrl('https://paymos.io'), false);
  assert.equal(isValidBaseUrl('https://app.paymos.io'), false);
  assert.equal(isValidBaseUrl('https://checkout.paymos.io'), false);
  // Plain HTTP, paths, private/metadata IPs, userinfo rejected
  assert.equal(isValidBaseUrl('http://api.paymos.io'), false);
  assert.equal(isValidBaseUrl('https://api.paymos.io/v1'), false);
  assert.equal(isValidBaseUrl('https://169.254.169.254'), false);
  assert.equal(isValidBaseUrl('https://10.0.0.1'), false);
  assert.equal(isValidBaseUrl('https://user:pass@api.paymos.io'), false);
});

test('R10-A4-10: encodePathSegment and PaymosClient reject "." and ".." dot-segments while preserving encodePathSegment("a/b") === "a%2Fb"', async () => {
  assert.equal(signer.encodePathSegment('a/b'), 'a%2Fb');
  assert.equal(signer.encodePathSegment('inv_123'), 'inv_123');

  for (const badSegment of ['', '   ', '.', '..', 'inv 1', 'inv\n1', 'inv\r\n1']) {
    assert.throws(
      () => signer.encodePathSegment(badSegment),
      TypeError,
      `Expected encodePathSegment to reject ${JSON.stringify(badSegment)}`,
    );
  }

  for (const badPath of ['/v1/invoices/.', '/v1/invoices/..', '/v1/invoices/../balances']) {
    assert.throws(
      () =>
        signer.signRequestHeaders({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          timestamp: 1700000000,
          method: 'GET',
          path: badPath,
        }),
      /dot-segments/,
    );
  }

  let fetchCalls = 0;
  const client = new PaymosClient({
    apiKey: 'pk_test_key',
    apiSecret: 'sk_test_secret',
    fetch: async () => {
      fetchCalls += 1;
      return mockResponse(200, {});
    },
  });

  for (const dotId of ['.', '..', ' . ', ' .. ', 'inv 1', 'inv\n1']) {
    await assert.rejects(() => client.invoices.get(dotId), problem.PaymosConfigurationError);
    await assert.rejects(
      () => client.invoices.cancel(dotId, 'valid reason'),
      problem.PaymosConfigurationError,
    );
    await assert.rejects(
      () => client.invoices.confirmPayment(dotId, { currency: 'USDT', network: 'TRC20' }),
      problem.PaymosConfigurationError,
    );
    await assert.rejects(
      () => client.invoices.simulatePayment(dotId, 'paid'),
      problem.PaymosConfigurationError,
    );
    await assert.rejects(() => client.paymentChannels.get(dotId), problem.PaymosConfigurationError);
    await assert.rejects(() => client.paymentChannels.block(dotId), problem.PaymosConfigurationError);
    await assert.rejects(() => client.paymentChannels.unblock(dotId), problem.PaymosConfigurationError);
    await assert.rejects(
      () =>
        client.paymentChannels.simulateDeposit(dotId, {
          amount: '10.00',
          currency: 'USDT',
          network: 'TRC20',
        }),
      problem.PaymosConfigurationError,
    );
    await assert.rejects(
      () => client.paymentChannelDeposits.get(dotId),
      problem.PaymosConfigurationError,
    );
    await assert.rejects(() => client.refunds.get(dotId), problem.PaymosConfigurationError);
    await assert.rejects(
      () => client.refunds.simulate(dotId, 'completed'),
      problem.PaymosConfigurationError,
    );
    await assert.rejects(() => client.withdrawals.get(dotId), problem.PaymosConfigurationError);
    await assert.rejects(
      () => client.withdrawals.cancel(dotId, 'valid reason'),
      problem.PaymosConfigurationError,
    );
    await assert.rejects(
      () => client.withdrawals.simulateCompletion(dotId),
      problem.PaymosConfigurationError,
    );
  }

  await assert.rejects(
    () => client.request({ method: 'GET', path: '/v1/invoices/../balances' }),
    problem.PaymosConfigurationError,
  );
  assert.equal(fetchCalls, 0);
});
