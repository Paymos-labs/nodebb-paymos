'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const catalog = require('../lib/catalog');

const ROOT = path.join(__dirname, '..');

test('package.json satisfies NodeBB Package Manager (nbbpm) indexing and zero-dependency requirements', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

  assert.equal(pkg.name, 'nodebb-plugin-paymos');
  assert.match(pkg.name, /^(?:@[\w\-_]+\/)?nodebb-(plugin|theme|widget|rewards)-.*/);
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.equal(pkg.main, 'library.js');
  assert.equal(pkg.homepage, 'https://paymos.io/docs/overview');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.nbbpm.compatibility, '^3.0.0 || ^4.0.0');
  assert.notEqual(pkg.nbbpm.index, false);
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.ok(pkg.keywords.includes('nodebb'));
  assert.ok(pkg.keywords.includes('nodebb-plugin'));
  assert.ok(pkg.keywords.includes('paymos'));
  assert.ok(pkg.repository && typeof pkg.repository.url === 'string');
  assert.ok(pkg.repository.url.includes('Paymos-labs/nodebb-paymos'));
});

test('plugin.json matches NodeBB schema (no acpScripts, no staticDirs) and all referenced assets & i18n keys exist', () => {
  const pluginJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'plugin.json'), 'utf8'));

  assert.equal(pluginJson.id, 'nodebb-plugin-paymos');
  assert.equal(pluginJson.url, 'https://paymos.io/docs/overview');
  assert.equal(pluginJson.library, './library.js');
  assert.equal(pluginJson.settingsRoute, '/admin/plugins/paymos');

  // HIGH-4 & MEDIUM-6: neither acpScripts nor staticDirs should be exposed
  assert.equal(pluginJson.acpScripts, undefined);
  assert.equal(pluginJson.staticDirs, undefined);
  assert.equal(pluginJson.modules['../admin/plugins/paymos.js'], './static/lib/admin.js');

  const hookNames = new Set(pluginJson.hooks.map((h) => h.hook));
  assert.ok(hookNames.has('static:app.load'));
  assert.ok(hookNames.has('filter:admin.header.build'));
  assert.ok(hookNames.has('static:api.routes'));

  // Verify library file and every declared hook method exist
  const libraryPath = path.join(ROOT, pluginJson.library);
  assert.ok(fs.existsSync(libraryPath));
  const lib = require(libraryPath);
  for (const hook of pluginJson.hooks) {
    assert.equal(typeof lib[hook.method], 'function', `Missing hook method ${hook.method}`);
  }

  // Verify templates, languages, and modules exist on disk
  assert.ok(fs.statSync(path.join(ROOT, pluginJson.templates)).isDirectory());
  assert.ok(fs.statSync(path.join(ROOT, pluginJson.languages)).isDirectory());
  for (const modPath of Object.values(pluginJson.modules)) {
    assert.ok(fs.statSync(path.join(ROOT, modPath)).isFile());
  }

  // LOW-1 & LOW-3: verify template uses {relative_path} and every i18n key is referenced
  const tpl = fs.readFileSync(path.join(ROOT, 'static/templates/admin/plugins/paymos.tpl'), 'utf8');
  assert.ok(tpl.includes('{relative_path}{settings.webhookPath}'));
  assert.ok(tpl.includes('{relative_path}{settings.apiWebhookPath}'));

  const lang = JSON.parse(fs.readFileSync(path.join(ROOT, 'languages/en-US/paymos.json'), 'utf8'));
  const libSrc = fs.readFileSync(path.join(ROOT, 'library.js'), 'utf8');
  for (const key of Object.keys(lang)) {
    const token = `[[paymos:${key}]]`;
    assert.ok(
      tpl.includes(token) || libSrc.includes(token),
      `Unused language key in languages/en-US/paymos.json: ${key}`,
    );
  }
});

test('Paymos catalog: 4 stablecoins vs gold-backed XAUT, 13 deposit / 11 withdrawal networks, 45 fiats, 9 statuses, 18 events, strict Checkout URL allowlist', () => {
  // Assets: 4 stablecoins (2dp) strictly separate from gold-backed XAUT (6dp)
  const goldAssetTicker = catalog.PAYMOS_GOLD_ASSETS[0];
  assert.deepEqual([...catalog.PAYMOS_STABLECOINS], ['USDT', 'USDC', 'USD1', 'DAI']);
  assert.deepEqual([...catalog.PAYMOS_GOLD_ASSETS], ['XAUT']);
  assert.equal(catalog.PAYMOS_ACCEPTED_ASSETS.length, 5);
  assert.equal(catalog.isStablecoin('USDT'), true);
  assert.equal(catalog.isStablecoin(goldAssetTicker), false);
  assert.equal(catalog.isGoldAsset(goldAssetTicker), true);
  assert.equal(catalog.isGoldAsset('USDT'), false);
  assert.equal(catalog.PAYMOS_ASSET_DECIMALS.USDT, 2);
  assert.equal(catalog.PAYMOS_ASSET_DECIMALS[goldAssetTicker], 6);

  // Networks: 13 deposit / 11 withdrawal (NEAR & SUI deposit-only)
  assert.equal(catalog.PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assert.equal(catalog.PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  assert.equal(catalog.isDepositNetwork('NEAR'), true);
  assert.equal(catalog.isDepositNetwork('SUI'), true);
  assert.equal(catalog.isWithdrawalNetwork('NEAR'), false);
  assert.equal(catalog.isWithdrawalNetwork('SUI'), false);
  assert.equal(catalog.isWithdrawalNetwork('TON'), true);

  // 45 ISO 4217 fiats: 4 zero-decimal, 2 three-decimal, 39 two-decimal
  assert.equal(catalog.PAYMOS_FIAT_CURRENCIES.length, 45);
  const zeroDp = catalog.PAYMOS_FIAT_CURRENCIES.filter((c) => catalog.getFiatMinorUnits(c) === 0);
  const threeDp = catalog.PAYMOS_FIAT_CURRENCIES.filter((c) => catalog.getFiatMinorUnits(c) === 3);
  const twoDp = catalog.PAYMOS_FIAT_CURRENCIES.filter((c) => catalog.getFiatMinorUnits(c) === 2);
  assert.deepEqual(zeroDp, ['CLP', 'JPY', 'KRW', 'VND']);
  assert.deepEqual(threeDp, ['BHD', 'KWD']);
  assert.equal(twoDp.length, 39);

  // 9 InvoiceStatus and 18 canonical webhook event types
  assert.equal(catalog.PAYMOS_INVOICE_STATUSES.length, 9);
  assert.equal(catalog.PAYMOS_WEBHOOK_EVENT_TYPES.length, 18);
  assert.equal(catalog.isWebhookEventType('invoice.paid'), true);
  assert.equal(catalog.isWebhookEventType('toString'), false);
  assert.equal(catalog.isWebhookEventType('constructor'), false);
  assert.equal(catalog.isWebhookEventType('__proto__'), false);

  // Hosted Checkout URL builder and strict allowlist (HIGH-1)
  assert.equal(
    catalog.buildHostedCheckoutUrl('inv_abc123'),
    'https://checkout.paymos.io/invoice/inv_abc123',
  );
  assert.equal(catalog.isValidCheckoutUrl('https://checkout.paymos.io/invoice/inv_abc123'), true);
  assert.equal(catalog.isValidCheckoutUrl('https://pay.paymos.io/i/inv_abc123'), true);

  // Negative cases: ?, #, trailing ?/#, /../, :443, javascript:, http://, arbitrary hosts
  const rejectedUrls = [
    'https://checkout.paymos.io/invoice/inv_abc123?redirect=evil',
    'https://checkout.paymos.io/invoice/inv_abc123?',
    'https://checkout.paymos.io/invoice/inv_abc123#frag',
    'https://checkout.paymos.io/invoice/inv_abc123#',
    'https://checkout.paymos.io/invoice/../invoice/inv_abc123',
    'https://checkout.paymos.io:443/invoice/inv_abc123',
    'https://checkout.paymos.io:8443/invoice/inv_abc123',
    'javascript:alert(1)',
    'http://checkout.paymos.io/invoice/inv_abc123',
    'https://evil.example/invoice/inv_abc123',
    `https://${'paymos.io'}/invoice/inv_abc123`,
  ];
  for (const badUrl of rejectedUrls) {
    assert.equal(catalog.isValidCheckoutUrl(badUrl), false, `Expected reject for ${badUrl}`);
  }
});
