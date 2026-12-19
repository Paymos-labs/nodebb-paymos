'use strict';

define('admin/plugins/paymos', ['alerts'], function (alerts) {
	const Admin = {};
	let isSaving = false;

	function updateSecretBadge(selector, isConfigured, mask) {
		const badge = document.querySelector(selector);
		if (!badge) {
			return;
		}
		if (isConfigured) {
			badge.className = 'badge bg-success';
			badge.textContent = 'Configured (' + (mask || '••••••••••••') + ')';
		} else {
			badge.className = 'badge bg-secondary';
			badge.textContent = 'Not configured';
		}
	}

	function collectPayload() {
		const getValue = (id) => {
			const el = document.getElementById(id);
			return el ? String(el.value || '').trim() : '';
		};
		const isChecked = (id) => {
			const el = document.getElementById(id);
			return Boolean(el && el.checked);
		};

		const payload = {
			baseUrl: getValue('paymos-base-url'),
			projectId: getValue('paymos-project-id'),
			defaultCurrency: getValue('paymos-default-currency'),
			apiKey: getValue('paymos-api-key'),
			payoutApiKey: getValue('paymos-payout-api-key'),
			webhookToleranceSeconds: Number.parseInt(getValue('paymos-webhook-tolerance'), 10),
			webhookMaxPayloadBytes: Number.parseInt(getValue('paymos-webhook-max-bytes'), 10),
			allowUnknownWebhookEvents: isChecked('paymos-allow-unknown-events'),
			clearApiSecret: isChecked('paymos-clear-api-secret'),
			clearPayoutApiSecret: isChecked('paymos-clear-payout-api-secret'),
			clearWebhookSecret: isChecked('paymos-clear-webhook-secret'),
		};

		const apiSecret = getValue('paymos-api-secret');
		if (apiSecret !== '') {
			payload.apiSecret = apiSecret;
		}
		const payoutApiSecret = getValue('paymos-payout-api-secret');
		if (payoutApiSecret !== '') {
			payload.payoutApiSecret = payoutApiSecret;
		}
		const webhookSecret = getValue('paymos-webhook-secret');
		if (webhookSecret !== '') {
			payload.webhookSecret = webhookSecret;
		}

		return payload;
	}

	function resetSecretInputs() {
		['paymos-api-secret', 'paymos-payout-api-secret', 'paymos-webhook-secret'].forEach((id) => {
			const el = document.getElementById(id);
			if (el) el.value = '';
		});
		['paymos-clear-api-secret', 'paymos-clear-payout-api-secret', 'paymos-clear-webhook-secret'].forEach((id) => {
			const el = document.getElementById(id);
			if (el) el.checked = false;
		});
	}

	function extractFailureMessage(body) {
		if (body && typeof body === 'object') {
			if (typeof body.detail === 'string' && body.detail.trim() !== '') {
				return body.detail;
			}
			if (body.status && typeof body.status.message === 'string' && body.status.message.trim() !== '') {
				return body.status.message;
			}
		}
		return 'Failed to save Paymos settings.';
	}

	async function saveSettings(saveButton) {
		if (isSaving) {
			return;
		}
		isSaving = true;
		if (saveButton) {
			saveButton.disabled = true;
		}

		try {
			const relativePath = (typeof config === 'object' && config && config.relative_path) || '';
			const csrfToken = (typeof config === 'object' && config && config.csrf_token) || '';
			const url = relativePath + '/api/v3/plugins/paymos/settings';

			let response;
			try {
				response = await fetch(url, {
					method: 'PUT',
					credentials: 'same-origin',
					headers: {
						'Content-Type': 'application/json; charset=utf-8',
						Accept: 'application/json, application/problem+json',
						'x-csrf-token': csrfToken,
					},
					body: JSON.stringify(collectPayload()),
				});
			} catch {
				alerts.error('Unable to reach NodeBB server while saving Paymos settings.');
				return;
			}

			let body = null;
			try {
				body = await response.json();
			} catch {
				body = null;
			}

			if (!response.ok) {
				alerts.error(extractFailureMessage(body));
				return;
			}

			if (body && typeof body === 'object') {
				updateSecretBadge('#paymos-api-secret-status', Boolean(body.hasApiSecret), body.apiSecretMask);
				updateSecretBadge('#paymos-payout-api-secret-status', Boolean(body.hasPayoutApiSecret), body.payoutApiSecretMask);
				updateSecretBadge('#paymos-webhook-secret-status', Boolean(body.hasWebhookSecret), body.webhookSecretMask);
			}
			resetSecretInputs();

			alerts.success('Paymos settings saved.');
		} finally {
			isSaving = false;
			if (saveButton) {
				saveButton.disabled = false;
			}
		}
	}

	Admin.init = function () {
		const saveButton = document.getElementById('save');
		if (saveButton) {
			saveButton.addEventListener('click', function (ev) {
				ev.preventDefault();
				saveSettings(saveButton);
			});
		}
	};

	return Admin;
});
