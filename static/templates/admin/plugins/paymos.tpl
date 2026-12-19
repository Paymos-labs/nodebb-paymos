<div class="acp-page-container">
	<!-- IMPORT admin/partials/settings/header.tpl -->

	<div class="row m-0">
		<div id="spy-container" class="col-12 col-md-8 px-0 mb-4" tabindex="0">
			<form role="form" id="paymos-settings-form" class="paymos-settings" autocomplete="off">
				<div class="mb-4">
					<h5 class="fw-bold tracking-tight settings-header">[[paymos:section-connection]]</h5>
					<p class="text-muted">
						Paymos uses a single canonical API origin (<code>{canonicalBaseUrl}</code>) for both Sandbox and Production.
						Environment selection is determined by your API key prefix (<code>pk_test_*</code> / <code>rk_test_*</code> for Sandbox,
						<code>pk_live_*</code> / <code>rk_live_*</code> for Production).
						Stored API secrets and webhook secrets are isolated in private write-only storage and are never echoed back to the browser.
					</p>

					<div class="mb-3">
						<label class="form-label" for="paymos-base-url">API Base URL</label>
						<input
							type="url"
							id="paymos-base-url"
							name="baseUrl"
							class="form-control"
							value="{settings.baseUrl}"
							placeholder="https://api.paymos.io"
						/>
						<div class="form-text">Default: <code>https://api.paymos.io</code> (shared for Sandbox and Production).</div>
					</div>

					<div class="mb-3">
						<label class="form-label" for="paymos-project-id">Project ID</label>
						<input
							type="text"
							id="paymos-project-id"
							name="projectId"
							class="form-control"
							value="{settings.projectId}"
							placeholder="prj_..."
						/>
					</div>

					<div class="mb-3">
						<label class="form-label" for="paymos-default-currency">Default Invoice Currency</label>
						<select id="paymos-default-currency" name="defaultCurrency" class="form-select">
							<optgroup label="ISO 4217 Fiat Currencies (45)">
								<!-- BEGIN supportedFiatCurrencies -->
								<option value="{../code}" <!-- IF ../selected -->selected<!-- ENDIF ../selected -->>{../code}</option>
								<!-- END supportedFiatCurrencies -->
							</optgroup>
							<optgroup label="Stablecoins (4)">
								<!-- BEGIN supportedStablecoins -->
								<option value="{../code}" <!-- IF ../selected -->selected<!-- ENDIF ../selected -->>{../code}</option>
								<!-- END supportedStablecoins -->
							</optgroup>
							<optgroup label="Gold-Backed Asset (1)">
								<!-- BEGIN supportedGoldAssets -->
								<option value="{../code}" <!-- IF ../selected -->selected<!-- ENDIF ../selected -->>{../code}</option>
								<!-- END supportedGoldAssets -->
							</optgroup>
						</select>
					</div>
				</div>

				<div class="mb-4">
					<h5 class="fw-bold tracking-tight settings-header">[[paymos:section-payment-credentials]]</h5>

					<div class="mb-3">
						<label class="form-label" for="paymos-api-key">Payment API Key</label>
						<input
							type="text"
							id="paymos-api-key"
							name="apiKey"
							class="form-control"
							value="{settings.apiKey}"
							placeholder="pk_test_... or pk_live_..."
						/>
					</div>

					<div class="mb-3">
						<label class="form-label d-flex align-items-center gap-2" for="paymos-api-secret">
							<span>Payment API Secret</span>
							<span id="paymos-api-secret-status" class="badge <!-- IF settings.hasApiSecret -->bg-success<!-- ELSE -->bg-secondary<!-- ENDIF settings.hasApiSecret -->">
								<!-- IF settings.hasApiSecret -->[[paymos:secret-configured]] ({settings.apiSecretMask})<!-- ELSE -->[[paymos:secret-not-configured]]<!-- ENDIF settings.hasApiSecret -->
							</span>
						</label>
						<input
							type="password"
							id="paymos-api-secret"
							name="apiSecret"
							class="form-control"
							value=""
							autocomplete="new-password"
							placeholder="Leave blank to keep saved secret"
						/>
						<div class="form-check mt-2">
							<input type="checkbox" class="form-check-input" id="paymos-clear-api-secret" name="clearApiSecret" />
							<label class="form-check-label" for="paymos-clear-api-secret">Clear saved Payment API secret</label>
						</div>
					</div>
				</div>

				<div class="mb-4">
					<h5 class="fw-bold tracking-tight settings-header">[[paymos:section-payout-credentials]]</h5>

					<div class="mb-3">
						<label class="form-label" for="paymos-payout-api-key">Payout API Key</label>
						<input
							type="text"
							id="paymos-payout-api-key"
							name="payoutApiKey"
							class="form-control"
							value="{settings.payoutApiKey}"
							placeholder="rk_test_... or rk_live_..."
						/>
					</div>

					<div class="mb-3">
						<label class="form-label d-flex align-items-center gap-2" for="paymos-payout-api-secret">
							<span>Payout API Secret</span>
							<span id="paymos-payout-api-secret-status" class="badge <!-- IF settings.hasPayoutApiSecret -->bg-success<!-- ELSE -->bg-secondary<!-- ENDIF settings.hasPayoutApiSecret -->">
								<!-- IF settings.hasPayoutApiSecret -->[[paymos:secret-configured]] ({settings.payoutApiSecretMask})<!-- ELSE -->[[paymos:secret-not-configured]]<!-- ENDIF settings.hasPayoutApiSecret -->
							</span>
						</label>
						<input
							type="password"
							id="paymos-payout-api-secret"
							name="payoutApiSecret"
							class="form-control"
							value=""
							autocomplete="new-password"
							placeholder="Leave blank to keep saved payout secret"
						/>
						<div class="form-check mt-2">
							<input type="checkbox" class="form-check-input" id="paymos-clear-payout-api-secret" name="clearPayoutApiSecret" />
							<label class="form-check-label" for="paymos-clear-payout-api-secret">Clear saved Payout API secret</label>
						</div>
					</div>
				</div>

				<div class="mb-4">
					<h5 class="fw-bold tracking-tight settings-header">[[paymos:section-webhooks]]</h5>
					<p class="text-muted">
						Configure your Paymos project webhook endpoint to point to
						<code>{relative_path}{settings.webhookPath}</code> (or Write API alias <code>{relative_path}{settings.apiWebhookPath}</code>).
						Deliveries are verified using constant-time HMAC-SHA256 on the <code>X-Webhook-Signature</code> header over exact raw request bytes
						and emit transactional <code>static:paymos.webhook</code> / <code>static:paymos.&lt;event_type&gt;</code> hooks followed by
						<code>action:paymos.webhook</code> / <code>action:paymos.&lt;event_type&gt;</code> observer hooks.
					</p>

					<div class="mb-3">
						<label class="form-label d-flex align-items-center gap-2" for="paymos-webhook-secret">
							<span>Webhook Signing Secret</span>
							<span id="paymos-webhook-secret-status" class="badge <!-- IF settings.hasWebhookSecret -->bg-success<!-- ELSE -->bg-secondary<!-- ENDIF settings.hasWebhookSecret -->">
								<!-- IF settings.hasWebhookSecret -->[[paymos:secret-configured]] ({settings.webhookSecretMask})<!-- ELSE -->[[paymos:secret-not-configured]]<!-- ENDIF settings.hasWebhookSecret -->
							</span>
						</label>
						<input
							type="password"
							id="paymos-webhook-secret"
							name="webhookSecret"
							class="form-control"
							value=""
							autocomplete="new-password"
							placeholder="Leave blank to keep saved webhook secret (whsec_...)"
						/>
						<div class="form-check mt-2">
							<input type="checkbox" class="form-check-input" id="paymos-clear-webhook-secret" name="clearWebhookSecret" />
							<label class="form-check-label" for="paymos-clear-webhook-secret">Clear saved Webhook signing secret</label>
						</div>
					</div>

					<div class="row g-3">
						<div class="col-md-6">
							<label class="form-label" for="paymos-webhook-tolerance">Replay Window Tolerance (seconds)</label>
							<input
								type="number"
								id="paymos-webhook-tolerance"
								name="webhookToleranceSeconds"
								class="form-control"
								min="0"
								max="86400"
								value="{settings.webhookToleranceSeconds}"
							/>
						</div>
						<div class="col-md-6">
							<label class="form-label" for="paymos-webhook-max-bytes">Max Webhook Body Size (bytes)</label>
							<input
								type="number"
								id="paymos-webhook-max-bytes"
								name="webhookMaxPayloadBytes"
								class="form-control"
								min="1024"
								max="10485760"
								value="{settings.webhookMaxPayloadBytes}"
							/>
						</div>
					</div>

					<div class="form-check form-switch mt-3">
						<input
							type="checkbox"
							class="form-check-input"
							id="paymos-allow-unknown-events"
							name="allowUnknownWebhookEvents"
							<!-- IF settings.allowUnknownWebhookEvents -->checked<!-- ENDIF settings.allowUnknownWebhookEvents -->
						/>
						<label class="form-check-label" for="paymos-allow-unknown-events">
							Accept forward-compatible future webhook event types beyond the 18 current canonical events
						</label>
					</div>
				</div>

				<div class="mb-4">
					<h5 class="fw-bold tracking-tight settings-header">[[paymos:section-docs]]</h5>
					<ul class="list-unstyled small mb-0">
						<li><a href="https://paymos.io/docs/overview" target="_blank" rel="noopener noreferrer">Paymos Developer Overview</a></li>
						<li><a href="https://paymos.io/docs/webhooks/verify" target="_blank" rel="noopener noreferrer">Webhook Signature Verification Guide</a></li>
						<li><a href="https://paymos.io/docs/supported-currencies" target="_blank" rel="noopener noreferrer">Supported Assets, Networks &amp; Currencies</a></li>
						<li><a href="https://paymos.io/docs/testing" target="_blank" rel="noopener noreferrer">Sandbox Testing Guide</a></li>
					</ul>
				</div>
			</form>
		</div>

		<!-- IMPORT admin/partials/settings/toc.tpl -->
	</div>
</div>
