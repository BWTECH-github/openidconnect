<?php
/**
 * Modified by BW-Tech GmbH for owncloud.online (PHP 8.4).
 *
 * Modified by BW-Tech GmbH on 2026-09-17.
 * Changes:
 *   - save button uses the card building block of the redesign core
 *     (oco-btn-primary); a plain button.primary inside a form became the white
 *     secondary pill there. "primary" stays for older cores.
 *   - configuration source is shown as readable, translated text (set by the
 *     script), not as the internal value "empty"/"system"/"appconfig"
 *   - the login button text field shows the text used when it stays empty
 *
 * @license GPL-2.0
 */
?>
<div class="section" id="openidconnect-admin">
	<h2><?php p($l->t('OpenID Connect')); ?></h2>
	<?php if ($_['cacheMissing']): ?>
	<p class="warning" id="openidconnect-cache-missing"><?php p($l->t('OpenID Connect needs a distributed memory cache (memcache.distributed in config.php). Until it is set up, sign-in via OpenID Connect stays off.')); ?></p>
	<?php endif; ?>
	<p class="openidconnect-config-source">
		<?php p($l->t('Configuration source')); ?>:
		<strong id="openidconnect-config-source">-</strong>
	</p>
	<p class="openidconnect-required-note">
		<?php /* Der Stern wird gemeinsam mit den Sternen an den Feldnamen ausgeblendet,
		     damit die Zeichenerklärung nicht ins Leere zeigt. Der erklärende Satz
		     bleibt vorlesbar. */ ?>
		<span class="openidconnect-required-marker" aria-hidden="true">*</span>
		<?php p($l->t('Required fields. The configuration is saved as app configuration and overrides config.php.')); ?>
	</p>

	<form id="openidconnect-admin-form" novalidate>
		<fieldset>
			<legend><?php p($l->t('Identity Provider')); ?></legend>
			<?php /* Der Stern hinter dem Feldnamen ist nur die sichtbare Wiederholung des
			     Pflichtfeld-Zustands. Programmatisch tragen ihn die required-Attribute,
			     deshalb bleibt das Zeichen per aria-hidden aus dem Barrierefreiheitsbaum:
			     sonst hängt an jedem Feldnamen ein vorgelesenes "Stern". */ ?>
			<p>
				<label for="openidconnect-provider-url"><?php p($l->t('Provider URL')); ?> <span class="openidconnect-required-marker" aria-hidden="true">*</span></label>
				<input type="url" id="openidconnect-provider-url" name="provider-url" required="required" placeholder="https://idp.example.com" />
			</p>
			<p>
				<label for="openidconnect-client-id"><?php p($l->t('Client ID')); ?> <span class="openidconnect-required-marker" aria-hidden="true">*</span></label>
				<input type="text" id="openidconnect-client-id" name="client-id" required="required" autocomplete="off" />
			</p>
			<p>
				<label for="openidconnect-client-secret"><?php p($l->t('Client secret')); ?> <span class="openidconnect-required-marker" aria-hidden="true">*</span></label>
				<input type="password" id="openidconnect-client-secret" name="client-secret" autocomplete="new-password" aria-describedby="openidconnect-secret-hint" />
				<span class="openidconnect-hint" id="openidconnect-secret-hint"><?php p($l->t('Leave empty to keep the saved secret.')); ?></span>
			</p>
			<p>
				<label for="openidconnect-scopes"><?php p($l->t('Scopes')); ?></label>
				<textarea id="openidconnect-scopes" name="scopes" rows="3"></textarea>
			</p>
			<p>
				<label for="openidconnect-login-button-name"><?php p($l->t('Login button text')); ?></label>
				<?php /* Leer bleibt leer: dann nennt die Anmeldeseite den Anbieter "OpenID Connect". */ ?>
				<input type="text" id="openidconnect-login-button-name" name="loginButtonName" placeholder="OpenID Connect" />
			</p>
		</fieldset>

		<fieldset>
			<legend><?php p($l->t('User mapping')); ?></legend>
			<p>
				<label for="openidconnect-mode"><?php p($l->t('Lookup mode')); ?></label>
				<select id="openidconnect-mode" name="mode">
					<option value="userid"><?php p($l->t('User ID')); ?></option>
					<option value="email"><?php p($l->t('Email')); ?></option>
				</select>
			</p>
			<p>
				<label for="openidconnect-search-attribute"><?php p($l->t('Search claim')); ?></label>
				<input type="text" id="openidconnect-search-attribute" name="search-attribute" placeholder="email" />
			</p>
			<p>
				<label for="openidconnect-allowed-user-backends"><?php p($l->t('Allowed user backends')); ?></label>
				<textarea id="openidconnect-allowed-user-backends" name="allowed-user-backends" rows="3"></textarea>
			</p>
		</fieldset>

		<fieldset>
			<legend><?php p($l->t('Login and logout')); ?></legend>
			<p class="checkbox-row">
				<input type="checkbox" id="openidconnect-auto-redirect" name="autoRedirectOnLoginPage" value="1" />
				<label for="openidconnect-auto-redirect"><?php p($l->t('Redirect login page automatically')); ?></label>
			</p>
			<p>
				<label for="openidconnect-redirect-url"><?php p($l->t('Redirect URL override')); ?></label>
				<input type="url" id="openidconnect-redirect-url" name="redirect-url" />
			</p>
			<p>
				<label for="openidconnect-post-logout-redirect-uri"><?php p($l->t('Post logout redirect URI')); ?></label>
				<input type="url" id="openidconnect-post-logout-redirect-uri" name="post_logout_redirect_uri" />
			</p>
		</fieldset>

		<fieldset>
			<legend><?php p($l->t('Auto provisioning')); ?></legend>
			<p class="checkbox-row">
				<input type="checkbox" id="openidconnect-auto-provision-enabled" name="auto-provision-enabled" value="1" />
				<label for="openidconnect-auto-provision-enabled"><?php p($l->t('Create missing users on first login')); ?></label>
			</p>
			<p>
				<label for="openidconnect-auto-provision-groups"><?php p($l->t('Groups')); ?></label>
				<textarea id="openidconnect-auto-provision-groups" name="auto-provision-groups" rows="3"></textarea>
			</p>
			<p>
				<label for="openidconnect-auto-provision-email-claim"><?php p($l->t('Email claim')); ?></label>
				<input type="text" id="openidconnect-auto-provision-email-claim" name="auto-provision-email-claim" placeholder="email" />
			</p>
			<p>
				<label for="openidconnect-auto-provision-display-name-claim"><?php p($l->t('Display name claim')); ?></label>
				<input type="text" id="openidconnect-auto-provision-display-name-claim" name="auto-provision-display-name-claim" placeholder="name" />
			</p>
			<p>
				<label for="openidconnect-auto-provision-picture-claim"><?php p($l->t('Picture claim')); ?></label>
				<input type="text" id="openidconnect-auto-provision-picture-claim" name="auto-provision-picture-claim" placeholder="picture" />
			</p>
			<p>
				<label for="openidconnect-auto-provision-provisioning-claim"><?php p($l->t('Provisioning claim')); ?></label>
				<input type="text" id="openidconnect-auto-provision-provisioning-claim" name="auto-provision-provisioning-claim" />
			</p>
			<p>
				<label for="openidconnect-auto-provision-provisioning-attribute"><?php p($l->t('Provisioning attribute')); ?></label>
				<input type="text" id="openidconnect-auto-provision-provisioning-attribute" name="auto-provision-provisioning-attribute" />
			</p>
			<p class="checkbox-row">
				<input type="checkbox" id="openidconnect-auto-provision-update-enabled" name="auto-provision-update-enabled" value="1" />
				<label for="openidconnect-auto-provision-update-enabled"><?php p($l->t('Update email and display name on login')); ?></label>
			</p>
		</fieldset>

		<fieldset>
			<legend><?php p($l->t('Groups from the provider')); ?></legend>
			<p class="openidconnect-hint" id="openidconnect-group-sync-hint"><?php p($l->t('On every web login the listed groups follow the values of the claim: with a matching value the account joins the group, without it the account leaves it. Desktop and mobile clients and token renewals adjust the groups as well when their token carries the claim. Other groups stay as they are. Use values only administrators of the provider can assign, e.g. app roles of Microsoft Entra ID (claim "roles") - never group names that users can choose themselves.')); ?></p>
			<p>
				<label for="openidconnect-group-sync-claim"><?php p($l->t('Claim with roles or groups')); ?></label>
				<input type="text" id="openidconnect-group-sync-claim" name="group-sync-claim" placeholder="roles" aria-describedby="openidconnect-group-sync-hint" />
			</p>
			<p>
				<label for="openidconnect-group-sync-map"><?php p($l->t('Mapping (one per line: value = group)')); ?></label>
				<textarea id="openidconnect-group-sync-map" name="group-sync-map" rows="4" placeholder="Lehrkraft = Lehrkräfte"></textarea>
			</p>
		</fieldset>

		<fieldset>
			<legend><?php p($l->t('Tokens and user info')); ?></legend>
			<p>
				<label for="openidconnect-token-introspection-client-id"><?php p($l->t('Introspection client ID')); ?></label>
				<input type="text" id="openidconnect-token-introspection-client-id" name="token-introspection-endpoint-client-id" autocomplete="off" />
			</p>
			<p>
				<label for="openidconnect-token-introspection-client-secret"><?php p($l->t('Introspection client secret')); ?></label>
				<input type="password" id="openidconnect-token-introspection-client-secret" name="token-introspection-endpoint-client-secret" autocomplete="new-password" aria-describedby="openidconnect-secret-hint" />
			</p>
			<p>
				<label for="openidconnect-exchange-token-mode-before-introspection"><?php p($l->t('Token exchange mode')); ?></label>
				<select id="openidconnect-exchange-token-mode-before-introspection" name="exchange-token-mode-before-introspection">
					<option value=""><?php p($l->t('No token exchange')); ?></option>
					<option value="access-token"><?php p($l->t('Access token')); ?></option>
					<option value="refresh-token"><?php p($l->t('Refresh token')); ?></option>
				</select>
			</p>
			<p class="checkbox-row">
				<input type="checkbox" id="openidconnect-use-access-token-payload-for-user-info" name="use-access-token-payload-for-user-info" value="1" />
				<label for="openidconnect-use-access-token-payload-for-user-info"><?php p($l->t('Use access token payload for user info')); ?></label>
			</p>
			<p class="checkbox-row">
				<input type="checkbox" id="openidconnect-use-access-token-introspection-for-user-info" name="use-access-token-introspection-for-user-info" value="1" />
				<label for="openidconnect-use-access-token-introspection-for-user-info"><?php p($l->t('Use token introspection for user info')); ?></label>
			</p>
		</fieldset>

		<fieldset>
			<legend><?php p($l->t('Advanced')); ?></legend>
			<p class="checkbox-row">
				<input type="checkbox" id="openidconnect-jwt-self-signed-jwk-header-supported" name="jwt-self-signed-jwk-header-supported" value="1" />
				<label for="openidconnect-jwt-self-signed-jwk-header-supported"><?php p($l->t('Allow self-signed JWK headers')); ?></label>
			</p>
			<p>
				<label for="openidconnect-ocis-routing-policy-claim"><?php p($l->t('Routing policy claim')); ?></label>
				<input type="text" id="openidconnect-ocis-routing-policy-claim" name="ocis-routing-policy-claim" />
			</p>
			<p>
				<label for="openidconnect-ocis-routing-policy-cookie"><?php p($l->t('Routing policy cookie')); ?></label>
				<input type="text" id="openidconnect-ocis-routing-policy-cookie" name="ocis-routing-policy-cookie" />
			</p>
			<p>
				<label for="openidconnect-ocis-routing-policy-cookie-directives"><?php p($l->t('Routing policy cookie directives')); ?></label>
				<input type="text" id="openidconnect-ocis-routing-policy-cookie-directives" name="ocis-routing-policy-cookie-directives" />
			</p>
			<p>
				<label for="openidconnect-provider-params"><?php p($l->t('Provider params JSON')); ?></label>
				<textarea id="openidconnect-provider-params" name="provider-params" rows="7"></textarea>
			</p>
			<p>
				<label for="openidconnect-auth-params"><?php p($l->t('Auth params JSON')); ?></label>
				<textarea id="openidconnect-auth-params" name="auth-params" rows="7"></textarea>
			</p>
		</fieldset>

		<p class="openidconnect-actions">
			<button type="button" class="button" id="openidconnect-reset-appconfig"><?php p($l->t('Use system config')); ?></button>
			<button type="submit" class="button primary oco-btn-primary" id="openidconnect-save"><?php p($l->t('Save')); ?></button>
			<span id="openidconnect-message" class="msg" role="status" aria-live="polite"></span>
		</p>

		<fieldset>
			<legend id="openidconnect-raw-config-legend"><?php p($l->t('Generated app configuration')); ?></legend>
			<?php /* Das Feld hat keine eigene sichtbare Beschriftung. Statt neuen Text zu
			     erfinden, benennt es die bereits vorhandene Legende über aria-labelledby;
			     eine Legende allein beschriftet ein Formularfeld nicht. */ ?>
			<textarea id="openidconnect-raw-config" aria-labelledby="openidconnect-raw-config-legend" readonly="readonly" rows="14"></textarea>
		</fieldset>
	</form>
</div>
