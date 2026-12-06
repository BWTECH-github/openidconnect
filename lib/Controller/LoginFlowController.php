<?php
/**
 * @author Thomas Müller <thomas.mueller@tmit.eu>
 * @author Miroslav Bauer <Miroslav.Bauer@cesnet.cz>
 *
 * @copyright Copyright (c) 2022, ownCloud GmbH
 * Modified by BW-Tech GmbH for owncloud.online (PHP 8.4).
 * @license GPL-2.0
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */
namespace OCA\OpenIdConnect\Controller;

use Jumbojett\OpenIDConnectClientException;
use OC\HintException;
use OC\User\LoginException;
use OC\User\Session;
use OCA\OpenIdConnect\Client;
use OCA\OpenIdConnect\Logger;
use OCA\OpenIdConnect\OpenIdConnectAuthModule;
use OCA\OpenIdConnect\ProviderRequestException;
use OCA\OpenIdConnect\Service\AccountLoginException;
use OCA\OpenIdConnect\Service\AutoProvisioningService;
use OCA\OpenIdConnect\Service\GroupSyncService;
use OCA\OpenIdConnect\Service\OutboundUrlGuard;
use OCA\OpenIdConnect\Service\UserLookupService;
use OCA\OpenIdConnect\SessionVerifier;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\JSONResponse;
use OCP\AppFramework\Http\RedirectResponse;
use OCP\AppFramework\Http\Response;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\ICacheFactory;
use OCP\ILogger;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;
use OCP\Util;

class LoginFlowController extends Controller {
	private readonly Session $userSession;
	private readonly Logger $logger;

	public function __construct(
		string $appName,
		IRequest $request,
		private readonly UserLookupService $userLookup,
		IUserSession $userSession,
		private readonly ISession $session,
		ILogger $logger,
		private readonly Client $client,
		private readonly ICacheFactory $memCacheFactory,
		private readonly AutoProvisioningService $autoProvisioningService,
		private readonly ?GroupSyncService $groupSync = null,
	) {
		parent::__construct($appName, $request);
		if (!$userSession instanceof Session) {
			throw new \Exception('We rely on internal implementation!');
		}

		$this->userSession = $userSession;
		$this->logger = new Logger($logger);
	}

	/**
	 * @NoCSRFRequired
	 * @NoAdminRequired
	 * @PublicPage
	 * @CORS
	 */
	public function config(): JSONResponse {
		$openid = $this->getOpenIdConnectClient();
		if (!$openid) {
			return new JSONResponse([]);
		}
		try {
			$wellKnownData = $openid->getWellKnownConfig();
		} catch (OpenIDConnectClientException $ex) {
			// Aufrufer sind die Clients über /.well-known/openid-configuration: Sie
			// werten nur HTTP 200 aus und fallen sonst auf ihre Vorgaben zurück. 503
			// sagt, dass es am Anbieter liegt; nichts Internes in die Antwort.
			if (!$ex instanceof ProviderRequestException) {
				// ProviderRequestException hat Client::fetchURL() schon protokolliert
				$this->logger->warning('OpenID Connect discovery document not available: ' . $ex->getMessage());
			}
			return new JSONResponse([
				'error' => 'temporarily_unavailable',
				'error_description' => 'The OpenID Connect provider is not available.',
			], Http::STATUS_SERVICE_UNAVAILABLE);
		}
		return new JSONResponse(self::discoveryFields($wellKnownData));
	}

	/**
	 * Nur die Felder eines OpenID-Discovery-Dokuments (RFC 8414, OpenID
	 * Connect Discovery 1.0, Session-/Logout-Erweiterungen) gehen an die
	 * Clients. Früher kam jede JSON-Antwort der eingetragenen Adresse
	 * unverändert zurück (Audit 05.12.2026).
	 */
	public static function discoveryFields(object $dokument): array {
		$erlaubt = [
			'issuer', 'authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri',
			'registration_endpoint', 'scopes_supported', 'response_types_supported', 'response_modes_supported',
			'grant_types_supported', 'acr_values_supported', 'subject_types_supported',
			'id_token_signing_alg_values_supported', 'id_token_encryption_alg_values_supported',
			'id_token_encryption_enc_values_supported', 'userinfo_signing_alg_values_supported',
			'request_object_signing_alg_values_supported', 'token_endpoint_auth_methods_supported',
			'token_endpoint_auth_signing_alg_values_supported', 'display_values_supported', 'claim_types_supported',
			'claims_supported', 'service_documentation', 'claims_locales_supported', 'ui_locales_supported',
			'claims_parameter_supported', 'request_parameter_supported', 'request_uri_parameter_supported',
			'require_request_uri_registration', 'op_policy_uri', 'op_tos_uri', 'end_session_endpoint',
			'check_session_iframe', 'frontchannel_logout_supported', 'frontchannel_logout_session_supported',
			'backchannel_logout_supported', 'backchannel_logout_session_supported', 'revocation_endpoint',
			'revocation_endpoint_auth_methods_supported', 'introspection_endpoint',
			'introspection_endpoint_auth_methods_supported', 'code_challenge_methods_supported',
			'device_authorization_endpoint', 'pushed_authorization_request_endpoint',
			'require_pushed_authorization_requests', 'mtls_endpoint_aliases', 'tls_client_certificate_bound_access_tokens',
			// der Desktop-Client begrenzt damit den Parameter prompt
			'prompt_values_supported', 'authorization_response_iss_parameter_supported',
			'userinfo_encryption_alg_values_supported', 'userinfo_encryption_enc_values_supported',
			'request_object_encryption_alg_values_supported', 'request_object_encryption_enc_values_supported',
			'introspection_endpoint_auth_signing_alg_values_supported', 'revocation_endpoint_auth_signing_alg_values_supported',
			'dpop_signing_alg_values_supported', 'backchannel_authentication_endpoint',
			'backchannel_token_delivery_modes_supported', 'backchannel_authentication_request_signing_alg_values_supported',
			'backchannel_user_code_parameter_supported', 'authorization_details_types_supported',
			'signed_metadata',
		];
		return \array_intersect_key((array)$dokument, \array_flip($erlaubt));
	}

	/**
	 * Routing-Cookie nur mit unbedenklichem Namen und bekannten Zusätzen: Name
	 * und Zusätze waren freie Formularfelder, ein Kunden-Admin konnte damit
	 * Cookies wie oc_sessionPassphrase oder das Sitzungs-Cookie (oc<Instanz-ID>)
	 * setzen, im SaaS auch für die gemeinsame Domain (Audit 05.12.2026). Die
	 * Vorgabe (owncloud-selector, path=/;) gilt wie bisher; domain nur bei
	 * selbst betriebenen Installationen ($domainErlaubt).
	 */
	public static function routingCookie(string $name, string $wert, string $zusaetze, bool $domainErlaubt = false): ?string {
		if (!\preg_match('/^[A-Za-z0-9_-]{1,64}$/', $name)
			|| \preg_match('/^oc_/i', $name) || \preg_match('/^oc[a-z0-9]+$/i', $name)) {
			return null;
		}
		$erlaubt = [];
		foreach (\explode(';', $zusaetze) as $teil) {
			$teil = \trim($teil);
			if ($teil === '') {
				continue;
			}
			[$schluessel, $inhalt] = \array_pad(\explode('=', $teil, 2), 2, null);
			$schluessel = \strtolower(\trim((string)$schluessel));
			$inhalt = $inhalt === null ? null : \trim($inhalt);
			if ($schluessel === 'path' && $inhalt !== null && \preg_match('#^/[A-Za-z0-9/._~-]*$#', $inhalt)) {
				$erlaubt[] = 'path=' . $inhalt;
			} elseif ($schluessel === 'max-age' && $inhalt !== null && \preg_match('/^-?\d{1,10}$/', $inhalt)) {
				$erlaubt[] = 'max-age=' . $inhalt;
			} elseif ($schluessel === 'samesite' && $inhalt !== null && \in_array(\strtolower($inhalt), ['lax', 'strict', 'none'], true)) {
				$erlaubt[] = 'samesite=' . \strtolower($inhalt);
			} elseif (($schluessel === 'secure' || $schluessel === 'httponly') && $inhalt === null) {
				$erlaubt[] = $schluessel;
			} elseif ($schluessel === 'expires' && $inhalt !== null && \preg_match('/^[A-Za-z0-9 ,:-]{1,64}$/', $inhalt)) {
				$erlaubt[] = 'expires=' . $inhalt;
			} elseif ($schluessel === 'domain' && $domainErlaubt && $inhalt !== null && \preg_match('/^\.?[A-Za-z0-9.-]{1,253}$/', $inhalt)) {
				$erlaubt[] = 'domain=' . $inhalt;
			}
		}
		// Nur Zeichen kodieren, die in einem Cookie-Wert nicht stehen dürfen
		// (RFC 6265 cookie-octet); übliche Werte bleiben wie bisher.
		$wert = (string)\preg_replace_callback(
			'/[^\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]/',
			static fn (array $zeichen): string => \rawurlencode($zeichen[0]),
			$wert
		);
		return $name . '=' . $wert . ';' . ($erlaubt !== [] ? \implode(';', $erlaubt) . ';' : '');
	}

	/**
	 * @NoCSRFRequired
	 * @NoAdminRequired
	 * @PublicPage
	 * @UseSession
	 *
	 * @throws HintException
	 * @throws LoginException
	 */
	public function login(): Response {
		$this->logger->debug('Entering LoginFlowController::login');
		$openid = $this->getOpenIdConnectClient();
		if (!$openid) {
			throw new HintException('Configuration issue in openidconnect app');
		}
		try {
			$this->logger->debug('Before openid->authenticate');
			// Ein neuer Anmeldevorgang (noch keine Antwort des Anbieters)
			// beginnt ohne das Ziel eines früheren, abgebrochenen.
			if ($this->request->getParam('code') === null && $this->request->getParam('error') === null) {
				$openid->clearRedirectUrl();
			}
			$openid->storeRedirectUrl($this->request->getParam('redirect_url'));
			$openid->authenticate();
		} catch (OpenIDConnectClientException $ex) {
			return $this->signInFailed($openid, $ex);
		}
		// Never log raw tokens — a debug log otherwise becomes a store of live
		// bearer/refresh credentials. Log only their presence.
		$debugInfo = \json_encode([
			'has_access_token' => (string)$openid->getAccessToken() !== '',
			'has_refresh_token' => (string)$openid->getRefreshToken() !== '',
			'has_id_token' => (string)$openid->getIdToken() !== '',
		], JSON_PRETTY_PRINT);
		$this->logger->debug('LoginFlowController::login : token presence: ' . $debugInfo);

		try {
			$userInfo = $openid->getUserInfo();
		} catch (OpenIDConnectClientException $ex) {
			return $this->signInFailed($openid, $ex);
		}
		// Log only the claim names, not their (personally identifiable) values.
		$this->logger->debug('User info claims: ' . \json_encode($userInfo ? \array_keys((array)$userInfo) : []));
		if (!$userInfo) {
			throw new LoginException('No user information available.');
		}
		try {
			$user = $this->userLookup->lookupUser($userInfo);
		} catch (LoginException $ex) {
			// Modified by BW-Tech GmbH on 2026-09-17: the core printed the raw
			// English exception text on a page without a way back ("User with
			// x is not known."). Now a translated page with a link to the login
			// form. The exception text carries the identity (e-mail, user id) -
			// like the claim values above it stays out of the log; the log gets
			// the cause and configuration names instead.
			$ursache = $ex instanceof AccountLoginException ? $ex->logText() : 'no usable account for the identity';
			$this->logger->warning('OpenID::login: ' . $ursache);
			$openid->clearRedirectUrl();
			return $this->loginFailedResponse($openid);
		}

		if ($this->autoProvisioningService->autoUpdateEnabled()) {
			$this->autoProvisioningService->updateAccountInfo($user, $userInfo);
		}

		// Modified by BW-Tech GmbH on 2026-12-04: groups from a provider claim
		// (e.g. Entra app roles) before the session starts. Without a working
		// sync there is no login - a revoked role must not keep its access.
		if ($this->groupSync !== null && $this->groupSync->enabled()) {
			try {
				$this->groupSync->sync($user, $openid->getIdTokenPayload(), $userInfo);
			} catch (\Throwable $ex) {
				$this->logger->error('OpenID::login: group sync failed: ' . \get_class($ex));
				$openid->clearRedirectUrl();
				return $this->loginFailedResponse($openid);
			}
		}

		// Modified by BW-Tech GmbH on 2026-12-06: new session id for the
		// authenticated session (as the password login does). The anonymous
		// session of the flow could otherwise be fixed in advance by a third party.
		$this->session->regenerateId(true);

		// trigger login process
		if ($this->userSession->createSessionToken($this->request, $user->getUID(), $user->getUID())
			&& $this->userSession->loginUser($user, null, OpenIdConnectAuthModule::class)) {
			$this->session->set('oca.openid-connect.id-token', $openid->getIdToken());
			$this->session->set('oca.openid-connect.access-token', $openid->getAccessToken());
			$this->session->set('oca.openid-connect.refresh-token', $openid->getRefreshToken());

			/* @phan-suppress-next-line PhanTypeExpectedObjectPropAccess */
			if (isset($openid->getIdTokenPayload()->sid)) {
				/* @phan-suppress-next-line PhanTypeExpectedObjectPropAccess */
				$sid = $openid->getIdTokenPayload()->sid;
				$this->session->set('oca.openid-connect.session-id', $sid);
				// Marke mit Zeitstempel und Laufzeit; SessionVerifier verlängert sie,
				// solange die Sitzung genutzt wird (bis 3.1.0 dauerhaft im Memcache)
				$this->memCacheFactory
					->create('oca.openid-connect.sessions')
					->set($sid, \time(), SessionVerifier::sidTtl());
			} else {
				$this->logger->debug('Id token holds no sid');
			}
			$response = new RedirectResponse($this->getDefaultUrl());
			$openIdConfig = $openid->getOpenIdConfig();
			$cookieName = $openIdConfig['ocis-routing-policy-cookie'] ?? 'owncloud-selector';
			$cookieDirectives = $openIdConfig['ocis-routing-policy-cookie-directives'] ?? 'path=/;';
			// openidconnect 2.1.x bis 2.2.x lasen den Schlüssel mit Tippfehler
			// ("poclicy", upstream #289 erst in 2.3.0 behoben). Eine übernommene
			// Konfiguration, die ihn so gesetzt hat, gilt weiter; die richtige
			// Schreibweise hat Vorrang.
			$attribute = $openIdConfig['ocis-routing-policy-claim']
				?? $openIdConfig['ocis-routing-poclicy-claim']
				?? 'ocis.routing.policy';
			if (\property_exists($userInfo, $attribute) && \is_scalar($userInfo->$attribute)) {
				$cookie = self::routingCookie((string)$cookieName, (string)$userInfo->$attribute, (string)$cookieDirectives, !OutboundUrlGuard::saasBuild(\OC::$server->getConfig()));
				if ($cookie !== null) {
					$response->addHeader('Set-Cookie', $cookie);
				} else {
					$this->logger->warning('OpenID::login: routing cookie not set, its name is not allowed');
				}
			}
			return $response;
		}
		$this->logger->error("Unable to login {$user->getUID()}");
		return new RedirectResponse('/');
	}

	/**
	 * @NoCSRFRequired
	 * @NoAdminRequired
	 * @PublicPage
	 * @UseSession
	 */
	public function logout(?string $iss = null, ?string $sid = null): Response {
		// fail fast if not configured
		$openIdConfig = $this->client->getOpenIdConfig();
		if ($openIdConfig === null) {
			$this->logger->warning('OpenID::logout: OpenID is not properly configured');
			return new Response();
		}
		// Front-channel logout is only legitimate when the IdP supplies iss + sid.
		// A bare cookie-only request (e.g. a CSRF <img src=".../logout">) carries
		// neither, and must NEVER terminate the user's active session. Validate the
		// parameters BEFORE touching the session — the original order logged the user
		// out first and validated afterwards, so any third-party page could force a
		// logout.
		if ($iss === null || $sid === null) {
			$this->logger->warning("OpenID::logout: missing parameters: iss={$iss} and sid={$sid}");
			return new Response();
		}
		if (isset($openIdConfig['provider-url'])) {
			if (!Util::isSameDomain($openIdConfig['provider-url'], $iss)) {
				$this->logger->warning("OpenID::logout: iss {$iss} !== provider-url {$openIdConfig['provider-url']}");
				return new Response();
			}
		}

		// Only terminate the active session when the sid actually matches the one
		// stored for this session at login. Without this an attacker who knows the
		// (public) issuer URL could still force a logout with an arbitrary sid.
		if ($this->userSession->isLoggedIn()) {
			$sessionSid = $this->session->get('oca.openid-connect.session-id');
			if ($sessionSid !== null && \hash_equals((string)$sessionSid, (string)$sid)) {
				$user = $this->userSession->getUser() ? $this->userSession->getUser()->getUID() : '-unknown-user-';
				$this->logger->debug("OpenID::logout: sid match -> performing logout for $user");
				$this->userSession->logout();
			} else {
				$this->logger->warning('OpenID::logout: sid does not match the active session; not terminating it');
			}
		}

		$this->memCacheFactory
			->create('oca.openid-connect.sessions')
			->remove($sid);

		$this->logger->warning("OpenID::logout: session terminated: iss={$iss} and sid={$sid}");

		$resp = new Response();
		$resp->setHeaders([
			'Cache-Control' => 'no-cache, no-store',
			'Pragma' => 'no-cache',
		]);
		return $resp;
	}

	/**
	 * Die Fehlerseite für einen gescheiterten Anmeldeschritt beim Anbieter,
	 * Status 503. Früher eine HintException des Kerns: englischer Text ohne
	 * Rückweg, bei Bibliotheksfehlern roh "Error in OpenIdConnect:" samt
	 * Ausnahmetext. Jetzt dieselbe übersetzte Seite wie bei fehlendem Konto,
	 * mit Rückweg zur Anmeldung.
	 */
	private function signInFailed(Client $openid, OpenIDConnectClientException $ex): TemplateResponse {
		// Bei ProviderRequestException hat Client::fetchURL() die Ursache samt
		// Adresse schon protokolliert; die Seite nennt nichts davon.
		if (!$ex instanceof ProviderRequestException) {
			$this->logger->logException($ex);
		}
		return $this->loginFailedResponse($openid, 'provider', Http::STATUS_SERVICE_UNAVAILABLE);
	}

	/**
	 * Ziel nach der Anmeldung: die vor der Anmeldung angeforderte Seite, sonst
	 * die Startseite.
	 *
	 * Modified by BW-Tech GmbH on 2026-09-17: the requested page is evaluated
	 * here. The redesign core (owncloud.online 11.1) no longer reads
	 * $_REQUEST['redirect_url'] in OC_Util::getDefaultPageUrl() - only the
	 * core login controller does. Setting it and asking for the default page
	 * therefore sent every OpenID Connect login to the start page, including
	 * logins that began on an OAuth2 authorization of a desktop or mobile
	 * client. Same rule as the core login: absolute URL on this server, targets
	 * containing '@' are dropped (?redirect_url=:user@evil.example). Targets
	 * with control characters are dropped as well: a decoded line break made
	 * PHP refuse the Location header, and the user stood on an empty page.
	 * The stored target is used once.
	 */
	protected function getDefaultUrl(): string {
		$openid = $this->getOpenIdConnectClient();
		$redirectUrl = $openid ? $openid->readRedirectUrl() : null;
		if ($openid) {
			$openid->clearRedirectUrl();
		}
		if (\is_string($redirectUrl) && $redirectUrl !== '') {
			$location = \OC::$server->getURLGenerator()->getAbsoluteURL(\urldecode($redirectUrl));
			if (\strpos($location, '@') === false && !\preg_match('/[\x00-\x1f\x7f]/', $location)) {
				return $location;
			}
			$this->logger->warning('OpenID::login: redirect target dropped, it points away from this server or contains control characters');
		}

		return \call_user_func(['OC_Util', 'getDefaultPageUrl']);
	}

	/**
	 * Seite "Anmeldung hat nicht geklappt" in der Gastansicht: Grund "account"
	 * (kein passendes Konto, Status 403) oder "provider" (Anbieter nicht
	 * erreichbar oder Antwort unbrauchbar, Status 503).
	 *
	 * Ohne Anbieternamen: das Feld loginButtonName ist die Beschriftung des
	 * Knopfs ("Login via OpenID Connect", "Mit Firmenkonto anmelden") und
	 * ergab im Satz Unsinn.
	 *
	 * Leitet die Anmeldeseite sofort zum Anbieter weiter, führt der Rückweg
	 * auf die Anmeldeseite mit direct=1 (LoginPageBehaviour leitet dann nicht
	 * weiter) - sonst ginge es im Kreis, und fällt der Anbieter aus, wäre
	 * auch die Verwaltung ausgesperrt. Solange die Sitzung beim Anbieter
	 * besteht, meldet er dasselbe Konto sofort wieder an; nennt er eine
	 * Abmeldeadresse, bietet die Seite die Abmeldung dort an. Ist der
	 * Anbieter nicht erreichbar, wird er nicht noch einmal gefragt.
	 */
	private function loginFailedResponse(Client $openid, string $reason = 'account', int $status = Http::STATUS_FORBIDDEN): TemplateResponse {
		$openIdConfig = $openid->getOpenIdConfig() ?? [];
		$autoRedirect = (bool)($openIdConfig['autoRedirectOnLoginPage'] ?? false);
		$providerLogoutUrl = '';
		$endpoint = $reason === 'account' ? $openid->getEndSessionEndpoint() : null;
		if ($endpoint !== null) {
			$params = ['client_id' => (string)($openIdConfig['client-id'] ?? '')];
			$nachAbmeldung = (string)($openIdConfig['post_logout_redirect_uri'] ?? '');
			if ($nachAbmeldung !== '') {
				$params['post_logout_redirect_uri'] = $nachAbmeldung;
			}
			$providerLogoutUrl = $endpoint . (\strpos($endpoint, '?') === false ? '?' : '&') . \http_build_query($params);
		}
		$response = new TemplateResponse($this->appName, 'login-failed', [
			'reason' => $reason,
			'loginUrl' => \OC::$server->getURLGenerator()->linkToRoute('core.login.showLoginForm', $autoRedirect ? ['direct' => 1] : []),
			'providerLogoutUrl' => $providerLogoutUrl,
		], 'guest');
		$response->setStatus($status);
		return $response;
	}

	private function getOpenIdConnectClient(): ?Client {
		if ($this->client->getOpenIdConfig() === null) {
			return null;
		}
		return $this->client;
	}
}
