<?php
/**
 * @author Thomas Müller <thomas.mueller@tmit.eu>
 *
 * @copyright Copyright (c) 2020, ownCloud GmbH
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
namespace OCA\OpenIdConnect;

use Jumbojett\OpenIDConnectClientException;
use OC\HintException;
use OCP\ICache;
use OCP\ICacheFactory;
use OCP\ISession;
use OCP\IUserSession;
use OCA\OpenIdConnect\Service\GroupSyncService;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

class SessionVerifier {
	public function __construct(
		private readonly Logger $logger,
		private readonly ISession $session,
		private readonly IUserSession $userSession,
		private readonly ICacheFactory $cacheFactory,
		private readonly EventDispatcherInterface $eventDispatcher,
		private readonly Client $client,
		private readonly ?GroupSyncService $groupSync = null,
	) {
	}

	/**
	 * @throws HintException
	 * @throws OpenIDConnectClientException
	 * @throws \JsonException
	 */
	public function verifySession(): void {
		// verify open id token/session
		$sid = $this->session->get('oca.openid-connect.session-id');
		if ($sid) {
			$sitzungen = $this->cacheFactory->create('oca.openid-connect.sessions');
			$sessionValid = $sitzungen->get($sid);
			if (!$sessionValid) {
				$this->logger->debug("Session $sid is no longer valid -> logout");
				$this->logout();
				return;
			}
			// Marke gleitend verlängern, höchstens einmal pro Stunde. Marken aus
			// 3.1.0 und früher (true, ohne Laufzeit) bekommen so eine.
			if (!\is_int($sessionValid) || $sessionValid < \time() - 3600) {
				$sitzungen->set($sid, \time(), self::sidTtl());
			}
		}

		// verify token as stored in session
		$accessToken = $this->session->get('oca.openid-connect.access-token');
		if ($accessToken === null) {
			return;
		}
		$idToken = $this->session->get('oca.openid-connect.id-token');

		// register logout handler
		$client = $this->client;
		$this->eventDispatcher->addListener('user.afterlogout', function () use ($accessToken, $idToken) {
			$this->afterLogout($accessToken, $idToken);
		});

		// cache access token information (Ablauf und Ausstellung, damit die
		// Erneuerungsschwelle auch bei einem Treffer die Laufzeit kennt)
		$gemerkt = $this->getCache()->get(self::cacheKey($accessToken));
		if (\is_array($gemerkt) && isset($gemerkt['exp'])) {
			$gemerkt = ['exp' => (int)$gemerkt['exp'], 'iat' => isset($gemerkt['iat']) ? (int)$gemerkt['iat'] : null];
		} elseif (\is_int($gemerkt) || (\is_string($gemerkt) && \is_numeric($gemerkt))) {
			$gemerkt = ['exp' => (int)$gemerkt, 'iat' => null];
		} else {
			$gemerkt = null;
		}
		if ($gemerkt !== null) {
			try {
				$this->refreshToken($gemerkt['exp'], $gemerkt['iat']);
			} catch (ProviderRequestException) {
				$this->endSessionWithoutProvider();
			}
			return;
		}

		try {
			$expiry = $client->verifyToken($accessToken);
			if ($expiry === null) {
				// Ohne Ablaufdatum (undurchsichtiges Token ohne Introspection) wie
				// bisher: nicht zwischenspeichern, gleich erneuern, falls es geht.
				// Die Web-Sitzung selbst beruht auf dem geprüften ID-Token.
				$this->refreshToken(\time(), null);
				return;
			}
			$payload = $client->getAccessTokenPayload();
			$iat = ($payload !== null && isset($payload->iat) && \is_numeric($payload->iat)) ? (int)$payload->iat : null;
			$this->getCache()->set(self::cacheKey($accessToken), ['exp' => $expiry, 'iat' => $iat], self::cacheTtl($expiry));
			/* @phan-suppress-next-line PhanTypeExpectedObjectPropAccess */
			$this->refreshToken($expiry, $iat);
		} catch (ProviderRequestException) {
			$this->endSessionWithoutProvider();
		} catch (\Exception $ex) {
			$this->logout();
			throw $ex;
		}
	}

	/**
	 * Der Anbieter kann das Zugriffstoken der Sitzung gerade weder bestätigen
	 * noch erneuern: Sitzung beenden, aber nichts werfen. Die Ausnahme endete
	 * beim Laden der App als HTTP 500 - bei fälliger Erneuerung auf jeder Seite,
	 * bis der Anbieter wieder da war. So läuft die Anfrage als nicht angemeldet
	 * weiter und führt zur Anmeldeseite. Die Ursache hat Client::fetchURL()
	 * protokolliert.
	 */
	private function endSessionWithoutProvider(): void {
		$this->logger->debug('OpenID Connect provider not available, ending the session');
		$this->logout();
	}

	/**
	 * @throws \JsonException
	 */
	public function afterLogout($accessToken, $idToken): void {
		// only call if access token is still valid
		try {
			$this->logger->debug('OIDC Logout: revoking access token');
			$revokeData = $this->client->revokeToken($accessToken);
			$this->logger->debug('Revocation info: ' . \json_encode($revokeData, JSON_THROW_ON_ERROR));
		} catch (ProviderRequestException) {
			// Ursache hat Client::fetchURL() protokolliert, kein Stacktrace dazu
			$this->logger->debug('OIDC Logout: provider not available, access token not revoked');
		} catch (OpenIDConnectClientException $ex) {
			$this->logger->logException($ex);
		}
		try {
			$this->session->remove('oca.openid-connect.access-token');
			$this->session->remove('oca.openid-connect.refresh-token');
			$this->session->remove('oca.openid-connect.id-token');
			$this->logger->debug('OIDC Logout: ending session');
			$openIdConfig = $this->client->getOpenIdConfig();
			$redirectUri = $openIdConfig['post_logout_redirect_uri'] ?? null;
			$this->client->signOut($idToken, $redirectUri);
		} catch (ProviderRequestException) {
			$this->logger->debug('OIDC Logout: provider not available, no sign-out at the provider');
		} catch (OpenIDConnectClientException $ex) {
			$this->logger->logException($ex);
		}
	}

	private function getCache(): ICache {
		return $this->cacheFactory->create('oca.openid-connect');
	}

	/**
	 * Laufzeit der Sitzungsmarke (Backchannel-Logout): so lange, wie eine
	 * ungenutzte Sitzung gilt (session_lifetime), plus die Stunde, in der
	 * verifySession() sie nicht neu schreibt. Eine genutzte Sitzung endet so nie
	 * wegen der Marke.
	 */
	public static function sidTtl(): int {
		$ttl = \max(3600, (int)\OC::$server->getConfig()->getSystemValue('session_lifetime', 60 * 60 * 24)) + 3600;
		// Memcached deutet mehr als 30 Tage als Zeitpunkt (Unix-Zeit) - die Marke
		// wäre sofort abgelaufen
		return \min($ttl, 30 * 24 * 3600);
	}

	/** Schlüssel ohne das rohe Token */
	public static function cacheKey(string $token): string {
		return 'tok:' . \hash('sha256', $token);
	}

	/**
	 * Lebensdauer eines Eintrags: bis zum Ablauf des Tokens (mindestens 1 s,
	 * höchstens 1 Tag). Ohne TTL legte jede Erneuerung einen dauerhaften
	 * Schlüssel im gemeinsamen Redis an.
	 */
	public static function cacheTtl(int $expiry): int {
		return \max(1, \min($expiry - \time(), 86400));
	}

	/**
	 * Wann erneuert wird: höchstens 5 Minuten vor Ablauf, bei kurzen Token
	 * (Keycloak-Vorgabe 5 Minuten) erst ab der halben Laufzeit. Vorher löste
	 * jede Anfrage direkt nach der Ausstellung eine Erneuerung aus.
	 */
	public static function refreshThreshold(int $lifetime): int {
		return \max(0, \min(300, \intdiv(\max(0, $lifetime), 2)));
	}

	/**
	 * @throws OpenIDConnectClientException
	 * @throws HintException
	 * @throws \JsonException
	 */
	private function refreshToken(int $exp, ?int $iat): void {
		$expiring = $exp - \time();
		// Laufzeit aus Ausstellung und Ablauf; unbekannt: 10 Minuten (Schwelle 5)
		$lifetime = $iat !== null ? $exp - $iat : 600;
		if ($expiring < self::refreshThreshold($lifetime)) {
			$refreshToken = $this->session->get('oca.openid-connect.refresh-token');
			if ($refreshToken) {
				$response = $this->client->refreshToken($refreshToken);
				// Nie die Antwort selbst: Sie trägt gültige Zugriffs-, Refresh- und ID-Token.
				$this->logger->debug('RefreshToken response: ' . \json_encode([
					'has_access_token' => isset($response->access_token),
					'has_refresh_token' => isset($response->refresh_token),
					'has_id_token' => isset($response->id_token),
					'expires_in' => $response->expires_in ?? null,
				]));
				if (\property_exists($response, 'error')) {
					$this->logger->error('Refresh token failed: ' . \json_encode([
						'error' => $response->error,
						'error_description' => $response->error_description ?? null,
					]));
					$this->logout();
					throw new HintException("Verifying token failed: $response->error");
				}
				$this->syncGroupsAfterRefresh($response);

				// idToken is not available in the response for the refresh token
				//$this->session->set('oca.openid-connect.id-token', $this->client->getIdToken());
				$this->session->set('oca.openid-connect.access-token', $this->client->getAccessToken());
				$this->session->set('oca.openid-connect.refresh-token', $this->client->getRefreshToken());
			} else {
				$this->logger->debug('No refresh token available -> nothing to do. We will be kicked out as soon as the access token expires.');
			}
		}
	}

	/**
	 * Gruppen vom Anbieter auch bei der Token-Erneuerung angleichen, wenn die
	 * Antwort ein (geprüftes) ID-Token mit dem Claim trägt. Fehlt der Claim,
	 * bleibt alles, wie es ist - erst die nächste Web-Anmeldung wertet das als
	 * „keine Rolle“.
	 */
	private function syncGroupsAfterRefresh(object $response): void {
		if ($this->groupSync === null || !$this->groupSync->enabled() || !isset($response->id_token) || !\is_string($response->id_token)) {
			return;
		}
		$user = $this->userSession->getUser();
		if ($user === null) {
			return;
		}
		try {
			if (!$this->client->verifyJWTSignature($response->id_token)) {
				return;
			}
			$teile = \explode('.', $response->id_token);
			$payload = \json_decode((string)\base64_decode(\strtr($teile[1] ?? '', '-_', '+/')), false);
			if (\is_object($payload)) {
				$this->groupSync->sync($user, $payload, null, false);
			}
		} catch (\Throwable $ex) {
			$this->logger->warning('OIDC group sync after token refresh failed: ' . \get_class($ex));
		}
	}

	private function logout(): void {
		$this->logger->error('Calling Application:logout');

		$this->session->remove('oca.openid-connect.access-token');
		$this->session->remove('oca.openid-connect.refresh-token');
		$this->session->remove('oca.openid-connect.id-token');
		$this->userSession->logout();
	}
}
