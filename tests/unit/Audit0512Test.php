<?php
/**
 * @copyright Copyright (c) 2026, BW-Tech GmbH
 * @license GPL-2.0
 */

namespace OCA\OpenIdConnect\Tests\Unit;

use Jumbojett\OpenIDConnectClientException;
use OCA\OpenIdConnect\Client;
use OCA\OpenIdConnect\Controller\LoginFlowController;
use OCA\OpenIdConnect\Controller\SettingsController;
use OCA\OpenIdConnect\OpenIdConnectAuthModule;
use OCA\OpenIdConnect\Service\AccountLoginException;
use OCA\OpenIdConnect\Service\AutoProvisioningService;
use OCA\OpenIdConnect\Service\GroupSyncService;
use OCA\OpenIdConnect\Service\UserLookupService;
use OCA\OpenIdConnect\SessionVerifier;
use OCP\IConfig;
use OCP\IGroup;
use OCP\IGroupManager;
use OCP\ILogger;
use OCP\IUser;
use OCP\IUserManager;
use Test\TestCase;

/**
 * Befunde des Audits 05.12.2026, ohne dass sich gültige Einrichtungen ändern.
 */
class Audit0512Test extends TestCase {
	private const ANBIETER = 'https://keycloak.schule.example/realms/schule';

	// --- Routing-Cookie ---------------------------------------------------------

	public function testRoutingCookieDefaultStaysAsBefore(): void {
		self::assertSame('owncloud-selector=gruppe-a;path=/;', LoginFlowController::routingCookie('owncloud-selector', 'gruppe-a', 'path=/;'));
	}

	public function testRoutingCookieRefusesOwnCookieNames(): void {
		self::assertNull(LoginFlowController::routingCookie('oc_sessionPassphrase', 'x', 'path=/;'));
		self::assertNull(LoginFlowController::routingCookie('OC_token', 'x', 'path=/;'));
		// Sitzungs-Cookie des Kerns: "oc" + Instanz-ID
		self::assertNull(LoginFlowController::routingCookie('ocv4k8l1q2x3', 'x', 'path=/;'));
		self::assertNull(LoginFlowController::routingCookie('name mit leerzeichen', 'x', ''));
	}

	public function testRoutingCookieKeepsOtherNamesStartingWithOc(): void {
		self::assertSame('ocis-selector=a;path=/;', LoginFlowController::routingCookie('ocis-selector', 'a', 'path=/;'));
	}

	public function testRoutingCookieDropsDomainInSaasAndEncodesValue(): void {
		self::assertSame(
			'owncloud-selector=a%3B%20domain=x;path=/index.php;max-age=60;secure;expires=Wed, 21 Oct 2037 07:28:00 GMT;',
			LoginFlowController::routingCookie('owncloud-selector', 'a; domain=x', 'path=/index.php; domain=owncloud.online; max-age=60; secure; expires=Wed, 21 Oct 2037 07:28:00 GMT')
		);
	}

	public function testRoutingCookieKeepsDomainWhenSelfHosted(): void {
		self::assertSame(
			'owncloud-selector=a;path=/;domain=.schule.example;',
			LoginFlowController::routingCookie('owncloud-selector', 'a', 'path=/; domain=.schule.example', true)
		);
	}

	public function testRoutingCookieKeepsUsualValues(): void {
		self::assertSame('owncloud-selector=ocis.user@schule.example;path=/;', LoginFlowController::routingCookie('owncloud-selector', 'ocis.user@schule.example', 'path=/;'));
	}

	// --- Discovery-Felder ---------------------------------------------------------

	public function testDiscoveryFieldsKeepStandardKeysOnly(): void {
		self::assertSame(
			['issuer' => 'https://idp', 'token_endpoint' => 'https://idp/token', 'prompt_values_supported' => ['none', 'login']],
			LoginFlowController::discoveryFields((object)[
				'issuer' => 'https://idp',
				'token_endpoint' => 'https://idp/token',
				'prompt_values_supported' => ['none', 'login'],
				'hits' => ['geheim'],
			])
		);
	}

	// --- Token-Cache -----------------------------------------------------------

	public function testCacheKeyHidesTheToken(): void {
		$schluessel = SessionVerifier::cacheKey('eyJ.geheim.signatur');
		self::assertStringNotContainsString('geheim', $schluessel);
		self::assertSame($schluessel, SessionVerifier::cacheKey('eyJ.geheim.signatur'));
	}

	public function testCacheTtlFollowsTheExpiry(): void {
		self::assertSame(1, SessionVerifier::cacheTtl(\time() - 10));
		self::assertEqualsWithDelta(600, SessionVerifier::cacheTtl(\time() + 600), 2);
		self::assertSame(86400, SessionVerifier::cacheTtl(\time() + 10 * 86400));
	}

	public function testRefreshThresholdIsRelativeForShortTokens(): void {
		self::assertSame(150, SessionVerifier::refreshThreshold(300));
		self::assertSame(300, SessionVerifier::refreshThreshold(3600));
		self::assertSame(0, SessionVerifier::refreshThreshold(-5));
	}

	public function testSessionMarkerLifetimeStaysBelowTheMemcachedLimit(): void {
		$config = \OC::$server->getConfig();
		$vorher = $config->getSystemValue('session_lifetime', null);
		try {
			$config->setSystemValue('session_lifetime', 90 * 86400);
			self::assertSame(30 * 86400, SessionVerifier::sidTtl());
			$config->setSystemValue('session_lifetime', 3600);
			self::assertSame(7200, SessionVerifier::sidTtl());
		} finally {
			if ($vorher === null) {
				$config->deleteSystemValue('session_lifetime');
			} else {
				$config->setSystemValue('session_lifetime', $vorher);
			}
		}
	}

	// --- E-Mail ohne Bestätigung: Admin-Konten an "sub" binden --------------------

	private function konto(string $uid): IUser {
		$konto = $this->createMock(IUser::class);
		$konto->method('getUID')->willReturn($uid);
		return $konto;
	}

	/**
	 * @param array<string, string> $werte Benutzerwerte (uid => JSON der Bindung)
	 */
	private function lookup(array $config, IUser $treffer, array &$werte, string $mode = 'email', string $claim = 'email', string $anbieter = self::ANBIETER): UserLookupService {
		$client = $this->createMock(Client::class);
		$client->method('getOpenIdConfig')->willReturn($config);
		$client->method('mode')->willReturn($mode);
		$client->method('getIdentityClaim')->willReturn($claim);
		$client->method('getProviderURL')->willReturn($anbieter);
		$manager = $this->createMock(IUserManager::class);
		$manager->method('getByEmail')->willReturn([$treffer]);
		$manager->method('get')->willReturn($treffer);
		$gruppen = $this->createMock(IGroupManager::class);
		$gruppen->method('isAdmin')->willReturnCallback(static fn (string $uid) => $uid === 'admin');
		$speicher = $this->createMock(IConfig::class);
		$speicher->method('getUserValue')->willReturnCallback(static fn ($uid, $app, $key, $default = '') => $werte[$uid] ?? $default);
		$speicher->method('setUserValue')->willReturnCallback(static function ($uid, $app, $key, $wert) use (&$werte) {
			$werte[$uid] = $wert;
		});
		return new UserLookupService($manager, $client, $this->createMock(AutoProvisioningService::class), $gruppen, $speicher);
	}

	public function testFirstUnverifiedLoginOfAnAdministratorBindsTheSubject(): void {
		// Keycloak mit LDAP-Anbindung ohne „Trust Email“: Admins melden sich weiter an
		$werte = [];
		$konto = $this->konto('admin');
		self::assertSame($konto, $this->lookup([], $konto, $werte)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => false, 'sub' => 's-1']));
		self::assertSame(['provider' => self::ANBIETER, 'sub' => 's-1'], \json_decode($werte['admin'], true));
		self::assertSame($konto, $this->lookup([], $konto, $werte)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => false, 'sub' => 's-1']));
	}

	public function testAnotherIdentityWithTheAdministratorsAddressIsRefused(): void {
		$werte = ['admin' => \json_encode(['provider' => self::ANBIETER, 'sub' => 's-1'])];
		try {
			$this->lookup([], $this->konto('admin'), $werte)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => 'False', 'sub' => 's-angreifer']);
			self::fail('erwartet: Anmeldung abgelehnt');
		} catch (AccountLoginException $e) {
			self::assertSame(AccountLoginException::EMAIL_NOT_VERIFIED, $e->getCode());
		}
	}

	public function testOtherProviderBindsAnew(): void {
		$werte = ['admin' => \json_encode(['provider' => 'https://alt.example', 'sub' => 's-1'])];
		$konto = $this->konto('admin');
		self::assertSame($konto, $this->lookup([], $konto, $werte)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => 0, 'sub' => 's-2']));
		self::assertSame('s-2', \json_decode($werte['admin'], true)['sub']);
	}

	public function testOtherAccountsAndVerifiedAddressesWorkAsBefore(): void {
		$werte = [];
		$lehrerin = $this->konto('lehrerin');
		self::assertSame($lehrerin, $this->lookup([], $lehrerin, $werte)->lookupUser((object)['email' => 'l@schule.example', 'email_verified' => false, 'sub' => 's-9']));
		$admin = $this->konto('admin');
		self::assertSame($admin, $this->lookup([], $admin, $werte)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => true, 'sub' => 's-1']));
		self::assertSame($admin, $this->lookup([], $admin, $werte)->lookupUser((object)['email' => 'admin@schule.example', 'sub' => 's-1']));
		self::assertSame($admin, $this->lookup([], $admin, $werte)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => false]));
		self::assertSame([], $werte);
	}

	public function testOtherIdentityClaimIsNotAffected(): void {
		$werte = ['admin' => \json_encode(['provider' => self::ANBIETER, 'sub' => 's-1'])];
		$konto = $this->konto('admin');
		self::assertSame($konto, $this->lookup([], $konto, $werte, 'userid', 'preferred_username')->lookupUser((object)['preferred_username' => 'admin', 'email_verified' => false, 'sub' => 'x']));
		self::assertSame($konto, $this->lookup([], $konto, $werte, 'email', 'upn')->lookupUser((object)['upn' => 'admin@schule.example', 'email_verified' => false, 'sub' => 'x']));
	}

	public function testSwitchRestoresOldBehaviour(): void {
		$werte = ['admin' => \json_encode(['provider' => self::ANBIETER, 'sub' => 's-1'])];
		$konto = $this->konto('admin');
		self::assertSame($konto, $this->lookup(['allow-unverified-email' => true], $konto, $werte)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => false, 'sub' => 'x']));
	}

	// --- Geheimnisse in der Verwaltung ---------------------------------------------

	public function testSecretsAreMaskedForDisplay(): void {
		$maskiert = SettingsController::maskSecrets(['client-id' => 'oc', 'client-secret' => 'geheim', 'token-introspection-endpoint-client-secret' => 'auch']);
		self::assertSame('oc', $maskiert['client-id']);
		self::assertSame('********', $maskiert['client-secret']);
		self::assertSame('********', $maskiert['token-introspection-endpoint-client-secret']);
	}

	// --- Gruppenabgleich -----------------------------------------------------------

	private function gruppenAbgleich(array $groupSync, array &$mitglied): GroupSyncService {
		$client = $this->createMock(Client::class);
		$client->method('getOpenIdConfig')->willReturn(['group-sync' => $groupSync]);
		$manager = $this->createMock(IGroupManager::class);
		$manager->method('get')->willReturnCallback(function (string $id) use (&$mitglied) {
			if (!\array_key_exists($id, $mitglied)) {
				return null;
			}
			$gruppe = $this->createMock(IGroup::class);
			$gruppe->method('inGroup')->willReturnCallback(static fn () => $mitglied[$id]);
			$gruppe->method('addUser')->willReturnCallback(static function () use (&$mitglied, $id) {
				$mitglied[$id] = true;
			});
			$gruppe->method('removeUser')->willReturnCallback(static function () use (&$mitglied, $id) {
				$mitglied[$id] = false;
			});
			return $gruppe;
		});
		return new GroupSyncService($client, $manager, $this->createMock(ILogger::class));
	}

	public function testTokenWithoutClaimKeepsGroups(): void {
		$mitglied = ['Lehrkräfte' => true];
		$sync = $this->gruppenAbgleich(['claim' => 'roles', 'map' => ['Lehrkraft' => 'Lehrkräfte']], $mitglied);
		$sync->sync($this->createMock(IUser::class), (object)['sub' => 'x'], (object)[], false);
		self::assertTrue($mitglied['Lehrkräfte']);
	}

	public function testTokenWithClaimStillRemovesRevokedRole(): void {
		$mitglied = ['Lehrkräfte' => true];
		$sync = $this->gruppenAbgleich(['claim' => 'roles', 'map' => ['Lehrkraft' => 'Lehrkräfte']], $mitglied);
		$sync->sync($this->createMock(IUser::class), (object)['roles' => ['Verwaltung']], null, false);
		self::assertFalse($mitglied['Lehrkräfte']);
	}

	public function testClaimNameWithDotsIsFoundAsAWhole(): void {
		$mitglied = ['Lehrkräfte' => false];
		$sync = $this->gruppenAbgleich(['claim' => 'https://schule.example/roles', 'map' => ['teacher' => 'Lehrkräfte']], $mitglied);
		$sync->sync($this->createMock(IUser::class), (object)['https://schule.example/roles' => ['teacher']], null);
		self::assertTrue($mitglied['Lehrkräfte']);
	}

	public function testOnlyTokensOfThisClientChangeGroups(): void {
		self::assertTrue(OpenIdConnectAuthModule::issuedToClient((object)['azp' => 'owncloud-web'], 'owncloud-web'));
		self::assertFalse(OpenIdConnectAuthModule::issuedToClient((object)['azp' => 'desktop-client'], 'owncloud-web'));
		self::assertTrue(OpenIdConnectAuthModule::issuedToClient((object)['appid' => 'owncloud-web'], 'owncloud-web'));
		self::assertFalse(OpenIdConnectAuthModule::issuedToClient((object)['sub' => 'x'], 'owncloud-web'));
		self::assertFalse(OpenIdConnectAuthModule::issuedToClient(null, 'owncloud-web'));
	}

	// --- Signaturen ----------------------------------------------------------------

	private function clientMitJwks(array $config, string $jwks, string $secret = 'secret'): Client {
		$client = $this->getMockBuilder(Client::class)
			->disableOriginalConstructor()
			->onlyMethods(['getOpenIdConfig', 'getProviderConfigValue', 'fetchURL', 'getClientSecret'])
			->getMock();
		$client->method('getOpenIdConfig')->willReturn($config);
		$client->method('getProviderConfigValue')->willReturn('https://idp.example.org/jwks');
		$client->method('fetchURL')->willReturn($jwks);
		$client->method('getClientSecret')->willReturn($secret);
		return $client;
	}

	private function pruefeKopf(Client $client, object $jwk): void {
		(new \ReflectionMethod(Client::class, 'verifyJWKHeader'))->invoke($client, $jwk);
	}

	public function testSelfSignedJwkIsRefusedWhenSwitchedOff(): void {
		$this->expectException(OpenIDConnectClientException::class);
		$this->pruefeKopf($this->clientMitJwks([], '{"keys":[]}'), (object)['n' => 'AQAB', 'e' => 'AQAB']);
	}

	public function testJwkOfTheProviderIsAccepted(): void {
		// gleiche Zahl, einmal mit führendem Nullbyte (AAEC = 00 01 02, AQI = 01 02)
		$client = $this->clientMitJwks(['jwt-self-signed-jwk-header-supported' => true], '{"keys":[{"kty":"RSA","n":"AQI","e":"AQAB"}]}');
		$this->pruefeKopf($client, (object)['kty' => 'RSA', 'n' => 'AAEC', 'e' => 'AQAB']);
		$this->addToAssertionCount(1);
	}

	public function testForeignJwkIsRefusedEvenWhenSwitchedOn(): void {
		$this->expectException(OpenIDConnectClientException::class);
		$client = $this->clientMitJwks(['jwt-self-signed-jwk-header-supported' => true], '{"keys":[{"kty":"RSA","n":"AQI","e":"AQAB"}]}');
		$this->pruefeKopf($client, (object)['kty' => 'RSA', 'n' => 'AQM', 'e' => 'AQAB']);
	}

	public function testHmacTokenIsRefusedWithoutClientSecret(): void {
		$client = $this->clientMitJwks([], '{}', '');
		$kopf = \rtrim(\strtr(\base64_encode('{"alg":"HS256","typ":"JWT"}'), '+/', '-_'), '=');
		$inhalt = \rtrim(\strtr(\base64_encode('{"sub":"admin"}'), '+/', '-_'), '=');
		$signatur = \rtrim(\strtr(\base64_encode(\hash_hmac('sha256', "$kopf.$inhalt", '', true)), '+/', '-_'), '=');
		$this->expectException(OpenIDConnectClientException::class);
		$client->verifyJWTSignature("$kopf.$inhalt.$signatur");
	}
}
