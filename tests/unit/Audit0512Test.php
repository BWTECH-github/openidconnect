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
use OCA\OpenIdConnect\Service\AccountLoginException;
use OCA\OpenIdConnect\Service\AutoProvisioningService;
use OCA\OpenIdConnect\Service\GroupSyncService;
use OCA\OpenIdConnect\Service\UserLookupService;
use OCA\OpenIdConnect\SessionVerifier;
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
	// --- Routing-Cookie ---------------------------------------------------------

	public function testRoutingCookieDefaultStaysAsBefore(): void {
		self::assertSame('owncloud-selector=gruppe-a;path=/;', LoginFlowController::routingCookie('owncloud-selector', 'gruppe-a', 'path=/;'));
	}

	public function testRoutingCookieRefusesSessionCookieNames(): void {
		self::assertNull(LoginFlowController::routingCookie('oc_sessionPassphrase', 'x', 'path=/;'));
		self::assertNull(LoginFlowController::routingCookie('OC-Token', 'x', 'path=/;'));
		self::assertNull(LoginFlowController::routingCookie('name mit leerzeichen', 'x', ''));
	}

	public function testRoutingCookieDropsDomainAndEncodesValue(): void {
		self::assertSame(
			'owncloud-selector=a%3B%20domain=x;path=/index.php;max-age=60;secure;',
			LoginFlowController::routingCookie('owncloud-selector', 'a; domain=x', 'path=/index.php; domain=owncloud.online; max-age=60; secure; expires=never')
		);
	}

	public function testRoutingCookieKeepsUsualValues(): void {
		self::assertSame('owncloud-selector=ocis.user@schule.example;path=/;', LoginFlowController::routingCookie('owncloud-selector', 'ocis.user@schule.example', 'path=/;'));
	}

	// --- Discovery-Felder ---------------------------------------------------------

	public function testDiscoveryFieldsKeepStandardKeysOnly(): void {
		self::assertSame(
			['issuer' => 'https://idp', 'token_endpoint' => 'https://idp/token'],
			LoginFlowController::discoveryFields((object)['issuer' => 'https://idp', 'token_endpoint' => 'https://idp/token', 'hits' => ['geheim']])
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

	// --- E-Mail ohne Bestätigung ---------------------------------------------------

	private function konto(string $uid): IUser {
		$konto = $this->createMock(IUser::class);
		$konto->method('getUID')->willReturn($uid);
		return $konto;
	}

	private function lookup(array $config, IUser $treffer, string $mode = 'email', string $claim = 'email'): UserLookupService {
		$client = $this->createMock(Client::class);
		$client->method('getOpenIdConfig')->willReturn($config);
		$client->method('mode')->willReturn($mode);
		$client->method('getIdentityClaim')->willReturn($claim);
		$manager = $this->createMock(IUserManager::class);
		$manager->method('getByEmail')->willReturn([$treffer]);
		$manager->method('get')->willReturn($treffer);
		$gruppen = $this->createMock(IGroupManager::class);
		$gruppen->method('isAdmin')->willReturnCallback(static fn (string $uid) => $uid === 'admin');
		return new UserLookupService($manager, $client, $this->createMock(AutoProvisioningService::class), $gruppen);
	}

	public function testUnverifiedEmailDoesNotLeadToAnAdministrator(): void {
		try {
			$this->lookup([], $this->konto('admin'))->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => false]);
			self::fail('erwartet: Anmeldung abgelehnt');
		} catch (AccountLoginException $e) {
			self::assertSame(AccountLoginException::EMAIL_NOT_VERIFIED, $e->getCode());
		}
	}

	public function testUnverifiedEmailOfOtherAccountsWorksAsBefore(): void {
		// Keycloak mit LDAP-Anbindung ohne „Trust Email“ meldet jede Adresse als unbestätigt
		$konto = $this->konto('lehrerin');
		self::assertSame($konto, $this->lookup([], $konto)->lookupUser((object)['email' => 'lehrerin@schule.example', 'email_verified' => false]));
		self::assertSame($konto, $this->lookup([], $konto, 'userid')->lookupUser((object)['email' => 'lehrerin@schule.example', 'email_verified' => 'false']));
	}

	public function testProviderWithoutClaimWorksAsBefore(): void {
		$konto = $this->konto('admin');
		self::assertSame($konto, $this->lookup([], $konto)->lookupUser((object)['email' => 'admin@schule.example']));
	}

	public function testVerifiedEmailWorks(): void {
		$konto = $this->konto('admin');
		self::assertSame($konto, $this->lookup([], $konto)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => true]));
	}

	public function testOtherIdentityClaimIsNotAffected(): void {
		$konto = $this->konto('admin');
		self::assertSame($konto, $this->lookup([], $konto, 'userid', 'preferred_username')->lookupUser((object)['preferred_username' => 'admin', 'email_verified' => false]));
	}

	public function testSwitchRestoresOldBehaviour(): void {
		$konto = $this->konto('admin');
		self::assertSame($konto, $this->lookup(['allow-unverified-email' => true], $konto)->lookupUser((object)['email' => 'admin@schule.example', 'email_verified' => false]));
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

	public function testBearerWithoutClaimKeepsGroups(): void {
		$mitglied = ['Lehrkräfte' => true];
		$sync = $this->gruppenAbgleich(['claim' => 'roles', 'map' => ['Lehrkraft' => 'Lehrkräfte']], $mitglied);
		$sync->sync($this->createMock(IUser::class), (object)['sub' => 'x'], (object)[], false);
		self::assertTrue($mitglied['Lehrkräfte']);
	}

	public function testBearerWithClaimStillRemovesRevokedRole(): void {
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

	// --- selbst signierter JWK-Kopf -------------------------------------------------

	private function clientMitJwks(array $config, string $jwks): Client {
		$client = $this->getMockBuilder(Client::class)
			->disableOriginalConstructor()
			->onlyMethods(['getOpenIdConfig', 'getProviderConfigValue', 'fetchURL'])
			->getMock();
		$client->method('getOpenIdConfig')->willReturn($config);
		$client->method('getProviderConfigValue')->willReturn('https://idp.example.org/jwks');
		$client->method('fetchURL')->willReturn($jwks);
		return $client;
	}

	private function pruefeKopf(Client $client, object $jwk): void {
		$methode = new \ReflectionMethod(Client::class, 'verifyJWKHeader');
		$methode->invoke($client, $jwk);
	}

	public function testSelfSignedJwkIsRefusedWhenSwitchedOff(): void {
		$this->expectException(OpenIDConnectClientException::class);
		$this->pruefeKopf($this->clientMitJwks([], '{"keys":[]}'), (object)['n' => 'abc', 'e' => 'AQAB']);
	}

	public function testJwkOfTheProviderIsAccepted(): void {
		$client = $this->clientMitJwks(['jwt-self-signed-jwk-header-supported' => true], '{"keys":[{"kty":"RSA","n":"abc","e":"AQAB"}]}');
		$this->pruefeKopf($client, (object)['kty' => 'RSA', 'n' => 'abc', 'e' => 'AQAB']);
		$this->addToAssertionCount(1);
	}

	public function testForeignJwkIsRefusedEvenWhenSwitchedOn(): void {
		$this->expectException(OpenIDConnectClientException::class);
		$client = $this->clientMitJwks(['jwt-self-signed-jwk-header-supported' => true], '{"keys":[{"kty":"RSA","n":"abc","e":"AQAB"}]}');
		$this->pruefeKopf($client, (object)['kty' => 'RSA', 'n' => 'angreifer', 'e' => 'AQAB']);
	}
}
