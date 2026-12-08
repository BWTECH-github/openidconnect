<?php
/**
 * Modified by BW-Tech GmbH for owncloud.online (PHP 8.4).
 *
 * @license GPL-2.0
 */

namespace OCA\OpenIdConnect\Tests\Unit\Controller;

use OCA\OpenIdConnect\Controller\SettingsController;
use OCP\AppFramework\Http;
use OCP\ICacheFactory;
use OCP\IConfig;
use OCP\IGroupManager;
use OCP\IRequest;
use PHPUnit\Framework\MockObject\MockObject;
use Test\TestCase;

class SettingsControllerTest extends TestCase {
	/** @var SettingsController */
	private $controller;
	/** @var MockObject|IRequest */
	private $request;
	/** @var MockObject|IConfig */
	private $config;

	protected function setUp(): void {
		parent::setUp();

		$this->request = $this->createMock(IRequest::class);
		$this->config = $this->createMock(IConfig::class);
		$groupManager = $this->createMock(IGroupManager::class);
		$groupManager->method('groupExists')->willReturnCallback(static fn (string $id): bool => \in_array($id, ['Lehrkräfte', 'Verwaltung'], true));
		$this->controller = new SettingsController('openidconnect', $this->request, $this->config, null, $this->cacheFactory(true), $groupManager);
	}

	public function testGroupSyncIsSavedAndShownAgain(): void {
		$saved = $this->saveOverSystemConfig([], [
			'group-sync-claim' => 'roles',
			'group-sync-map' => "# Rollen der App-Registrierung\nLehrkraft = Lehrkräfte\r\n\nVerwaltung=Verwaltung",
		]);

		self::assertSame(['claim' => 'roles', 'map' => ['Lehrkraft' => 'Lehrkräfte', 'Verwaltung' => 'Verwaltung']], $saved['group-sync']);
	}

	public function testGroupSyncRejectsAGroupThatDoesNotExist(): void {
		$this->request->method('getParams')->willReturn([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'group-sync-claim' => 'roles',
			'group-sync-map' => 'Lehrkraft = Lehrkraefte',
		]);
		$this->config->expects(self::never())->method('setAppValue');

		$response = $this->controller->saveConfig();

		self::assertSame(Http::STATUS_BAD_REQUEST, $response->getStatus());
		self::assertStringContainsString('Lehrkraefte', $response->getData()['message']);
	}

	public function testGroupSyncNeedsClaimAndMapping(): void {
		$this->request->method('getParams')->willReturn([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'group-sync-map' => 'Lehrkraft = Lehrkräfte',
		]);
		$this->config->expects(self::never())->method('setAppValue');

		self::assertSame(Http::STATUS_BAD_REQUEST, $this->controller->saveConfig()->getStatus());
	}

	public function testEmptyGroupSyncFieldsSaveNothing(): void {
		$saved = $this->saveOverSystemConfig([], ['group-sync-claim' => '', 'group-sync-map' => "\n"]);

		self::assertArrayNotHasKey('group-sync', $saved);
	}

	/**
	 * Zeigt eine gespeicherte Zuordnung wie die Seite an und speichert, was dort
	 * steht (auf Wunsch vorher geändert).
	 *
	 * @param array<string, string> $map
	 * @param list<string> $groups vorhandene Gruppen
	 * @param (callable(string): string)|null $edit Änderung im Textfeld
	 * @return array das gespeicherte, dekodierte JSON
	 */
	private function saveShownGroupMapping(array $map, array $groups, ?callable $edit = null): array {
		$system = [
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'group-sync' => ['claim' => 'roles', 'map' => $map],
		];
		$groupManager = $this->createMock(IGroupManager::class);
		$groupManager->method('groupExists')->willReturnCallback(static fn (string $id): bool => \in_array($id, $groups, true));
		$displayConfig = $this->createMock(IConfig::class);
		$displayConfig->method('getAppValue')->willReturn(null);
		$displayConfig->method('getSystemValue')->willReturn($system);
		$shown = (new SettingsController('openidconnect', $this->createMock(IRequest::class), $displayConfig, null, $this->cacheFactory(true), $groupManager))
			->getConfig()->getData()['config'];

		$this->controller = new SettingsController('openidconnect', $this->request, $this->config, null, $this->cacheFactory(true), $groupManager);
		return $this->saveOverSystemConfig($system, [
			'group-sync-claim' => $shown['group-sync-claim'],
			'group-sync-map' => $edit === null ? $shown['group-sync-map'] : $edit($shown['group-sync-map']),
		]);
	}

	public function testGroupMappingShownByThePageIsSavedUnchanged(): void {
		// Gruppenname mit „=“ und ein Wert, der selbst „=“ enthält (DN)
		$map = ['Schueler5a' => 'Klasse=5a', 'CN=Lehrer,OU=Schule,DC=example' => 'Lehrkräfte'];

		$saved = $this->saveShownGroupMapping($map, ['Klasse=5a', 'Lehrkräfte']);

		self::assertSame($map, $saved['group-sync']['map']);
	}

	public function testValueStartingWithHashSurvivesSaving(): void {
		// nur über die config.php möglich; auf der Seite sieht die Zeile wie ein Kommentar aus
		$map = ['#lehrkraft' => 'Lehrkräfte', 'Verwaltung' => 'Verwaltung'];

		$saved = $this->saveShownGroupMapping($map, ['Lehrkräfte', 'Verwaltung']);

		self::assertSame($map, $saved['group-sync']['map']);
	}

	public function testGroupNameWithSpacedEqualsSignSurvivesSaving(): void {
		$map = ['Lehrkraft' => 'Team = Lehrkräfte'];

		$saved = $this->saveShownGroupMapping($map, ['Team = Lehrkräfte', 'Lehrkräfte']);

		self::assertSame($map, $saved['group-sync']['map']);
	}

	public function testSpacesAroundStoredValuesAreDroppedAsBefore(): void {
		$saved = $this->saveShownGroupMapping([' Lehrkraft ' => ' Lehrkräfte '], ['Lehrkräfte']);

		self::assertSame(['Lehrkraft' => 'Lehrkräfte'], $saved['group-sync']['map']);
	}

	public function testChangedLinesAreReadAgain(): void {
		// Geänderte Zeilen gelten wie neu eingegeben: „#“ am Anfang ist dann ein Kommentar
		$map = ['Lehrkraft' => 'Lehrkräfte', '#alt' => 'Verwaltung'];

		$saved = $this->saveShownGroupMapping($map, ['Lehrkräfte', 'Verwaltung'], static fn (string $text): string => \strtr($text, [
			'Lehrkraft = Lehrkräfte' => 'Lehrkraft = Verwaltung',
			'#alt = Verwaltung' => '#alt = Lehrkräfte',
		]));

		self::assertSame(['Lehrkraft' => 'Verwaltung'], $saved['group-sync']['map']);
	}

	private function cacheFactory(bool $available): ICacheFactory {
		$factory = $this->createMock(ICacheFactory::class);
		$factory->method('isAvailable')->willReturn($available);
		return $factory;
	}

	public function testSaveConfigIsRejectedWithoutDistributedCache(): void {
		$this->request->method('getParams')->willReturn([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'client',
			'client-secret' => 'secret',
		]);
		$this->config->expects(self::never())->method('setAppValue');
		$controller = new SettingsController('openidconnect', $this->request, $this->config, null, $this->cacheFactory(false));

		$response = $controller->saveConfig();

		self::assertSame(Http::STATUS_BAD_REQUEST, $response->getStatus());
		self::assertSame('error', $response->getData()['status']);
	}

	public function testGetConfigUsesAppConfig(): void {
		$this->config->method('getAppValue')->willReturn(\json_encode([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'auto-provision' => [
				'enabled' => true,
				'groups' => ['oidc-users'],
			],
		]));

		$response = $this->controller->getConfig();
		$data = $response->getData();

		self::assertSame('success', $data['status']);
		self::assertSame('appconfig', $data['source']);
		self::assertSame('https://idp.example.test', $data['config']['provider-url']);
		self::assertSame("oidc-users", $data['config']['auto-provision-groups']);
		self::assertTrue($data['config']['auto-provision-enabled']);
	}

	public function testGetConfigFallsBackToSystemConfig(): void {
		$this->config->method('getAppValue')->willReturn(null);
		$this->config->method('getSystemValue')->willReturn([
			'provider-url' => 'https://system-idp.example.test',
			'client-id' => 'system-client',
			'client-secret' => 'system-secret',
		]);

		$response = $this->controller->getConfig();
		$data = $response->getData();

		self::assertSame('system', $data['source']);
		self::assertSame('https://system-idp.example.test', $data['config']['provider-url']);
	}

	public function testSaveConfig(): void {
		$this->request->method('getParams')->willReturn([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'scopes' => "openid\nprofile\nemail",
			'mode' => 'userid',
			'search-attribute' => 'preferred_username',
			'loginButtonName' => 'Login via SSO',
			'autoRedirectOnLoginPage' => '1',
			'auto-provision-enabled' => '1',
			'auto-provision-groups' => "oidc-users\nemployees",
			'auto-provision-update-enabled' => '1',
			'provider-params' => '{"authorization_endpoint":"https://idp.example.test/auth"}',
		]);

		$this->config->expects(self::once())
			->method('setAppValue')
			->with('openidconnect', 'openid-connect', self::callback(static function ($encodedConfig) {
				$config = \json_decode($encodedConfig, true);
				return $config['provider-url'] === 'https://idp.example.test'
					&& $config['autoRedirectOnLoginPage'] === true
					&& $config['auto-provision']['groups'] === ['oidc-users', 'employees']
					&& $config['auto-provision']['update']['enabled'] === true
					&& $config['provider-params']['authorization_endpoint'] === 'https://idp.example.test/auth';
			}));

		$response = $this->controller->saveConfig();
		self::assertSame(Http::STATUS_OK, $response->getStatus());
		self::assertSame('success', $response->getData()['status']);
	}

	public function testSaveConfigRejectsInvalidJson(): void {
		$this->request->method('getParams')->willReturn([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'provider-params' => '{broken',
		]);

		$response = $this->controller->saveConfig();
		self::assertSame(Http::STATUS_BAD_REQUEST, $response->getStatus());
		self::assertSame('error', $response->getData()['status']);
	}

	public function testResetConfigDeletesAppConfig(): void {
		$this->config->expects(self::once())
			->method('deleteAppValue')
			->with('openidconnect', 'openid-connect');
		$this->config->method('getAppValue')->willReturn(null);
		$this->config->method('getSystemValue')->willReturn([]);

		$response = $this->controller->resetConfig();
		self::assertSame('empty', $response->getData()['source']);
	}

	/**
	 * Eine aus der Vorgängerinstanz übernommene config.php-Konfiguration trägt
	 * Schlüssel, die das Formular nicht kennt. Das erste Speichern schreibt in
	 * die App-Konfiguration, die config.php zählt danach nicht mehr - diese
	 * Schlüssel dürfen dabei nicht verloren gehen.
	 *
	 * @return array das gespeicherte, dekodierte JSON
	 */
	private function saveOverSystemConfig(array $systemConfig, array $params): array {
		$this->config->method('getAppValue')->willReturn(null);
		$this->config->method('getSystemValue')->willReturn($systemConfig);
		$this->request->method('getParams')->willReturn($params + [
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
		]);
		$saved = null;
		$this->config->expects(self::once())
			->method('setAppValue')
			->with('openidconnect', 'openid-connect', self::callback(static function ($encoded) use (&$saved) {
				$saved = \json_decode($encoded, true);
				return true;
			}));

		$response = $this->controller->saveConfig();
		self::assertSame(Http::STATUS_OK, $response->getStatus());
		return $saved;
	}

	public function testSaveKeepsKeysTheFormDoesNotManage(): void {
		$saved = $this->saveOverSystemConfig([
			'provider-url' => 'https://old-idp.example.test',
			'client-id' => 'old',
			'client-secret' => 'old-secret',
			'token-aud-check' => false,
			'audience' => ['api://owncloud'],
			'custom-key' => 'bleibt',
		], []);

		// was das Formular abbildet, kommt aus dem Formular
		self::assertSame('https://idp.example.test', $saved['provider-url']);
		self::assertSame('owncloud', $saved['client-id']);
		// was es nicht abbildet, bleibt erhalten
		self::assertFalse($saved['token-aud-check']);
		self::assertSame(['api://owncloud'], $saved['audience']);
		self::assertSame('bleibt', $saved['custom-key']);
	}

	public function testFormManagedKeyClearedInTheFormIsDropped(): void {
		$saved = $this->saveOverSystemConfig([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'redirect-url' => 'https://old.example.test/redirect',
		], ['redirect-url' => '']);

		self::assertArrayNotHasKey('redirect-url', $saved);
	}

	public function testSaveKeepsUnknownAutoProvisionKeys(): void {
		$saved = $this->saveOverSystemConfig([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'auto-provision' => ['enabled' => true, 'custom-sub-key' => 'bleibt'],
		], ['auto-provision-enabled' => '0']);

		self::assertFalse($saved['auto-provision']['enabled']);
		self::assertSame('bleibt', $saved['auto-provision']['custom-sub-key']);
	}

	public function testLegacyRoutingClaimIsShownAndSavedUnderTheRightName(): void {
		$this->config->method('getAppValue')->willReturn(null);
		$this->config->method('getSystemValue')->willReturn([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'ocis-routing-poclicy-claim' => 'routing',
		]);

		$data = $this->controller->getConfig()->getData();
		self::assertSame('routing', $data['config']['ocis-routing-policy-claim']);
	}

	public function testLegacyRoutingClaimIsNotCarriedAlongOnSave(): void {
		$saved = $this->saveOverSystemConfig([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'ocis-routing-poclicy-claim' => 'routing',
		], ['ocis-routing-policy-claim' => 'routing']);

		self::assertSame('routing', $saved['ocis-routing-policy-claim']);
		self::assertArrayNotHasKey('ocis-routing-poclicy-claim', $saved);
	}

	public function testSavingTwiceGivesTheSameResult(): void {
		$system = [
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
			'token-aud-check' => false,
		];
		$first = $this->saveOverSystemConfig($system, []);

		// zweiter Lauf auf dem, was der erste gespeichert hat
		$request = $this->createMock(IRequest::class);
		$request->method('getParams')->willReturn([
			'provider-url' => 'https://idp.example.test',
			'client-id' => 'owncloud',
			'client-secret' => 'secret',
		]);
		$config = $this->createMock(IConfig::class);
		$config->method('getAppValue')->willReturn(\json_encode($first));
		$second = null;
		$config->expects(self::once())->method('setAppValue')
			->with('openidconnect', 'openid-connect', self::callback(static function ($encoded) use (&$second) {
				$second = \json_decode($encoded, true);
				return true;
			}));
		(new SettingsController('openidconnect', $request, $config, null, $this->cacheFactory(true)))->saveConfig();

		self::assertSame($first, $second);
	}
}
