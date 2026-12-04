<?php
/**
 * @copyright Copyright (c) 2026, BW-Tech GmbH
 * @license GPL-2.0
 */

namespace OCA\OpenIdConnect\Tests\Unit\Service;

use OCA\OpenIdConnect\Client;
use OCA\OpenIdConnect\Service\GroupSyncService;
use OCP\IGroup;
use OCP\IGroupManager;
use OCP\ILogger;
use OCP\IUser;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * Gruppen aus einem Claim (z. B. App-Rollen von Microsoft Entra ID).
 */
class GroupSyncServiceTest extends TestCase {
	/** @var Client&MockObject */
	private $client;
	/** @var IGroupManager&MockObject */
	private $groupManager;
	/** @var ILogger&MockObject */
	private $logger;
	/** @var IUser&MockObject */
	private $user;
	/** @var array<string, bool> Gruppe => Mitglied */
	private array $mitglied = [];
	/** @var array<string, IGroup&MockObject> */
	private array $gruppen = [];

	protected function setUp(): void {
		parent::setUp();
		$this->client = $this->createMock(Client::class);
		$this->groupManager = $this->createMock(IGroupManager::class);
		$this->logger = $this->createMock(ILogger::class);
		$this->user = $this->createMock(IUser::class);
		$this->user->method('getUID')->willReturn('lehrerin');
		$this->groupManager->method('get')->willReturnCallback(fn (string $id) => $this->gruppen[$id] ?? null);
	}

	private function gruppe(string $id, bool $mitglied): void {
		$this->mitglied[$id] = $mitglied;
		$gruppe = $this->createMock(IGroup::class);
		$gruppe->method('inGroup')->willReturnCallback(fn () => $this->mitglied[$id]);
		$gruppe->method('addUser')->willReturnCallback(function () use ($id) {
			$this->mitglied[$id] = true;
		});
		$gruppe->method('removeUser')->willReturnCallback(function () use ($id) {
			$this->mitglied[$id] = false;
		});
		$this->gruppen[$id] = $gruppe;
	}

	private function service(array $groupSync): GroupSyncService {
		$this->client->method('getOpenIdConfig')->willReturn(['group-sync' => $groupSync]);
		return new GroupSyncService($this->client, $this->groupManager, $this->logger);
	}

	private const ENTRA = [
		'claim' => 'roles',
		'map' => ['Lehrkraft' => 'Lehrkräfte', 'Verwaltung' => 'Verwaltung', 'Schulleitung' => 'Schulleitung'],
	];

	public function testOffWithoutClaimOrMapping(): void {
		self::assertFalse($this->service([])->enabled());
		self::assertFalse($this->service(['claim' => 'roles', 'map' => []])->enabled());
	}

	public function testOnWithClaimAndMapping(): void {
		self::assertTrue($this->service(self::ENTRA)->enabled());
	}

	public function testRolesFromTheIdTokenJoinTheMappedGroups(): void {
		$this->gruppe('Lehrkräfte', false);
		$this->gruppe('Verwaltung', false);
		$this->gruppe('Schulleitung', false);

		$ergebnis = $this->service(self::ENTRA)->sync($this->user, (object)['roles' => ['Lehrkraft', 'Unbekannt']], null);

		self::assertSame(['Lehrkräfte'], $ergebnis['added']);
		self::assertSame([], $ergebnis['removed']);
		self::assertSame(['Lehrkräfte' => true, 'Verwaltung' => false, 'Schulleitung' => false], $this->mitglied);
	}

	public function testRevokedRoleLeavesTheGroupOthersStay(): void {
		$this->gruppe('Lehrkräfte', true);
		$this->gruppe('Verwaltung', true);
		$this->gruppe('Schulleitung', false);
		// Nicht in der Zuordnung: wird nie gefragt, bleibt also, wie es ist.
		$this->gruppe('Fachschaft Mathematik', true);

		$ergebnis = $this->service(self::ENTRA)->sync($this->user, (object)['roles' => ['Verwaltung']], null);

		self::assertSame([], $ergebnis['added']);
		self::assertSame(['Lehrkräfte'], $ergebnis['removed']);
		self::assertTrue($this->mitglied['Verwaltung']);
		self::assertTrue($this->mitglied['Fachschaft Mathematik']);
	}

	public function testMissingClaimMeansNoRole(): void {
		// Entra lässt "roles" weg, wenn keine Rolle zugewiesen ist.
		$this->gruppe('Lehrkräfte', true);
		$this->gruppe('Verwaltung', false);
		$this->gruppe('Schulleitung', false);

		$ergebnis = $this->service(self::ENTRA)->sync($this->user, (object)['sub' => 'x'], (object)['email' => 'a@example.org']);

		self::assertSame(['Lehrkräfte'], $ergebnis['removed']);
	}

	public function testUserInfoIsUsedWhenTheIdTokenHasNoClaim(): void {
		$this->gruppe('Lehrkräfte', false);
		$this->gruppe('Verwaltung', false);
		$this->gruppe('Schulleitung', false);

		$ergebnis = $this->service(self::ENTRA)->sync($this->user, (object)['sub' => 'x'], (object)['roles' => 'Schulleitung']);

		self::assertSame(['Schulleitung'], $ergebnis['added']);
	}

	public function testNestedClaimLikeKeycloak(): void {
		$this->gruppe('Lehrkräfte', false);

		$ergebnis = $this->service(['claim' => 'realm_access.roles', 'map' => ['teacher' => 'Lehrkräfte']])
			->sync($this->user, (object)['realm_access' => (object)['roles' => ['teacher', 'offline_access']]], null);

		self::assertSame(['Lehrkräfte'], $ergebnis['added']);
	}

	public function testMissingGroupIsReportedAndNotCreated(): void {
		$this->gruppe('Lehrkräfte', false);
		$this->groupManager->expects(self::never())->method('createGroup');
		$this->logger->expects(self::once())->method('warning')
			->with(self::stringContains('Verwaltung'));

		$ergebnis = $this->service(['claim' => 'roles', 'map' => ['Lehrkraft' => 'Lehrkräfte', 'Verwaltung' => 'Verwaltung']])
			->sync($this->user, (object)['roles' => ['Lehrkraft', 'Verwaltung']], null);

		self::assertSame(['Lehrkräfte'], $ergebnis['added']);
		self::assertSame(['Verwaltung'], $ergebnis['missing']);
	}

	public function testTwoValuesForOneGroupAreOneMembership(): void {
		$this->gruppe('Kollegium', false);

		$ergebnis = $this->service(['claim' => 'roles', 'map' => ['Lehrkraft' => 'Kollegium', 'Referendar' => 'Kollegium']])
			->sync($this->user, (object)['roles' => ['Lehrkraft', 'Referendar']], null);

		self::assertSame(['Kollegium'], $ergebnis['added']);
	}

	public function testNothingHappensWhenSwitchedOff(): void {
		$this->groupManager->expects(self::never())->method('get');

		$ergebnis = $this->service([])->sync($this->user, (object)['roles' => ['Lehrkraft']], null);

		self::assertSame(['added' => [], 'removed' => [], 'missing' => []], $ergebnis);
	}
}
