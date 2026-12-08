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

namespace OCA\OpenIdConnect\Tests\Unit\Service;

use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Psr7\Request;
use OC\User\LoginException;
use OCA\OpenIdConnect\Client;
use OCA\OpenIdConnect\Service\AutoProvisioningService;
use OCA\OpenIdConnect\Service\OutboundUrlGuard;
use OCP\Http\Client\IClient;
use OCP\Http\Client\IClientService;
use OCP\Http\Client\IResponse;
use OCP\IAvatar;
use OCP\IAvatarManager;
use OCP\IGroup;
use OCP\IGroupManager;
use OCP\ILogger;
use OCP\IUser;
use OCP\IUserManager;
use OCP\Security\ISecureRandom;
use OCP\User\NotPermittedActionException;
use PHPUnit\Framework\MockObject\MockObject;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Test\TestCase;

class AutoProvisioningServiceTest extends TestCase {
	/**
	 * @var IUserManager|MockObject
	 */
	private $userManager;
	/**
	 * @var IGroupManager|MockObject
	 */
	private $groupManager;
	/**
	 * @var IAvatarManager|MockObject
	 */
	private $avatarManager;
	/**
	 * @var Client|MockObject
	 */
	private $client;
	/**
	 * @var AutoProvisioningService
	 */
	private $autoProvisioningService;
	/**
	 * @var IClientService|MockObject
	 */
	private $clientService;
	
	protected function setUp(): void {
		parent::setUp();
		$this->userManager = $this->createMock(IUserManager::class);
		$this->groupManager = $this->createMock(IGroupManager::class);
		$this->avatarManager = $this->createMock(IAvatarManager::class);
		$this->clientService = $this->createMock(IClientService::class);
		$logger = $this->createMock(ILogger::class);
		$this->client = $this->createMock(Client::class);
		$secureRandom = $this->createMock(ISecureRandom::class);
		$secureRandom->method('generate')->willReturn('123456890');
		$dispatcher = $this->createMock(EventDispatcher::class);

		$this->autoProvisioningService = new AutoProvisioningService(
			$this->userManager,
			$this->groupManager,
			$this->avatarManager,
			$this->clientService,
			$logger,
			$this->client,
			$dispatcher,
			$secureRandom,
			// ohne Wächter für ausgehende Anfragen (eigener Test OutboundUrlGuardTest)
			new \OCA\OpenIdConnect\Service\OutboundUrlGuard($this->configOhneWaechter())
		);
	}

	private function configOhneWaechter(): \OCP\IConfig {
		$config = $this->createMock(\OCP\IConfig::class);
		$config->method('getSystemValue')->willReturnCallback(static fn ($key, $default = '') => $key === 'openid-connect.restrict-outbound' ? false : $default);
		return $config;
	}

	/**
	 * @dataProvider providesConfig
	 * @param bool $expected
	 * @param array|null $config
	 */
	public function testAutoProvisionEnabled(bool $expected, ?array $config = null): void {
		$this->client->method('getAutoProvisionConfig')->willReturn($config['auto-provision'] ?? []);
		self::assertEquals($expected, $this->autoProvisioningService->autoProvisioningEnabled());
	}

	public function providesConfig(): array {
		return [
			[false, null],
			[false, []],
			[false, ['auto-provision' => []]],
			[false, ['auto-provision' => ['enabled' => false]]],
			[true, ['auto-provision' => ['enabled' => true]]],
		];
	}

	/**
	 * @dataProvider providesProvisioningData
	 * @param bool $expectsUserToBeCreated
	 * @param bool $expectEmailToBeSet
	 * @param bool $expectDisplayName
	 * @param bool $expectsAvatar
	 * @param bool $expectsGroupMembership
	 * @param array $config
	 * @param object $userInfo
	 * @throws LoginException
	 * @throws NotPermittedActionException
	 */
	public function testCreateUser(
		bool $expectsUserToBeCreated,
		bool $expectEmailToBeSet,
		bool $expectDisplayName,
		bool $expectsAvatar,
		bool $expectsGroupMembership,
		array $config,
		object $userInfo
	): void {
		$this->client->method('getOpenIdConfig')->willReturn($config);
		$this->client->method('getAutoProvisionConfig')->willReturn($config['auto-provision'] ?? []);
		$this->client->method('getAutoUpdateConfig')->willReturn($config['auto-provision']['update'] ?? []);

		$idClaim = $config['search-attribute'] ?? 'email';
		$emailClaim = $this->client->getAutoProvisionConfig()['email-claim'] ?? null;
		$dnClaim = $this->client->getAutoProvisionConfig()['display-name-claim'] ?? null;
		$pictureClaim = $this->client->getAutoProvisionConfig()['picture-claim'] ?? null;

		$this->client->method('getIdentityClaim')->willReturn($idClaim);
		$this->client->method('mode')->willReturn($config['mode'] ?? 'userid');
		$this->client->method('getUserEmail')->willReturn($this->client->mode() === 'email'
			? ($idClaim ? $userInfo->{$idClaim} : '')
			: ($emailClaim ? $userInfo->{$emailClaim} : ''));
		$this->client->method('getUserDisplayName')->willReturn($dnClaim ? $userInfo->{$dnClaim} : '');
		$this->client->method('getUserPicture')->willReturn($pictureClaim ? $userInfo->{$pictureClaim} : null);

		if ($expectsUserToBeCreated) {
			$user = $this->createMock(IUser::class);
			$user->expects($expectEmailToBeSet ? self::once() : self::never())->method('setEMailAddress');
			$user->expects($expectDisplayName ? self::once() : self::never())->method('setDisplayName');
			$this->userManager->expects(self::once())->method('createUser')->willReturn($user);
			if ($expectsAvatar) {
				$resp = $this->createMock(IResponse::class);
				$resp->expects(self::once())->method('getBody')->willReturn('123456');
				$client = $this->createMock(IClient::class);
				$client->expects(self::once())->method('get')->willReturn($resp);
				$this->clientService->expects(self::once())->method('newClient')->willReturn($client);

				$avatar = $this->createMock(IAvatar::class);
				$avatar->expects(self::once())->method('set')->with('123456');
				$this->avatarManager->expects(self::once())->method('getAvatar')->willReturn($avatar);
			}
			if ($expectsGroupMembership) {
				$group = $this->createMock(IGroup::class);
				$group->expects(self::once())->method('addUser');
				$this->groupManager->expects(self::once())->method('get')->with('oidc-group')->willReturn($group);
			}
		} else {
			$this->expectException(LoginException::class);
		}
		$this->autoProvisioningService->createUser($userInfo);
	}

	/**
	 * @dataProvider providesAutoUpdateConfig
	 * @param bool $expected
	 * @param array|null $config
	 */
	public function testAutoUpdateEnabled(bool $expected, ?array $config = null): void {
		$this->client->method('getAutoProvisionConfig')->willReturn($config['auto-provision'] ?? []);
		$this->client->method('getAutoUpdateConfig')->willReturn($config['auto-provision']['update'] ?? []);
		$this->client->method('getIdentityClaim')->willReturn($config['search-attribute'] ?? 'email');
		self::assertEquals($expected, $this->autoProvisioningService->autoUpdateEnabled());
	}

	public function providesAutoUpdateConfig(): array {
		return [
			[false, null],
			[false, []],
			[false, ['auto-provision' => []]],
			[false, ['auto-provision' => ['update' => []]]],
			[false, ['auto-provision' => ['update' => ['enabled' => false]]]],
			[true, ['auto-provision' => ['update' => ['enabled' => true]]]],
		];
	}

	/**
	 * @dataProvider providesAttributeUpdates
	 * @param bool $expectException
	 * @param bool $force
	 * @param bool $expectEmailToBeSet
	 * @param bool $expectDisplayName
	 * @param bool $canChangeEmail
	 * @param bool $canChangeDN
	 * @param string $currentEmail
	 * @param string $currentDN
	 * @param array $config
	 * @param array $userInfo
	 * @return void
	 * @throws NotPermittedActionException
	 */
	public function testAutoUpdate(
		bool $expectException,
		bool $force,
		bool $expectEmailToBeSet,
		bool $expectDisplayName,
		bool $canChangeEmail,
		bool $canChangeDN,
		string $currentEmail,
		string $currentDN,
		array $config,
		array $userInfo
	): void {
		$user = $this->createMock(IUser::class);
		$this->client->method('getAutoProvisionConfig')->willReturn($this->client->getOpenIdConfig()['auto-provision'] ?? []);
		$this->client->method('getAutoUpdateConfig')->willReturn($config['auto-provision']['update'] ?? []);
		$this->client->method('getIdentityClaim')->willReturn($config['auto-provision']['search-attribute'] ?? 'email');

		$mode = $config['mode'] ?? 'userid';
		$idClaim = $config['search-attribute'] ?? 'email';
		$emailClaim = $config['auto-provision']['email-claim'] ?? null;
		$dnClaim = $config['auto-provision']['display-name-claim'] ?? null;
		$email = $mode=== 'email' ? $userInfo[$idClaim] ?? '': $userInfo[$emailClaim] ?? '';

		$this->client->method('mode')->willReturn($mode);
		$this->client->method('getUserEmail')->willReturn($email);
		$this->client->method('getUserDisplayName')->willReturn($userInfo[$dnClaim] ?? '');

		if ($expectException) {
			$this->expectException(LoginException::class);
		} else {
			$user->method('canChangeMailAddress')->willReturn($canChangeEmail);
			$user->method('canChangeDisplayName')->willReturn($canChangeDN);
			$user->method('getEMailAddress')->willReturn($currentEmail);
			$user->method('getDisplayName')->willReturn($currentDN);
			$user->expects($expectEmailToBeSet ? self::once() : self::never())->method('setEMailAddress')->with($userInfo['email'] ?? '');
			$user->expects($expectDisplayName ? self::once() : self::never())->method('setDisplayName')->with($userInfo['name'] ?? '');
		}
		$this->autoProvisioningService->updateAccountInfo($user, $userInfo, $force);
	}

	public function providesProvisioningData(): array {
		return [
			[false, false, false, false, false, [], (object)['email' => 'alice@example.net']],
			[false, false, false, false, false, ['auto-provision' => ['enabled' => true]], (object)['email' => 'alice@example.net']],
			[false, false, false, false, false, ['auto-provision' => ['enabled' => true]], (object)[]],
			[true, false, false, false, false, ['auto-provision' => ['enabled' => true]], (object)['email' => 'alice@example.net']],
			[true, true, false, false, false, ['auto-provision' => ['enabled' => true, 'email-claim' => 'email']], (object)['email' => 'alice@example.net']],
			[true, true, false, false, false, ['mode' => 'email', 'auto-provision' => ['enabled' => true]], (object)['email' => 'alice@example.net']],
			[true, false, true, false, false, ['mode' => 'userid', 'auto-provision' => ['enabled' => true, 'display-name-claim' => 'name']], (object)['email' => 'alice@example.net', 'name' => 'Alice']],
			[true, false, false, true, false, ['mode' => 'userid', 'auto-provision' => ['enabled' => true, 'picture-claim' => 'picture']], (object)['email' => 'alice@example.net', 'picture' => 'http://']],
			[true, false, false, false, true, ['mode' => 'userid', 'auto-provision' => ['enabled' => true, 'groups' => ['oidc-group']]], (object)['email' => 'alice@example.net', 'picture' => 'http://']],
			[true, false, false, false, false, ['auto-provision' => ['enabled' => true, 'provisioning-claim' => 'foo', 'provisioning-attribute' => 'bar']], (object)['email' => 'alice@example.net', 'foo' => ['bar']]],
			[false, false, false, false, false, ['auto-provision' => ['enabled' => true, 'provisioning-claim' => 'foo']], (object)['email' => 'alice@example.net', 'foo' => ['bar']]],
			[false, false, false, false, false, ['auto-provision' => ['enabled' => true, 'provisioning-claim' => 'foo']], (object)['email' => 'alice@example.net', 'foo' => 'must-be-array']],
			[false, false, false, false, false, ['auto-provision' => ['enabled' => true, 'provisioning-claim' => 'foo']], (object)['email' => 'alice@example.net', 'foo' => null]],
			[false, false, false, false, false, ['auto-provision' => ['enabled' => true, 'provisioning-claim' => 'foo']], (object)['email' => 'alice@example.net']],
		];
	}

	public function providesAttributeUpdates(): array {
		return [
			# 1. update disabled, not forced
			[true, false, false, false, false, false, '', '', [], ['email' => 'alice@example.net']],
			# 2. update disabled by config, but forced on a newly provisioned account
			[false, true, true, true, false, false, '', '', ['auto-provision' => ['enabled' => false, 'update' => ['enabled' => false], 'email-claim' => 'email', 'display-name-claim' => 'name']], ['email' => 'alice@example.net', 'name' => 'John']],
			# 3. update enabled, but missing claims in configuration
			[false, false, false, false, true, true, '', '', ['auto-provision' => ['enabled' => false, 'update'=> ['enabled'=> true]]], ['email' => 'alice@example.net', 'name' => 'John']],
			# 4. update enabled, used together with auto-provisioning mode
			[false, false, true, true, true, true, '', '', ['auto-provision' => ['enabled' => true, 'display-name-claim' => 'name', 'email-claim' => 'email', 'update' => ['enabled' => true]]], ['email' => 'alice@example.net', 'name' => 'John']],
			# 5. update enabled, used without auto-provisioning mode
			[false, false, true, true, true, true, '', '', ['auto-provision' => ['enabled' => false, 'update' => ['enabled' => true], 'display-name-claim' => 'name', 'email-claim' => 'email']], ['email' => 'alice@example.net', 'name' => 'John']],
			# 6. not updating if attributes are missing in userInfo
			[false, false, false, false, true, true, 'alice@example.net', 'John', [ 'auto-provision' => ['enabled' => true, 'display-name-claim' => 'name', 'email-claim' => 'email', 'update' => ['enabled' => true]]], []],
			# 7. not updating email if not allowed by user's backend
			[false, false, false, true, false, true, '', '', [ 'auto-provision' => ['enabled' => true, 'display-name-claim' => 'name', 'email-claim' => 'email', 'update' => ['enabled' => true]]], ['email' => 'alice@example.net', 'name' => 'John']],
			# 8. not updating display name if not allowed by user's backend
			[false, false, true, false, true, false, '', '', [ 'auto-provision' => ['enabled' => true, 'display-name-claim' => 'name', 'email-claim' => 'email', 'update' => ['enabled' => true]]], ['email' => 'alice@example.net', 'name' => 'John']],
			# 9. not updating if nothing changed
			[false, false, false, false, true, true, 'alice@example.net', 'John', [ 'auto-provision' => ['enabled' => true, 'display-name-claim' => 'name', 'email-claim' => 'email', 'update' => ['enabled' => true]]], ['email' => 'alice@example.net', 'name' => 'John']]
		];
	}

	// --- Profilbild aus dem Claim ----------------------------------------------------

	/**
	 * HTTP-Client wie der des Kerns: curl schreibt die Antwort in den Puffer aus
	 * 'sink' und bricht ab (Fehler 23), sobald der Puffer weniger annimmt.
	 * Mit 'stream' nähme Guzzle seinen Stream-Handler, der die curl-Optionen der
	 * Prüfung (CURLOPT_RESOLVE) übergeht.
	 *
	 * @param list<array{0: int, 1: string, 2?: string}> $responses Status, Inhalt, Location
	 * @param list<array<string, mixed>> $requests Adresse und Optionen jeder Anfrage
	 * @param bool $curl false: wie ein Handler ohne curl, der still aufhört
	 */
	private function pictureServer(array $responses, array &$requests, bool $curl = true): void {
		$client = $this->createMock(IClient::class);
		$client->method('get')->willReturnCallback(function (string $url, array $options) use (&$responses, &$requests, $curl): IResponse {
			self::assertEmpty($options['stream'] ?? null, 'stream geht am Stream-Handler vorbei an curl');
			self::assertArrayHasKey('sink', $options);
			$requests[] = ['url' => $url] + $options;
			[$status, $body, $location] = \array_shift($responses) + [2 => ''];
			foreach (\str_split($body, 1024 * 1024) as $chunk) {
				if ($options['sink']->write($chunk) !== \strlen($chunk)) {
					if (!$curl) {
						break;
					}
					throw new RequestException('cURL error 23: Failure writing output to destination', new Request('GET', $url));
				}
			}
			$options['sink']->rewind();
			$response = $this->createMock(IResponse::class);
			$response->method('getStatusCode')->willReturn($status);
			$response->method('getHeader')->willReturnCallback(static fn (string $name): string => \strcasecmp($name, 'Location') === 0 ? $location : '');
			$response->method('getBody')->willReturn($options['sink']->getContents());
			return $response;
		});
		$this->clientService->method('newClient')->willReturn($client);
	}

	private function downloadPicture(AutoProvisioningService $service, string $url): string {
		return (new \ReflectionMethod(AutoProvisioningService::class, 'downloadPicture'))->invoke($service, $url);
	}

	/**
	 * Wie im SaaS-Betrieb: nur öffentliche Ziele, an die geprüften Adressen gebunden
	 */
	private function serviceWithOutboundCheck(): AutoProvisioningService {
		$config = $this->createMock(\OCP\IConfig::class);
		$config->method('getSystemValue')->willReturnCallback(static fn ($key, $default = '') => $key === OutboundUrlGuard::SYSTEM_KEY ? true : $default);
		return new AutoProvisioningService(
			$this->userManager,
			$this->groupManager,
			$this->avatarManager,
			$this->clientService,
			$this->createMock(ILogger::class),
			$this->client,
			$this->createMock(EventDispatcher::class),
			$this->createMock(ISecureRandom::class),
			new OutboundUrlGuard($config, static fn (string $host): array => $host === 'bilder.example.org' ? ['20.190.160.1'] : [])
		);
	}

	public function testPictureIsLoadedFromTheCheckedAddress(): void {
		$requests = [];
		$this->pictureServer([[200, 'bild']], $requests);

		$picture = $this->downloadPicture($this->serviceWithOutboundCheck(), 'https://bilder.example.org/a.png');

		self::assertSame('bild', $picture);
		self::assertSame(['bilder.example.org:443:20.190.160.1'], $requests[0]['curl'][CURLOPT_RESOLVE]);
	}

	public function testRedirectedPictureStartsWithAnEmptyBuffer(): void {
		$requests = [];
		$this->pictureServer([[302, 'Weitergeleitet', '/b.png'], [200, 'bild']], $requests);

		$picture = $this->downloadPicture($this->serviceWithOutboundCheck(), 'https://bilder.example.org/a.png');

		self::assertSame('bild', $picture);
		self::assertSame('https://bilder.example.org/b.png', $requests[1]['url']);
		self::assertSame(['bilder.example.org:443:20.190.160.1'], $requests[1]['curl'][CURLOPT_RESOLVE]);
	}

	public function testRedirectedPictureWithoutOutboundCheckStartsWithAnEmptyBuffer(): void {
		// Folgte Guzzle selbst, schriebe es beide Antworten in denselben Puffer
		$requests = [];
		$this->pictureServer([[302, 'Weitergeleitet', 'https://cdn.example.org/b.png'], [200, 'bild']], $requests);

		$picture = $this->downloadPicture($this->autoProvisioningService, 'https://bilder.example.org/a.png');

		self::assertSame('bild', $picture);
		self::assertFalse($requests[0]['allow_redirects']);
		self::assertSame('https://cdn.example.org/b.png', $requests[1]['url']);
	}

	public function testPictureOfFiveMegabytesIsAccepted(): void {
		$requests = [];
		$this->pictureServer([[200, \str_repeat('x', 5 * 1024 * 1024)]], $requests);

		$picture = $this->downloadPicture($this->autoProvisioningService, 'https://bilder.example.org/a.png');

		self::assertSame(5 * 1024 * 1024, \strlen($picture));
	}

	public function testLargerPictureIsCutOffWhileLoading(): void {
		$requests = [];
		$this->pictureServer([[200, \str_repeat('x', 6 * 1024 * 1024)]], $requests);

		try {
			$this->downloadPicture($this->autoProvisioningService, 'https://bilder.example.org/gross.png');
			self::fail('erwartet: Abbruch beim Laden');
		} catch (\RuntimeException $e) {
			self::assertSame('Profile picture is larger than 5 MB', $e->getMessage());
			self::assertInstanceOf(RequestException::class, $e->getPrevious());
		}
		self::assertSame(5 * 1024 * 1024, $requests[0]['sink']->getSize());
	}

	public function testLargerPictureIsRefusedWhenTheBufferWasOnlyCut(): void {
		$requests = [];
		$this->pictureServer([[200, \str_repeat('x', 6 * 1024 * 1024)]], $requests, false);

		$this->expectException(\RuntimeException::class);
		$this->expectExceptionMessage('Profile picture is larger than 5 MB');

		$this->downloadPicture($this->autoProvisioningService, 'https://bilder.example.org/gross.png');
	}
}
