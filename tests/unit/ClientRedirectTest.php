<?php
/**
 * @copyright Copyright (c) 2026, BW-Tech GmbH
 * @license GPL-2.0
 */

namespace OCA\OpenIdConnect\Tests\Unit;

use OC\Memcache\ArrayCache;
use OCA\OpenIdConnect\Client;
use OCA\OpenIdConnect\ProviderRequestException;
use OCP\Http\Client\IClient;
use OCP\Http\Client\IClientService;
use OCP\Http\Client\IResponse;
use OCP\ICacheFactory;
use OCP\IConfig;
use OCP\ILogger;
use OCP\ISession;
use OCP\IURLGenerator;
use PHPUnit\Framework\MockObject\MockObject;
use Test\TestCase;

/**
 * Mit Wächter (SaaS) folgt Client::fetchURL() Umleitungen selbst und prüft
 * jede Station wie die erste.
 */
class ClientRedirectTest extends TestCase {
	// öffentliche Adresse als IP, damit der Test kein DNS braucht
	private const PROVIDER = 'https://93.184.216.34';

	/** @var MockObject | IClient */
	private $http;
	/** @var MockObject | ILogger */
	private $logger;
	private Client $client;
	private ArrayCache $cache;

	protected function setUp(): void {
		parent::setUp();
		$this->http = $this->createMock(IClient::class);
		$this->logger = $this->createMock(ILogger::class);
		$this->cache = new ArrayCache('');
		$this->client = $this->neuerClient();
	}

	private function neuerClient(): Client {
		$config = $this->createMock(IConfig::class);
		$config->method('getAppValue')->willReturn(\json_encode([
			'provider-url' => self::PROVIDER,
			'client-id' => 'owncloud-client',
			'client-secret' => 'secret',
		]));
		$config->method('getSystemValue')->willReturnCallback(static fn ($key, $default = '') => $key === 'openid-connect.restrict-outbound' ? true : $default);
		$clientService = $this->createMock(IClientService::class);
		$clientService->method('newClient')->willReturn($this->http);
		$cacheFactory = $this->createMock(ICacheFactory::class);
		$cacheFactory->method('isAvailable')->willReturn(true);
		$cacheFactory->method('create')->willReturn($this->cache);
		return new Client($config, $this->createMock(IURLGenerator::class), $this->createMock(ISession::class), $this->logger, $clientService, $cacheFactory);
	}

	private function response(int $status, string $body, string $location = ''): IResponse {
		$response = $this->createMock(IResponse::class);
		$response->method('getStatusCode')->willReturn($status);
		$response->method('getBody')->willReturn($body);
		$response->method('getHeader')->willReturnCallback(static fn ($name) => \strcasecmp($name, 'Location') === 0 ? $location : '');
		return $response;
	}

	public function testRedirectToThePublicProviderIsFollowed(): void {
		$aufrufe = [];
		$this->http->method('get')->willReturnCallback(function (string $url, array $optionen) use (&$aufrufe) {
			$aufrufe[] = [$url, $optionen];
			return \count($aufrufe) === 1
				? $this->response(302, '', '/realms/schule/.well-known/openid-configuration')
				: $this->response(200, '{"issuer":"https://93.184.216.34/realms/schule"}');
		});

		self::assertSame('https://93.184.216.34/realms/schule', $this->client->getWellKnownConfig()->issuer);
		self::assertCount(2, $aufrufe);
		self::assertSame('https://93.184.216.34/realms/schule/.well-known/openid-configuration', $aufrufe[1][0]);
		self::assertFalse($aufrufe[1][1]['allow_redirects']);
		self::assertSame(5, $aufrufe[1][1]['connect_timeout']);
		// IP als Host: nichts zu binden
		self::assertArrayNotHasKey('curl', $aufrufe[1][1]);
	}

	public function testRedirectToAnInternalAddressIsRefused(): void {
		$this->http->expects(self::once())->method('get')->willReturn($this->response(302, '', 'http://10.0.0.5:9200/_cat/indices'));
		$this->logger->expects(self::once())->method('warning')->with(self::stringContains('refused'));

		$this->expectException(ProviderRequestException::class);
		$this->client->getWellKnownConfig();
	}

	public function testAuthorizationIsNotSentToAnotherHost(): void {
		$aufrufe = [];
		$this->http->method('get')->willReturnCallback(function (string $url, array $optionen) use (&$aufrufe) {
			$aufrufe[] = $optionen['headers'];
			return \count($aufrufe) === 1 ? $this->response(302, '', 'https://93.184.216.35/userinfo') : $this->response(200, '{}');
		});
		$methode = new \ReflectionMethod(Client::class, 'fetchURL');
		$methode->invoke($this->client, self::PROVIDER . '/userinfo', null, ['Authorization: Bearer geheim', 'Accept: application/json']);

		self::assertSame('Bearer geheim', $aufrufe[0]['Authorization']);
		self::assertArrayNotHasKey('Authorization', $aufrufe[1]);
		self::assertSame('application/json', $aufrufe[1]['Accept']);
	}

	public function testFailedDiscoveryIsRememberedForAMinute(): void {
		$this->http->expects(self::once())->method('get')->willReturn($this->response(302, '', 'http://10.0.0.5/'));
		try {
			$this->client->getWellKnownConfig();
			self::fail('erwartet: abgelehnt');
		} catch (ProviderRequestException) {
		}
		// neue Anfrage (neuer Client), gleicher Cache: kein zweiter Abruf
		$this->expectException(ProviderRequestException::class);
		$this->neuerClient()->getWellKnownConfig();
	}
}
