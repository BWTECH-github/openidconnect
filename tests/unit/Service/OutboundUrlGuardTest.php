<?php
/**
 * @copyright Copyright (c) 2026, BW-Tech GmbH
 * @license GPL-2.0
 */

namespace OCA\OpenIdConnect\Tests\Unit\Service;

use OCA\OpenIdConnect\ProviderRequestException;
use OCA\OpenIdConnect\Service\OutboundUrlGuard;
use OCP\IConfig;
use PHPUnit\Framework\TestCase;

/**
 * Ausgehende Anfragen an den Anbieter im SaaS-Betrieb nur an öffentliche
 * https-Ziele (Audit 05.12.2026, SSRF über provider-url und /config).
 */
class OutboundUrlGuardTest extends TestCase {
	private function guard(?bool $restrict, array $dns = []): OutboundUrlGuard {
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValue')->willReturnCallback(
			static fn ($key, $default = '') => $key === OutboundUrlGuard::SYSTEM_KEY ? $restrict : $default
		);
		return new OutboundUrlGuard($config, static fn (string $host): array => $dns[$host] ?? []);
	}

	public function testOffChangesNothing(): void {
		self::assertSame([], $this->guard(false)->requestOptions('http://10.0.0.5:9200/_search'));
	}

	public function testPublicHttpsTargetIsPinnedWithoutRedirects(): void {
		$optionen = $this->guard(true, ['login.example.org' => ['20.190.160.1']])->requestOptions('https://login.example.org/tenant/v2.0/.well-known/openid-configuration');

		self::assertFalse($optionen['allow_redirects']);
		self::assertSame(['login.example.org:443:20.190.160.1'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public function testPublicHttpTargetWorksAsBefore(): void {
		$optionen = $this->guard(true, ['idp.example.org' => ['20.190.160.1']])->requestOptions('http://idp.example.org/auth');
		self::assertSame(['idp.example.org:80:20.190.160.1'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public static function verboteneZiele(): array {
		return [
			'anderes Schema' => ['ftp://login.example.org/', ['login.example.org' => ['20.190.160.1']]],
			'privates Netz' => ['https://idp.intern/', ['idp.intern' => ['10.0.0.5']]],
			'Loopback als IP' => ['https://127.0.0.1:8443/', []],
			'Link-local (Metadaten)' => ['https://169.254.169.254/latest/', []],
			'CGNAT' => ['https://idp.example.org/', ['idp.example.org' => ['100.64.1.2']]],
			'IPv6 ULA' => ['https://[fd00::1]/', []],
			'IPv4 in IPv6' => ['https://[::ffff:192.168.1.10]/', []],
			'eine von mehreren Adressen intern' => ['https://idp.example.org/', ['idp.example.org' => ['20.190.160.1', '192.168.0.9']]],
			'nicht auflösbar' => ['https://unbekannt.example.invalid/', []],
			'Zugangsdaten in der Adresse' => ['https://user:pw@login.example.org/', ['login.example.org' => ['20.190.160.1']]],
		];
	}

	/**
	 * @dataProvider verboteneZiele
	 */
	public function testForbiddenTargets(string $url, array $dns): void {
		$this->expectException(ProviderRequestException::class);
		$this->guard(true, $dns)->requestOptions($url);
	}

	public function testPublicIpv6IsAllowed(): void {
		$optionen = $this->guard(true, ['idp.example.org' => ['2606:4700::1111']])->requestOptions('https://idp.example.org:8443/');
		self::assertSame(['idp.example.org:8443:[2606:4700::1111]'], $optionen['curl'][CURLOPT_RESOLVE]);
	}
}
