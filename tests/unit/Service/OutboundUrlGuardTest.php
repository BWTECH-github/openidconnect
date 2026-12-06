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
 * Ziele (Audit 05.12.2026, SSRF über provider-url und /config).
 */
class OutboundUrlGuardTest extends TestCase {
	/**
	 * @param mixed $restrict Wert von 'openid-connect.restrict-outbound'
	 */
	private function guard($restrict, array $dns = [], $allow = []): OutboundUrlGuard {
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValue')->willReturnCallback(
			static function ($key, $default = '') use ($restrict, $allow) {
				if ($key === OutboundUrlGuard::SYSTEM_KEY) {
					return $restrict;
				}
				if ($key === OutboundUrlGuard::ALLOW_KEY) {
					return $allow;
				}
				return $default;
			}
		);
		return new OutboundUrlGuard($config, static fn (string $host): array => $dns[$host] ?? []);
	}

	public function testOffChangesNothing(): void {
		self::assertSame([], $this->guard(false)->requestOptions('http://10.0.0.5:9200/_search'));
	}

	public function testSwitchAsStringFromOcc(): void {
		self::assertFalse($this->guard('false')->enforced());
		self::assertTrue($this->guard('true')->enforced());
		self::assertTrue($this->guard('1')->enforced());
	}

	public function testPublicHttpsTargetIsPinnedWithoutRedirects(): void {
		$optionen = $this->guard(true, ['login.example.org' => ['20.190.160.1']])->requestOptions('https://login.example.org/tenant/v2.0/.well-known/openid-configuration');

		self::assertFalse($optionen['allow_redirects']);
		self::assertSame(['login.example.org:443:20.190.160.1'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public function testAllAddressesArePinned(): void {
		$optionen = $this->guard(true, ['idp.example.org' => ['20.190.160.1', '20.190.160.2', '2606:4700::1111']])->requestOptions('https://idp.example.org/');
		self::assertSame(['idp.example.org:443:20.190.160.1,20.190.160.2,[2606:4700::1111]'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public function testTrailingDotIsPinnedAsWritten(): void {
		$optionen = $this->guard(true, ['login.example.org' => ['20.190.160.1']])->requestOptions('https://login.example.org./x');
		self::assertSame(['login.example.org.:443:20.190.160.1'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public function testPublicHttpTargetWorksAsBefore(): void {
		$optionen = $this->guard(true, ['idp.example.org' => ['20.190.160.1']])->requestOptions('http://idp.example.org/auth');
		self::assertSame(['idp.example.org:80:20.190.160.1'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public function testPublicIpAsHostNeedsNoPin(): void {
		// curl bräche mit einem RESOLVE-Eintrag für ein IPv6-Literal ab
		self::assertSame(['allow_redirects' => false], $this->guard(true)->requestOptions('https://[2606:4700::1111]:8443/'));
		self::assertSame(['allow_redirects' => false], $this->guard(true)->requestOptions('https://20.190.160.1/'));
	}

	public function testPublicIpv6IsAllowed(): void {
		$optionen = $this->guard(true, ['idp.example.org' => ['2606:4700::1111']])->requestOptions('https://idp.example.org:8443/');
		self::assertSame(['idp.example.org:8443:[2606:4700::1111]'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public function testOperatorAllowsInternalHost(): void {
		$optionen = $this->guard(true, ['idp.intern' => ['10.0.0.5']], ['idp.intern'])->requestOptions('https://idp.intern/realms/x');
		self::assertSame(['idp.intern:443:10.0.0.5'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public function testOperatorAllowsInternalNetwork(): void {
		$optionen = $this->guard(true, ['idp.intern' => ['10.20.1.2']], ['10.20.0.0/16'])->requestOptions('https://idp.intern/');
		self::assertSame(['idp.intern:443:10.20.1.2'], $optionen['curl'][CURLOPT_RESOLVE]);
	}

	public function testAllowedNetworkMustCoverEveryAddress(): void {
		$this->expectException(ProviderRequestException::class);
		$this->guard(true, ['idp.intern' => ['10.20.1.2', '192.168.0.9']], ['10.20.0.0/16'])->requestOptions('https://idp.intern/');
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
			'IPv4-kompatibel' => ['https://[::7f00:1]/', []],
			'NAT64' => ['https://[64:ff9b::7f00:1]/', []],
			'6to4' => ['https://[2002:7f00:1::1]/', []],
			'Multicast v6' => ['https://[ff02::1]/', []],
			'Dezimalzahl als Host' => ['https://2130706433/', ['2130706433' => ['20.190.160.1']]],
			'Hex als Host' => ['https://0x7f.1/', ['0x7f.1' => ['20.190.160.1']]],
			'Kurzform' => ['https://127.1/', ['127.1' => ['20.190.160.1']]],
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

	public function testRefusalNamesTheHost(): void {
		try {
			$this->guard(true, ['idp.intern' => ['10.0.0.5']])->requestOptions('https://idp.intern/');
			self::fail('erwartet: abgelehnt');
		} catch (ProviderRequestException $e) {
			self::assertStringContainsString('idp.intern', $e->getPrevious()->getMessage());
			self::assertStringContainsString('10.0.0.5', $e->getPrevious()->getMessage());
		}
	}
}
