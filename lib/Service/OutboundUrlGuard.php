<?php
/**
 * @copyright Copyright (c) 2026, BW-Tech GmbH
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

namespace OCA\OpenIdConnect\Service;

use OCA\OpenIdConnect\ProviderRequestException;
use OCP\IConfig;

/**
 * Ausgehende Anfragen an den Anbieter (Discovery, JWKS, Token, Userinfo,
 * Introspection, Profilbild) im SaaS-Betrieb nur an öffentliche Ziele.
 *
 * Ein Kunden-Admin konnte als Anbieter-Adresse ein internes Ziel eintragen;
 * das öffentliche /apps/openidconnect/config holte es vom gemeinsamen
 * Webknoten und gab JSON-Antworten zurück (Audit 05.12.2026). Im SaaS-Build
 * (lib/private/Saas vorhanden, 'bwtech.saas.enabled' nicht false) gilt daher:
 * http oder https, der Name muss ausschließlich auf öffentliche Adressen
 * zeigen, die Verbindung geht an genau die geprüfte Adresse (kein zweites
 * DNS). Umleitungen folgt Client::fetchURL() selbst, jede Station wird
 * genauso geprüft. Selbst betriebene Installationen erreichen ihren Anbieter
 * weiter auch im eigenen Netz; mit 'openid-connect.restrict-outbound'
 * (true/false) in der config.php lässt sich das in beide Richtungen festlegen.
 */
class OutboundUrlGuard {
	public const SYSTEM_KEY = 'openid-connect.restrict-outbound';

	/** Bereiche, die FILTER_FLAG_NO_PRIV_RANGE/NO_RES_RANGE nicht kennen */
	private const GESPERRT_V4 = [
		['100.64.0.0', 10],
		['192.0.0.0', 24],
		['198.18.0.0', 15],
		['224.0.0.0', 4],
	];

	/** @var (callable(string): list<string>)|null Namensauflösung, in Tests ersetzbar */
	private $aufloeser;

	public function __construct(
		private readonly IConfig $config,
		?callable $aufloeser = null,
	) {
		$this->aufloeser = $aufloeser;
	}

	public function enforced(): bool {
		$wert = $this->config->getSystemValue(self::SYSTEM_KEY, null);
		if (\is_bool($wert)) {
			return $wert;
		}
		return \class_exists('OC\Saas\OperatorSettingsPolicy')
			&& $this->config->getSystemValue('bwtech.saas.enabled', true) === true;
	}

	/**
	 * Prüft ein Ziel und liefert die Optionen für den HTTP-Client des Kerns:
	 * ohne Durchsetzung leer, sonst ohne automatische Umleitungen und an die
	 * geprüfte Adresse gebunden (CURLOPT_RESOLVE), damit ein zweites DNS keine
	 * andere liefert.
	 *
	 * @return array<string, mixed>
	 * @throws ProviderRequestException
	 */
	public function requestOptions(string $url): array {
		if (!$this->enforced()) {
			return [];
		}
		$teile = \parse_url($url);
		$schema = \strtolower((string)($teile['scheme'] ?? ''));
		$host = \trim((string)($teile['host'] ?? ''), '[]');
		if (!\in_array($schema, ['https', 'http'], true) || $host === '' || isset($teile['user']) || isset($teile['pass'])) {
			throw new ProviderRequestException(new \RuntimeException('Only http(s) URLs of public hosts are allowed for the OpenID Connect provider.'));
		}
		$port = (int)($teile['port'] ?? ($schema === 'https' ? 443 : 80));
		$adressen = \filter_var($host, FILTER_VALIDATE_IP) !== false ? [$host] : $this->aufloesen($host);
		if ($adressen === []) {
			throw new ProviderRequestException(new \RuntimeException('The host of the OpenID Connect provider could not be resolved.'));
		}
		foreach ($adressen as $ip) {
			if (!self::isPublic($ip)) {
				throw new ProviderRequestException(new \RuntimeException('The OpenID Connect provider must not point to an internal address.'));
			}
		}
		$eintrag = $host . ':' . $port . ':' . (\str_contains($adressen[0], ':') ? '[' . $adressen[0] . ']' : $adressen[0]);
		return [
			'allow_redirects' => false,
			'curl' => [CURLOPT_RESOLVE => [$eintrag]],
		];
	}

	public static function isPublic(string $ip): bool {
		if (\filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
			return false;
		}
		// IPv4 in IPv6 (::ffff:10.0.0.1) wie IPv4 prüfen
		if (\preg_match('/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i', $ip, $m)) {
			return self::isPublic($m[1]);
		}
		if (\filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
			$zahl = \ip2long($ip);
			foreach (self::GESPERRT_V4 as [$netz, $laenge]) {
				$maske = -1 << (32 - $laenge);
				if (($zahl & $maske) === (\ip2long($netz) & $maske)) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * @return list<string>
	 */
	private function aufloesen(string $host): array {
		if ($this->aufloeser !== null) {
			return ($this->aufloeser)($host);
		}
		$adressen = [];
		foreach (@\dns_get_record($host, DNS_A | DNS_AAAA) ?: [] as $eintrag) {
			if (isset($eintrag['ip'])) {
				$adressen[] = (string)$eintrag['ip'];
			} elseif (isset($eintrag['ipv6'])) {
				$adressen[] = (string)$eintrag['ipv6'];
			}
		}
		if ($adressen === []) {
			$v4 = @\gethostbynamel($host);
			$adressen = \is_array($v4) ? $v4 : [];
		}
		return \array_values(\array_unique($adressen));
	}
}
