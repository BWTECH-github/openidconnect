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
 * zeigen, die Verbindung geht nur an die geprüften Adressen (kein zweites
 * DNS). Umleitungen folgt Client::fetchURL() selbst, jede Station wird
 * genauso geprüft.
 *
 * Selbst betriebene Installationen erreichen ihren Anbieter weiter auch im
 * eigenen Netz. In der config.php:
 * - 'openid-connect.restrict-outbound' => true|false legt die Prüfung in
 *   beide Richtungen fest;
 * - 'openid-connect.outbound-allow' => ['idp.intern.example', '10.20.0.0/16']
 *   erlaubt einzelne Hosts oder Netze trotz Prüfung (Anbieter im eigenen
 *   Rechenzentrum oder per VPN).
 */
class OutboundUrlGuard {
	public const SYSTEM_KEY = 'openid-connect.restrict-outbound';
	public const ALLOW_KEY = 'openid-connect.outbound-allow';

	/** IPv4-Bereiche, die FILTER_FLAG_GLOBAL_RANGE durchlässt */
	private const GESPERRT_V4 = [
		['100.64.0.0', 10],
		['198.18.0.0', 15],
		['224.0.0.0', 4],
	];

	/**
	 * IPv6-Präfixe, die FILTER_FLAG_GLOBAL_RANGE als global durchlässt, die
	 * aber auf IPv4 oder intern zeigen können: IPv4-kompatibel (::/96, etwa
	 * ::7f00:1), NAT64, 6to4, site-local, Multicast.
	 */
	private const GESPERRT_V6 = [
		['::', 96],
		['64:ff9b::', 96],
		['64:ff9b:1::', 48],
		['2002::', 16],
		['fec0::', 10],
		['ff00::', 8],
	];

	/** @var (callable(string): list<string>)|null Namensauflösung, in Tests ersetzbar */
	private $aufloeser;

	public function __construct(
		private readonly IConfig $config,
		?callable $aufloeser = null,
	) {
		$this->aufloeser = $aufloeser;
	}

	/**
	 * SaaS-Build von owncloud.online: nur dort gibt es lib/private/Saas.
	 */
	public static function saasBuild(IConfig $config): bool {
		return \class_exists('OC\Saas\OperatorSettingsPolicy')
			&& $config->getSystemValue('bwtech.saas.enabled', true) === true;
	}

	public function enforced(): bool {
		$wert = $this->config->getSystemValue(self::SYSTEM_KEY, null);
		if (\is_bool($wert)) {
			return $wert;
		}
		// occ config:system:set ohne --type boolean speichert eine Zeichenkette
		if (\is_string($wert) || \is_int($wert)) {
			$text = \strtolower(\trim((string)$wert));
			if (\in_array($text, ['1', 'true', 'yes', 'on'], true)) {
				return true;
			}
			if (\in_array($text, ['0', 'false', 'no', 'off'], true)) {
				return false;
			}
		}
		return self::saasBuild($this->config);
	}

	/**
	 * Prüft ein Ziel und liefert die Optionen für den HTTP-Client des Kerns:
	 * ohne Durchsetzung leer, sonst ohne automatische Umleitungen und an die
	 * geprüften Adressen gebunden (CURLOPT_RESOLVE), damit ein zweites DNS
	 * keine andere liefert.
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
		$roh = \trim((string)($teile['host'] ?? ''), '[]');
		// Der Eintrag für CURLOPT_RESOLVE muss den Host so nennen wie die Adresse
		$schlusspunkt = \str_ends_with($roh, '.') ? '.' : '';
		$host = \rtrim($roh, '.');
		if (!\in_array($schema, ['https', 'http'], true) || $host === '' || isset($teile['user']) || isset($teile['pass'])) {
			throw self::refused('only http(s) URLs of public hosts are allowed', $host);
		}
		$port = (int)($teile['port'] ?? ($schema === 'https' ? 443 : 80));
		$optionen = ['allow_redirects' => false];

		if (\filter_var($host, FILTER_VALIDATE_IP) !== false) {
			// IP als Host: curl löst nichts auf, also nichts zu binden
			if (!$this->allowed($host, [$host]) && !self::isPublic($host)) {
				throw self::refused('the address is internal', $host);
			}
			return $optionen;
		}
		if (self::endsInNumber($host)) {
			// 2130706433, 0177.0.0.1, 0x7f.1, 127.1: curl macht daraus eine IPv4
			// und übergeht CURLOPT_RESOLVE
			throw self::refused('numeric host names are not allowed', $host);
		}
		$ascii = self::asciiHost($host);
		if ($ascii === null) {
			throw self::refused('the host name is invalid', $host);
		}
		$adressen = $this->aufloesen($ascii);
		if ($adressen === []) {
			throw self::refused('the host could not be resolved', $host);
		}
		if (!$this->allowed($ascii, $adressen)) {
			foreach ($adressen as $ip) {
				if (!self::isPublic($ip)) {
					throw self::refused('the host points to an internal address (' . $ip . ')', $host);
				}
			}
		}
		$liste = \implode(',', \array_map(static fn (string $ip): string => \str_contains($ip, ':') ? '[' . $ip . ']' : $ip, $adressen));
		$optionen['curl'] = [CURLOPT_RESOLVE => [$ascii . $schlusspunkt . ':' . $port . ':' . $liste]];
		return $optionen;
	}

	public static function isPublic(string $ip): bool {
		if (\filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) === false) {
			return false;
		}
		$binaer = @\inet_pton($ip);
		if ($binaer === false) {
			return false;
		}
		$liste = \strlen($binaer) === 4 ? self::GESPERRT_V4 : self::GESPERRT_V6;
		foreach ($liste as [$netz, $laenge]) {
			if (self::inNetz($binaer, (string)\inet_pton($netz), $laenge)) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Vom Betreiber erlaubt: Host ausdrücklich genannt oder jede Adresse in
	 * einem genannten Netz.
	 *
	 * @param list<string> $adressen
	 */
	private function allowed(string $host, array $adressen): bool {
		$liste = $this->config->getSystemValue(self::ALLOW_KEY, []);
		if (\is_string($liste)) {
			$liste = \preg_split('/[\s,]+/', $liste) ?: [];
		}
		if (!\is_array($liste) || $liste === []) {
			return false;
		}
		$netze = [];
		foreach ($liste as $eintrag) {
			$eintrag = \strtolower(\trim((string)$eintrag));
			if ($eintrag === '') {
				continue;
			}
			if (\str_contains($eintrag, '/')) {
				$netze[] = $eintrag;
			} elseif (\rtrim($eintrag, '.') === \strtolower($host)) {
				return true;
			}
		}
		if ($netze === []) {
			return false;
		}
		foreach ($adressen as $ip) {
			$binaer = @\inet_pton($ip);
			$drin = false;
			foreach ($netze as $netz) {
				[$basis, $laenge] = \explode('/', $netz, 2);
				$basisBinaer = @\inet_pton($basis);
				if ($binaer !== false && $basisBinaer !== false && \strlen($binaer) === \strlen($basisBinaer)
					&& \ctype_digit($laenge) && self::inNetz($binaer, $basisBinaer, (int)$laenge)) {
					$drin = true;
					break;
				}
			}
			if (!$drin) {
				return false;
			}
		}
		return true;
	}

	private static function inNetz(string $ip, string $netz, int $laenge): bool {
		if (\strlen($ip) !== \strlen($netz) || $laenge < 0 || $laenge > 8 * \strlen($ip)) {
			return false;
		}
		$bytes = \intdiv($laenge, 8);
		if (\substr($ip, 0, $bytes) !== \substr($netz, 0, $bytes)) {
			return false;
		}
		$rest = $laenge % 8;
		if ($rest === 0) {
			return true;
		}
		$maske = (0xff << (8 - $rest)) & 0xff;
		return (\ord($ip[$bytes]) & $maske) === (\ord($netz[$bytes]) & $maske);
	}

	/**
	 * WHATWG-URL-Regel „ends in a number“: Das letzte Label ist eine Zahl
	 * (dezimal, oktal oder 0x-hex) - dann ist der Host für curl eine IPv4.
	 */
	private static function endsInNumber(string $host): bool {
		$labels = \explode('.', $host);
		$letztes = \strtolower((string)\end($labels));
		return $letztes !== '' && (\ctype_digit($letztes) || (bool)\preg_match('/^0x[0-9a-f]*$/', $letztes));
	}

	/**
	 * Internationalisierte Namen wie libcurl in Punycode wandeln; ohne die
	 * Erweiterung intl bleibt nur ASCII.
	 */
	private static function asciiHost(string $host): ?string {
		if (\preg_match('/^[A-Za-z0-9.-]+$/', $host)) {
			return \strtolower($host);
		}
		if (!\function_exists('idn_to_ascii')) {
			return null;
		}
		$ascii = \idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
		return \is_string($ascii) && \preg_match('/^[A-Za-z0-9.-]+$/', $ascii) ? \strtolower($ascii) : null;
	}

	/**
	 * IPv4 über den Resolver des Systems (beachtet /etc/hosts), IPv6 aus dem
	 * DNS.
	 *
	 * @return list<string>
	 */
	private function aufloesen(string $host): array {
		if ($this->aufloeser !== null) {
			return \array_values(\array_unique(($this->aufloeser)($host)));
		}
		$adressen = [];
		$v4 = @\gethostbynamel($host);
		if (\is_array($v4)) {
			$adressen = $v4;
		}
		foreach (@\dns_get_record($host, $adressen === [] ? DNS_A | DNS_AAAA : DNS_AAAA) ?: [] as $eintrag) {
			if (isset($eintrag['ip'])) {
				$adressen[] = (string)$eintrag['ip'];
			} elseif (isset($eintrag['ipv6'])) {
				$adressen[] = (string)$eintrag['ipv6'];
			}
		}
		return \array_values(\array_unique($adressen));
	}

	private static function refused(string $grund, string $host): ProviderRequestException {
		return new ProviderRequestException(new \RuntimeException('Request to the OpenID Connect provider host "' . $host . '" refused: ' . $grund . '.'));
	}
}
