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

use OCA\OpenIdConnect\Client;
use OCP\IGroupManager;
use OCP\ILogger;
use OCP\IUser;

/**
 * Gruppen aus einem Claim des Anbieters abgleichen – etwa App-Rollen von
 * Microsoft Entra ID („Lehrkraft“, „Verwaltung“) auf Gruppen in
 * owncloud.online.
 *
 * Konfiguration (Schlüssel "group-sync" der openid-connect-Konfiguration):
 *
 *   'group-sync' => [
 *       'claim' => 'roles',                     // Claim mit Rollen bzw. Gruppen, auch verschachtelt: realm_access.roles
 *       'map'   => [                            // Wert im Claim => Gruppe in owncloud.online
 *           'Lehrkraft'  => 'Lehrkräfte',
 *           'Verwaltung' => 'Verwaltung',
 *       ],
 *   ]
 *
 * Verwaltet werden nur die Gruppen der Zuordnung: Wer einen passenden Wert
 * hat, kommt hinein, wer ihn nicht mehr hat, fällt heraus. Alle anderen
 * Gruppen bleiben unberührt, es entstehen keine neuen Gruppen. Fehlt der
 * Claim, gilt das als „keine Rolle“ – Entra lässt "roles" weg, wenn einer
 * Person keine Rolle zugewiesen ist, und eine entzogene Rolle soll den
 * Zugang wirklich nehmen.
 *
 * Gelesen wird zuerst das geprüfte ID-Token (Entra schreibt Rollen und
 * Gruppen nur dorthin, nicht in die UserInfo-Antwort), dann die UserInfo.
 */
class GroupSyncService {
	public function __construct(
		private readonly Client $client,
		private readonly IGroupManager $groupManager,
		private readonly ILogger $logger,
	) {
	}

	/**
	 * @return array{claim: string, map: array<string, string>}
	 */
	public function config(): array {
		$roh = $this->client->getOpenIdConfig()['group-sync'] ?? [];
		$roh = \is_array($roh) ? $roh : [];
		$map = [];
		foreach ((\is_array($roh['map'] ?? null) ? $roh['map'] : []) as $wert => $gruppe) {
			$wert = \trim((string)$wert);
			$gruppe = \trim((string)$gruppe);
			if ($wert !== '' && $gruppe !== '') {
				$map[$wert] = $gruppe;
			}
		}
		return ['claim' => \trim((string)($roh['claim'] ?? '')), 'map' => $map];
	}

	public function enabled(): bool {
		$config = $this->config();
		return $config['claim'] !== '' && $config['map'] !== [];
	}

	/**
	 * Mitgliedschaften in den verwalteten Gruppen an die Werte des Claims
	 * angleichen.
	 *
	 * @param object|array|null $idToken Nutzdaten des geprüften ID-Tokens (bzw. Zugriffstokens)
	 * @param object|array|null $userInfo Antwort des UserInfo-Endpunkts
	 * @param bool $absentMeansNone true bei der Web-Anmeldung: fehlt der Claim ganz, gilt
	 *                              „keine Rolle“; false bei Bearer-Token und Erneuerung:
	 *                              fehlt er dort, bleibt alles, wie es ist
	 * @return array{added: list<string>, removed: list<string>, missing: list<string>}
	 */
	public function sync(IUser $user, $idToken, $userInfo, bool $absentMeansNone = true): array {
		$ergebnis = ['added' => [], 'removed' => [], 'missing' => []];
		$config = $this->config();
		if ($config['claim'] === '' || $config['map'] === []) {
			return $ergebnis;
		}

		$werte = $this->claimValues($idToken, $config['claim']) ?? $this->claimValues($userInfo, $config['claim']);
		if ($werte === null) {
			if (!$absentMeansNone) {
				return $ergebnis;
			}
			// Eingerichtet, aber nicht geliefert: oft ein Fehler in der App-Registrierung
			$this->logger->warning(
				'OpenID group sync: claim "' . $config['claim'] . '" is missing for ' . $user->getUID() . ', mapped groups are removed',
				['app' => 'openidconnect']
			);
			$werte = [];
		}
		$soll = [];
		foreach ($werte as $wert) {
			if (isset($config['map'][$wert])) {
				$soll[$config['map'][$wert]] = true;
			}
		}

		foreach (\array_unique(\array_values($config['map'])) as $gruppenId) {
			$gruppe = $this->groupManager->get($gruppenId);
			if ($gruppe === null) {
				$ergebnis['missing'][] = $gruppenId;
				continue;
			}
			$drin = $gruppe->inGroup($user);
			if (isset($soll[$gruppenId]) && !$drin) {
				$gruppe->addUser($user);
				$ergebnis['added'][] = $gruppenId;
			} elseif (!isset($soll[$gruppenId]) && $drin) {
				$gruppe->removeUser($user);
				$ergebnis['removed'][] = $gruppenId;
			}
		}

		if ($ergebnis['missing'] !== []) {
			$this->logger->warning(
				'OpenID group sync: mapped groups do not exist: ' . \implode(', ', $ergebnis['missing']),
				['app' => 'openidconnect']
			);
		}
		if ($ergebnis['added'] !== [] || $ergebnis['removed'] !== []) {
			$this->logger->info(
				'OpenID group sync for ' . $user->getUID() . ': added ' . \json_encode($ergebnis['added'])
				. ', removed ' . \json_encode($ergebnis['removed']),
				['app' => 'openidconnect']
			);
		}
		return $ergebnis;
	}

	/**
	 * Werte eines Claims als Liste von Zeichenketten; null, wenn es den
	 * Claim in dieser Quelle nicht gibt. Zuerst zählt der vollständige Name
	 * (Auth0: https://firma.example/roles), danach trennen Punkte verschachtelte
	 * Schlüssel (Keycloak: realm_access.roles).
	 *
	 * @param object|array|null $quelle
	 * @return list<string>|null
	 */
	private function claimValues($quelle, string $claim): ?array {
		if (\is_object($quelle) && \property_exists($quelle, $claim)) {
			$knoten = $quelle->$claim;
		} elseif (\is_array($quelle) && \array_key_exists($claim, $quelle)) {
			$knoten = $quelle[$claim];
		} else {
			$knoten = $quelle;
			foreach (\explode('.', $claim) as $teil) {
				if (\is_object($knoten) && \property_exists($knoten, $teil)) {
					$knoten = $knoten->$teil;
				} elseif (\is_array($knoten) && \array_key_exists($teil, $knoten)) {
					$knoten = $knoten[$teil];
				} else {
					return null;
				}
			}
		}
		if (\is_string($knoten) || \is_int($knoten)) {
			$knoten = [$knoten];
		}
		if (!\is_array($knoten)) {
			return [];
		}
		$werte = [];
		foreach ($knoten as $wert) {
			if (\is_string($wert) || \is_int($wert)) {
				$wert = \trim((string)$wert);
				if ($wert !== '') {
					$werte[] = $wert;
				}
			}
		}
		return $werte;
	}
}
