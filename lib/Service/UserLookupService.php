<?php
/**
 * @author Thomas Müller <thomas.mueller@tmit.eu>
 *
 * @copyright Copyright (c) 2020, ownCloud GmbH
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
namespace OCA\OpenIdConnect\Service;

use OC\HintException;
use OC\User\LoginException;
use OCA\OpenIdConnect\Client;
use OCP\IConfig;
use OCP\IGroupManager;
use OCP\IUser;
use OCP\IUserManager;

class UserLookupService {
	public function __construct(
		private readonly IUserManager $userManager,
		private readonly Client $client,
		private readonly AutoProvisioningService $autoProvisioningService,
		private ?IGroupManager $groupManager = null,
		private ?IConfig $config = null,
	) {
	}

	/** Benutzerwert mit der Identität beim Anbieter (siehe assertEmailMayIdentify) */
	public const SUBJECT_KEY = 'admin-subject';

	/**
	 * @throws LoginException
	 * @throws HintException
	 */
	public function lookupUser($userInfo): IUser {
		$openIdConfig = $this->client->getOpenIdConfig();
		if ($openIdConfig === null) {
			throw new HintException('Configuration issue in openidconnect app');
		}
		$searchByEmail = $this->client->mode() !== 'userid';
		$attribute = $this->client->getIdentityClaim();
		// Modified by BW-Tech GmbH on 2026-09-17: AccountLoginException carries
		// a cause code (and configuration names) for the log, the message is
		// unchanged.
		if (!\property_exists($userInfo, $attribute)) {
			throw new AccountLoginException("Configured attribute $attribute is not known.", AccountLoginException::CLAIM_MISSING, $attribute);
		}
		if ($searchByEmail) {
			$user = $this->userManager->getByEmail($userInfo->$attribute);
			if (!$user) {
				if ($this->autoProvisioningService->autoProvisioningEnabled()) {
					return $this->autoProvisioningService->createUser($userInfo);
				}

				throw new AccountLoginException("User with {$userInfo->$attribute} is not known.", AccountLoginException::ACCOUNT_UNKNOWN);
			}
			if (\count($user) !== 1) {
				throw new AccountLoginException("{$userInfo->$attribute} is not unique.", AccountLoginException::ACCOUNT_NOT_UNIQUE);
			}
			$this->validUser($user[0]);
			$this->assertEmailMayIdentify($user[0], $userInfo, $openIdConfig, \strcasecmp($attribute, 'email') === 0);
			return $user[0];
		}
		$user = $this->userManager->get($userInfo->$attribute);
		if (!$user) {
			if ($this->autoProvisioningService->autoProvisioningEnabled()) {
				return $this->autoProvisioningService->createUser($userInfo);
			}
			throw new AccountLoginException("User {$userInfo->$attribute} is not known.", AccountLoginException::ACCOUNT_UNKNOWN);
		}
		$this->validUser($user);
		$this->assertEmailMayIdentify($user, $userInfo, $openIdConfig, \strcasecmp($attribute, 'email') === 0);
		return $user;
	}

	/**
	 * Modified by BW-Tech GmbH on 2026-12-06: an e-mail address the provider
	 * itself marks as unverified (email_verified=false) only identifies an
	 * administrator or group administrator account together with the same
	 * identity at the provider ("sub") as before. With Keycloak's defaults a
	 * user can enter any address in the account console and would otherwise
	 * sign in as the administrator who has it.
	 *
	 * Nothing changes for working setups: the first such login binds the
	 * account to its "sub" (Keycloak with LDAP federation and without "Trust
	 * Email" marks every address as unverified, its administrators keep
	 * signing in). A different provider URL binds anew. Other accounts,
	 * verified addresses and providers without the claim (Entra ID) are not
	 * affected. 'allow-unverified-email' => true switches the check off; a
	 * binding is reset with
	 * occ user:setting <uid> openidconnect admin-subject --delete
	 *
	 * @throws AccountLoginException
	 */
	private function assertEmailMayIdentify(IUser $user, $userInfo, array $openIdConfig, bool $byEmail): void {
		if (!$byEmail || !empty($openIdConfig['allow-unverified-email']) || !self::unverified($userInfo)) {
			return;
		}
		$subject = isset($userInfo->sub) && \is_scalar($userInfo->sub) ? (string)$userInfo->sub : '';
		if ($subject === '' || !$this->privileged($user)) {
			return;
		}
		$this->config ??= \OC::$server->getConfig();
		$anbieter = (string)$this->client->getProviderURL();
		$gebunden = \json_decode((string)$this->config->getUserValue($user->getUID(), 'openidconnect', self::SUBJECT_KEY, ''), true);
		if (\is_array($gebunden) && ($gebunden['provider'] ?? null) === $anbieter && \is_string($gebunden['sub'] ?? null)) {
			if (\hash_equals($gebunden['sub'], $subject)) {
				return;
			}
			throw new AccountLoginException('The administrator account is bound to another identity of the provider.', AccountLoginException::EMAIL_NOT_VERIFIED);
		}
		$this->config->setUserValue($user->getUID(), 'openidconnect', self::SUBJECT_KEY, (string)\json_encode(['provider' => $anbieter, 'sub' => $subject]));
	}

	/**
	 * email_verified ausdrücklich verneint (false, "false", 0, "0")
	 */
	private static function unverified($userInfo): bool {
		if (!\is_object($userInfo) || !\property_exists($userInfo, 'email_verified')) {
			return false;
		}
		$wert = $userInfo->email_verified;
		return $wert === false || $wert === 0 || (\is_string($wert) && \in_array(\strtolower(\trim($wert)), ['false', '0'], true));
	}

	private function privileged(IUser $user): bool {
		$this->groupManager ??= \OC::$server->getGroupManager();
		if ($this->groupManager->isAdmin($user->getUID())) {
			return true;
		}
		// Gruppenadministratoren (nur der Manager des Kerns kennt getSubAdmin())
		return \method_exists($this->groupManager, 'getSubAdmin') && $this->groupManager->getSubAdmin()->isSubAdmin($user);
	}

	private function validUser(IUser $user): void {
		$openIdConfig = $this->client->getOpenIdConfig();
		$allowedUserBackEnds = $openIdConfig['allowed-user-backends'] ?? null;
		if ($allowedUserBackEnds === null) {
			return;
		}
		if (\in_array($user->getBackendClassName(), $allowedUserBackEnds, true)) {
			return;
		}
		throw new AccountLoginException("User is from wrong user backend <{$user->getBackendClassName()}>", AccountLoginException::BACKEND_NOT_ALLOWED, $user->getBackendClassName());
	}
}
