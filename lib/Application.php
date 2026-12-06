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
namespace OCA\OpenIdConnect;

require_once __DIR__ . '/bootstrap.php';

use Jumbojett\OpenIDConnectClientException;
use OC;
use OCA\OpenIdConnect\Service\GroupSyncService;
use OCP\AppFramework\App;

class Application extends App {
	public const APPID = 'openidconnect';

	private ?Logger $logger = null;

	/**
	 * @codeCoverageIgnore
	 */
	public function __construct(array $urlParams = []) {
		parent::__construct(self::APPID, $urlParams);
	}

	/**
	 * @throws OpenIDConnectClientException
	 * @codeCoverageIgnore
	 */
	public function boot(): void {
		$server = $this->getContainer()->getServer();
		$openIdConfig = getConfiguredOpenIdConnectSettings($server->getConfig());
		if ($openIdConfig === null) {
			return;
		}

		loadComposerDependencies();
		assertComposerDependencies();

		$memCacheFactory = $server->getMemCacheFactory();
		if (!OC::$CLI && !$memCacheFactory->isAvailable()) {
			// Ohne verteilten Cache lassen sich Sitzungen nicht gegen den Anbieter
			// prüfen. Früher warf boot() hier eine HintException: jede Seite der
			// Weboberfläche antwortete 503, auch Anmeldung und Verwaltung - zurück
			// ging es nur mit occ. Jetzt bleibt OpenID Connect für die Anfrage aus,
			// die Anmeldung mit Kennwort geht weiter. Eine über OpenID Connect
			// angemeldete Sitzung endet, weil sie sich nicht mehr prüfen lässt.
			$server->getLogger()->error(
				'OpenID Connect is configured, but no distributed memory cache (memcache.distributed) is set up. OpenID Connect is skipped.',
				['app' => self::APPID]
			);
			if ($server->getSession()->get('oca.openid-connect.access-token') !== null) {
				$server->getUserSession()->logout();
			}
			return;
		}
		$this->logger = new Logger($server->getLogger());

		/** @var Client $client */
		$client = $server->query(Client::class);
		$session = $server->getSession();
		$userSession = $server->getUserSession();
		$urlGenerator = $server->getURLGenerator();
		$request = $server->getRequest();
		$loginPage = new LoginPageBehaviour($this->logger, $userSession, $urlGenerator, $request);
		$loginPage->handleLoginPageBehaviour($openIdConfig);

		// Add event listener
		$dispatcher = $server->getEventDispatcher();
		$eventHandler = new EventHandler($dispatcher, $request, $userSession, $session);
		$eventHandler->registerEventHandler();

		// verify the session
		$sessionVerifier = new SessionVerifier($this->logger, $session, $userSession, $memCacheFactory, $dispatcher, $client, $server->query(GroupSyncService::class));
		$sessionVerifier->verifySession();
	}
}
