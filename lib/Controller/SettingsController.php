<?php
/**
 * Modified by BW-Tech GmbH for owncloud.online (PHP 8.4).
 *
 * Modified by BW-Tech GmbH on 2026-09-17.
 * Changes:
 *   - validation messages are translated (they reach the admin page as is)
 *   - no hard-coded English login button text: an empty field stays empty,
 *     the login page then shows "OpenID Connect"
 *
 * @license GPL-2.0
 */

namespace OCA\OpenIdConnect\Controller;

use OCA\OpenIdConnect\Application;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\JSONResponse;
use OCP\ICacheFactory;
use OCP\IConfig;
use OCP\IGroupManager;
use OCP\IL10N;
use OCP\IRequest;

class SettingsController extends Controller {
	private const CONFIG_KEY = 'openid-connect';

	/**
	 * Oberste Schlüssel, die das Formular vollständig abbildet: Was hier steht,
	 * ergibt sich beim Speichern allein aus dem Formular. Alles andere - etwa
	 * "token-aud-check", "audience" oder Schlüssel einer übernommenen
	 * Konfiguration aus config.php - kennt das Formular nicht und bleibt beim
	 * Speichern unverändert erhalten, siehe keepUnmanagedKeys().
	 */
	private const FORM_KEYS = [
		'provider-url',
		'client-id',
		'client-secret',
		'scopes',
		'mode',
		'search-attribute',
		'loginButtonName',
		'autoRedirectOnLoginPage',
		'redirect-url',
		'post_logout_redirect_uri',
		'allowed-user-backends',
		'token-introspection-endpoint-client-id',
		'token-introspection-endpoint-client-secret',
		'exchange-token-mode-before-introspection',
		'use-access-token-payload-for-user-info',
		'use-access-token-introspection-for-user-info',
		'jwt-self-signed-jwk-header-supported',
		'ocis-routing-policy-claim',
		// alte Schreibweise aus 2.1.x/2.2.x; das Formular zeigt sie im Feld
		// ocis-routing-policy-claim an und speichert sie unter dem richtigen Namen
		'ocis-routing-poclicy-claim',
		'ocis-routing-policy-cookie',
		'ocis-routing-policy-cookie-directives',
		'provider-params',
		'auth-params',
		'auto-provision',
		'group-sync',
	];

	/**
	 * Schlüssel unter "auto-provision", die das Formular abbildet.
	 */
	private const FORM_AUTO_PROVISION_KEYS = [
		'enabled',
		'groups',
		'email-claim',
		'display-name-claim',
		'picture-claim',
		'provisioning-claim',
		'provisioning-attribute',
		'update',
	];

	public function __construct(
		$appName,
		IRequest $request,
		private readonly IConfig $config,
		private ?IL10N $l10n = null,
		private ?ICacheFactory $cacheFactory = null,
		private ?IGroupManager $groupManager = null,
	) {
		parent::__construct($appName, $request);
	}

	private function groupManager(): IGroupManager {
		if ($this->groupManager === null) {
			$this->groupManager = \OC::$server->getGroupManager();
		}
		return $this->groupManager;
	}

	private function l10n(): IL10N {
		if ($this->l10n === null) {
			$this->l10n = \OC::$server->getL10N(Application::APPID);
		}
		return $this->l10n;
	}

	private function cacheFactory(): ICacheFactory {
		if ($this->cacheFactory === null) {
			$this->cacheFactory = \OC::$server->getMemCacheFactory();
		}
		return $this->cacheFactory;
	}

	public function getConfig() {
		$config = $this->getEffectiveConfig();
		return new JSONResponse([
			'status' => 'success',
			'source' => $config['source'],
			'config' => $this->normalizeConfig($config['config']),
			'raw' => $this->encodeConfig(self::maskSecrets($config['config'])),
		]);
	}

	/** Felder mit Geheimnissen (oberste Ebene der Konfiguration) */
	private const SECRET_KEYS = ['client-secret', 'token-introspection-endpoint-client-secret'];

	/**
	 * Geheimnisse für die Anzeige ersetzen. Bis 3.1.0 gingen client-secret und
	 * Introspection-Secret im Klartext an die Seite - auch aus einer config.php,
	 * die im SaaS der Betrieb vorgibt (Audit 05.12.2026).
	 */
	public static function maskSecrets(array $config): array {
		foreach (self::SECRET_KEYS as $key) {
			if (isset($config[$key]) && $config[$key] !== '') {
				$config[$key] = '********';
			}
		}
		return $config;
	}

	public function saveConfig() {
		// Ohne verteilten Cache bliebe OpenID Connect nach dem Speichern aus
		// (Application::boot()); die Seite meldete trotzdem "gespeichert".
		if (!$this->cacheFactory()->isAvailable()) {
			return new JSONResponse([
				'status' => 'error',
				'message' => $this->l10n()->t('OpenID Connect needs a distributed memory cache (memcache.distributed in config.php). The configuration was not saved.'),
			], Http::STATUS_BAD_REQUEST);
		}
		// Ein leeres Geheimnisfeld heißt „unverändert“: Die Seite bekommt die
		// gespeicherten Geheimnisse nicht mehr zu sehen.
		$params = $this->request->getParams();
		$bisher = $this->getEffectiveConfig()['config'];
		foreach (self::SECRET_KEYS as $key) {
			if (\trim((string)($params[$key] ?? '')) === '' && isset($bisher[$key]) && \is_string($bisher[$key]) && $bisher[$key] !== '') {
				$params[$key] = $bisher[$key];
			}
		}
		try {
			$config = $this->buildConfig($params, $bisher['group-sync']['map'] ?? []);
		} catch (\InvalidArgumentException $e) {
			return new JSONResponse([
				'status' => 'error',
				'message' => $e->getMessage(),
			], Http::STATUS_BAD_REQUEST);
		}

		$config = $this->keepUnmanagedKeys($config, $this->getEffectiveConfig()['config']);
		$this->config->setAppValue(Application::APPID, self::CONFIG_KEY, $this->encodeConfig($config));
		return new JSONResponse([
			'status' => 'success',
			'source' => 'appconfig',
			'config' => $this->normalizeConfig($config),
			'raw' => $this->encodeConfig(self::maskSecrets($config)),
		]);
	}

	public function resetConfig() {
		$this->config->deleteAppValue(Application::APPID, self::CONFIG_KEY);
		$config = $this->getEffectiveConfig();

		return new JSONResponse([
			'status' => 'success',
			'source' => $config['source'],
			'config' => $this->normalizeConfig($config['config']),
			'raw' => $this->encodeConfig(self::maskSecrets($config['config'])),
		]);
	}

	private function getEffectiveConfig(): array {
		$appConfig = $this->config->getAppValue(Application::APPID, self::CONFIG_KEY, null);
		if ($appConfig) {
			$decoded = \json_decode($appConfig, true);
			if (\json_last_error() === JSON_ERROR_NONE && \is_array($decoded)) {
				return [
					'source' => 'appconfig',
					'config' => $decoded,
				];
			}
		}

		$systemConfig = $this->config->getSystemValue(self::CONFIG_KEY, []);
		return [
			'source' => \is_array($systemConfig) && $systemConfig !== [] ? 'system' : 'empty',
			'config' => \is_array($systemConfig) ? $systemConfig : [],
		];
	}

	/**
	 * Übernimmt aus der bisher wirksamen Konfiguration alle Schlüssel, die das
	 * Formular nicht abbildet. Das Speichern schreibt die Konfiguration in die
	 * App-Konfiguration, die config.php wird danach nicht mehr gelesen - ohne
	 * diesen Schritt gingen dort gesetzte Schlüssel wie "token-aud-check" oder
	 * "audience" beim ersten Speichern verloren, ohne dass es jemand sieht.
	 *
	 * @param array $fromForm die aus dem Formular gebaute Konfiguration
	 * @param array $previous die bisher wirksame Konfiguration
	 * @return array
	 */
	private function keepUnmanagedKeys(array $fromForm, array $previous): array {
		foreach ($previous as $key => $value) {
			if (!\in_array($key, self::FORM_KEYS, true) && !\array_key_exists($key, $fromForm)) {
				$fromForm[$key] = $value;
			}
		}
		$previousAutoProvision = $previous['auto-provision'] ?? null;
		if (\is_array($previousAutoProvision) && \is_array($fromForm['auto-provision'] ?? null)) {
			foreach ($previousAutoProvision as $key => $value) {
				if (!\in_array($key, self::FORM_AUTO_PROVISION_KEYS, true)
					&& !\array_key_exists($key, $fromForm['auto-provision'])
				) {
					$fromForm['auto-provision'][$key] = $value;
				}
			}
		}
		return $fromForm;
	}

	private function normalizeConfig(array $config): array {
		$autoProvision = $config['auto-provision'] ?? [];
		$autoUpdate = $autoProvision['update'] ?? [];
		$groupSync = \is_array($config['group-sync'] ?? null) ? $config['group-sync'] : [];

		return [
			'provider-url' => (string)($config['provider-url'] ?? ''),
			'client-id' => (string)($config['client-id'] ?? ''),
			// leer: das gespeicherte Geheimnis bleibt, solange das Feld leer bleibt
			'client-secret' => '',
			'client-secret-set' => (string)($config['client-secret'] ?? '') !== '',
			'scopes' => $this->listToText($config['scopes'] ?? ['openid', 'profile', 'email']),
			'mode' => (string)($config['mode'] ?? 'userid'),
			'search-attribute' => (string)($config['search-attribute'] ?? 'email'),
			'loginButtonName' => (string)($config['loginButtonName'] ?? ''),
			'autoRedirectOnLoginPage' => (bool)($config['autoRedirectOnLoginPage'] ?? false),
			'redirect-url' => (string)($config['redirect-url'] ?? ''),
			'post_logout_redirect_uri' => (string)($config['post_logout_redirect_uri'] ?? ''),
			'allowed-user-backends' => $this->listToText($config['allowed-user-backends'] ?? []),
			'token-introspection-endpoint-client-id' => (string)($config['token-introspection-endpoint-client-id'] ?? ''),
			'token-introspection-endpoint-client-secret' => '',
			'token-introspection-endpoint-client-secret-set' => (string)($config['token-introspection-endpoint-client-secret'] ?? '') !== '',
			'exchange-token-mode-before-introspection' => (string)($config['exchange-token-mode-before-introspection'] ?? ''),
			'use-access-token-payload-for-user-info' => (bool)($config['use-access-token-payload-for-user-info'] ?? false),
			'use-access-token-introspection-for-user-info' => (bool)($config['use-access-token-introspection-for-user-info'] ?? false),
			'jwt-self-signed-jwk-header-supported' => (bool)($config['jwt-self-signed-jwk-header-supported'] ?? false),
			'ocis-routing-policy-claim' => (string)($config['ocis-routing-policy-claim'] ?? $config['ocis-routing-poclicy-claim'] ?? ''),
			'ocis-routing-policy-cookie' => (string)($config['ocis-routing-policy-cookie'] ?? 'owncloud-selector'),
			'ocis-routing-policy-cookie-directives' => (string)($config['ocis-routing-policy-cookie-directives'] ?? 'path=/;'),
			'provider-params' => $this->encodeJsonField($config['provider-params'] ?? []),
			'auth-params' => $this->encodeJsonField($config['auth-params'] ?? []),
			'auto-provision-enabled' => (bool)($autoProvision['enabled'] ?? false),
			'auto-provision-groups' => $this->listToText($autoProvision['groups'] ?? []),
			'auto-provision-email-claim' => (string)($autoProvision['email-claim'] ?? ''),
			'auto-provision-display-name-claim' => (string)($autoProvision['display-name-claim'] ?? ''),
			'auto-provision-picture-claim' => (string)($autoProvision['picture-claim'] ?? ''),
			'auto-provision-provisioning-claim' => (string)($autoProvision['provisioning-claim'] ?? ''),
			'auto-provision-provisioning-attribute' => (string)($autoProvision['provisioning-attribute'] ?? ''),
			'auto-provision-update-enabled' => (bool)($autoUpdate['enabled'] ?? false),
			'group-sync-claim' => (string)($groupSync['claim'] ?? ''),
			'group-sync-map' => $this->mapToText($groupSync['map'] ?? []),
		];
	}

	/**
	 * Zuordnung „Wert im Claim = Gruppe“, eine je Zeile.
	 */
	private function mapToText($map): string {
		if (!\is_array($map)) {
			return '';
		}
		$zeilen = [];
		foreach ($map as $wert => $gruppe) {
			$zeilen[] = self::mapLine($wert, $gruppe);
		}
		return \implode("\n", $zeilen);
	}

	private static function mapLine($value, $group): string {
		return $value . ' = ' . $group;
	}

	/**
	 * Gruppenabgleich aus dem Formular (GroupSyncService): Claim und
	 * Zuordnung gehören zusammen, jede Zielgruppe muss es geben - beim
	 * Anmelden entstehen keine neuen Gruppen.
	 *
	 * @param mixed $previousMap die bisher gespeicherte Zuordnung
	 * @return array{claim: string, map: array<string, string>}|null
	 */
	private function buildGroupSync(array $params, $previousMap = []): ?array {
		$claim = $this->string($params, 'group-sync-claim');
		// Eine Zeile, die die Seite unverändert zurückschickt, behält ihre
		// Zuordnung: auch ein Wert mit „#“ am Anfang (sonst ein Kommentar, ging
		// beim Speichern still verloren) und eine Gruppe mit „ = “ im Namen.
		// Leerzeichen am Rand fallen wie beim Lesen einer Zeile weg.
		$unchanged = [];
		foreach (\is_array($previousMap) ? $previousMap : [] as $value => $group) {
			if (\is_scalar($group)) {
				$unchanged[\trim(self::mapLine($value, $group))] = [\trim((string)$value), \trim((string)$group)];
			}
		}
		$map = [];
		foreach (\preg_split('/\r\n|\r|\n/', (string)($params['group-sync-map'] ?? '')) ?: [] as $nr => $zeile) {
			$zeile = \trim($zeile);
			if (isset($unchanged[$zeile])) {
				[$wert, $gruppe] = $unchanged[$zeile];
			} elseif ($zeile === '' || \str_starts_with($zeile, '#')) {
				continue;
			} else {
				// Getrennt wird am letzten „ = “ - so schreibt mapToText() jede Zeile -,
				// sonst am letzten „=“. So bleiben Werte wie DNs (CN=…,OU=…) und
				// Gruppennamen mit „=“ beim erneuten Speichern erhalten.
				$stelle = \strrpos($zeile, ' = ');
				$stelle = $stelle === false ? \strrpos($zeile, '=') : $stelle + 1;
				$wert = $stelle === false ? '' : \trim(\substr($zeile, 0, $stelle));
				$gruppe = $stelle === false ? '' : \trim(\substr($zeile, $stelle + 1));
			}
			if ($wert === '' || $gruppe === '') {
				throw new \InvalidArgumentException($this->l10n()->t('Group mapping, line %1$s: use "value = group"', [(string)($nr + 1)]));
			}
			if (!$this->groupManager()->groupExists($gruppe)) {
				throw new \InvalidArgumentException($this->l10n()->t('Group mapping: the group "%1$s" does not exist', [$gruppe]));
			}
			$map[$wert] = $gruppe;
		}
		if ($claim === '' && $map === []) {
			return null;
		}
		if ($claim === '' || $map === []) {
			throw new \InvalidArgumentException($this->l10n()->t('Group mapping needs both the claim and at least one line "value = group"'));
		}
		return ['claim' => $claim, 'map' => $map];
	}

	private function buildConfig(array $params, $previousGroupMap = []): array {
		$config = [];

		$config['provider-url'] = $this->requiredString($params, 'provider-url', $this->l10n()->t('Provider URL is required'));
		$config['client-id'] = $this->requiredString($params, 'client-id', $this->l10n()->t('Client ID is required'));
		$config['client-secret'] = $this->requiredString($params, 'client-secret', $this->l10n()->t('Client secret is required'));
		$config['scopes'] = $this->parseList((string)($params['scopes'] ?? 'openid profile email'));
		$config['mode'] = ($params['mode'] ?? 'userid') === 'email' ? 'email' : 'userid';
		$config['search-attribute'] = $this->string($params, 'search-attribute', 'email');
		$this->setStringIfPresent($config, $params, 'loginButtonName');

		$this->setBool($config, $params, 'autoRedirectOnLoginPage');
		$this->setStringIfPresent($config, $params, 'redirect-url');
		$this->setStringIfPresent($config, $params, 'post_logout_redirect_uri');
		$this->setListIfPresent($config, $params, 'allowed-user-backends');
		$this->setStringIfPresent($config, $params, 'token-introspection-endpoint-client-id');
		$this->setStringIfPresent($config, $params, 'token-introspection-endpoint-client-secret');
		$this->setEnumIfPresent($config, $params, 'exchange-token-mode-before-introspection', ['access-token', 'refresh-token']);
		$this->setBool($config, $params, 'use-access-token-payload-for-user-info');
		$this->setBool($config, $params, 'use-access-token-introspection-for-user-info');
		$this->setBool($config, $params, 'jwt-self-signed-jwk-header-supported');
		$this->setStringIfPresent($config, $params, 'ocis-routing-policy-claim');
		$this->setStringIfPresent($config, $params, 'ocis-routing-policy-cookie');
		$this->setStringIfPresent($config, $params, 'ocis-routing-policy-cookie-directives');
		$this->setJsonIfPresent($config, $params, 'provider-params');
		$this->setJsonIfPresent($config, $params, 'auth-params');

		$autoProvision = [];
		$autoProvision['enabled'] = $this->bool($params, 'auto-provision-enabled');
		$groups = $this->parseList((string)($params['auto-provision-groups'] ?? ''));
		if ($groups !== []) {
			$autoProvision['groups'] = $groups;
		}
		$this->setStringIfPresent($autoProvision, $params, 'auto-provision-email-claim', 'email-claim');
		$this->setStringIfPresent($autoProvision, $params, 'auto-provision-display-name-claim', 'display-name-claim');
		$this->setStringIfPresent($autoProvision, $params, 'auto-provision-picture-claim', 'picture-claim');
		$this->setStringIfPresent($autoProvision, $params, 'auto-provision-provisioning-claim', 'provisioning-claim');
		$this->setStringIfPresent($autoProvision, $params, 'auto-provision-provisioning-attribute', 'provisioning-attribute');
		$autoProvision['update'] = [
			'enabled' => $this->bool($params, 'auto-provision-update-enabled'),
		];
		$config['auto-provision'] = $autoProvision;

		$groupSync = $this->buildGroupSync($params, $previousGroupMap);
		if ($groupSync !== null) {
			$config['group-sync'] = $groupSync;
		}

		return $config;
	}

	private function requiredString(array $params, string $key, string $message): string {
		$value = $this->string($params, $key);
		if ($value === '') {
			throw new \InvalidArgumentException($message);
		}
		return $value;
	}

	private function string(array $params, string $key, string $default = ''): string {
		return \trim((string)($params[$key] ?? $default));
	}

	private function bool(array $params, string $key): bool {
		$value = $params[$key] ?? false;
		return $value === true || $value === 'true' || $value === '1' || $value === 1 || $value === 'on';
	}

	private function setBool(array &$config, array $params, string $key): void {
		$config[$key] = $this->bool($params, $key);
	}

	private function setStringIfPresent(array &$config, array $params, string $sourceKey, ?string $targetKey = null): void {
		$value = $this->string($params, $sourceKey);
		if ($value !== '') {
			$config[$targetKey ?? $sourceKey] = $value;
		}
	}

	private function setListIfPresent(array &$config, array $params, string $key): void {
		$list = $this->parseList((string)($params[$key] ?? ''));
		if ($list !== []) {
			$config[$key] = $list;
		}
	}

	private function setEnumIfPresent(array &$config, array $params, string $key, array $allowed): void {
		$value = $this->string($params, $key);
		if ($value === '') {
			return;
		}
		if (!\in_array($value, $allowed, true)) {
			throw new \InvalidArgumentException($this->l10n()->t('Invalid value for %s', [$this->fieldLabel($key)]));
		}
		$config[$key] = $value;
	}

	/**
	 * Beschriftung des Felds, wie sie auf der Seite steht - die Meldung nennt
	 * sonst den internen Schlüssel ("provider-params").
	 */
	private function fieldLabel(string $key): string {
		return match ($key) {
			'provider-params' => $this->l10n()->t('Provider params JSON'),
			'auth-params' => $this->l10n()->t('Auth params JSON'),
			'exchange-token-mode-before-introspection' => $this->l10n()->t('Token exchange mode'),
			default => $key,
		};
	}

	private function setJsonIfPresent(array &$config, array $params, string $key): void {
		$value = \trim((string)($params[$key] ?? ''));
		if ($value === '') {
			return;
		}
		$decoded = \json_decode($value, true);
		if (\json_last_error() !== JSON_ERROR_NONE || !\is_array($decoded)) {
			throw new \InvalidArgumentException($this->l10n()->t('%s must be a valid JSON object or array', [$this->fieldLabel($key)]));
		}
		$config[$key] = $decoded;
	}

	private function parseList(string $value): array {
		$items = \preg_split('/[\r\n, ]+/', $value) ?: [];
		return \array_values(\array_filter(\array_map('trim', $items), static function ($item) {
			return $item !== '';
		}));
	}

	private function listToText($value): string {
		return \is_array($value) ? \implode("\n", $value) : (string)$value;
	}

	private function encodeJsonField($value): string {
		if (!\is_array($value) || $value === []) {
			return '';
		}
		return \json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
	}

	private function encodeConfig(array $config): string {
		return \json_encode($config, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
	}
}
