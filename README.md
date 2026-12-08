# OpenID Connect for owncloud.online

Authentication and SSO with OpenID Connect (OIDC) for owncloud.online Server. This is a
PHP 8.4 fork of the upstream `openidconnect` app, maintained by BW-Tech GmbH for
[owncloud.online](https://github.com/BWTECH-github/owncloud.online) at
[BWTECH-github/openidconnect](https://github.com/BWTECH-github/openidconnect).

The app integrates an external Identity Provider (Keycloak, Kopano Konnect, Ping
Federate, ADFS, Azure AD, etc.) into owncloud.online as the primary login mechanism.

## Features

- Login on the owncloud.online web UI through an external OpenID Connect provider.
- Bearer-token authentication for desktop, mobile and Phoenix clients via the
  registered auth module.
- WebDAV/Sabre Bearer / PoP token authentication.
- Automatic provisioning of unknown users on first login (configurable).
- Optional automatic update of email and display name on each login.
- Optional group sync from a provider claim (e.g. Entra app roles) on each login.
- Optional automatic redirect from the owncloud.online login page to the IdP.
- Front-channel logout endpoint for IdP-initiated logout.
- RFC 8693 token exchange before introspection (e.g., refresh-token → access-token).
- Restriction of OIDC logins to specific user backends.
- Routing-policy cookie based on a user-info claim (for ocis routing).

## Requirements

- owncloud.online 11 (`<owncloud min-version="11">` in `info.xml`); version 3.x
  is the line for the owncloud.online 11.1 redesign and still runs on 11.0.
- PHP 8.4 or newer.
- A working distributed memory cache (Redis, Memcached, APCu) - the app refuses
  to boot otherwise on non-CLI requests.
- An OpenID Connect provider that exposes a `.well-known/openid-configuration`
  document.

## Installation

```bash
cd /path/to/owncloud/apps
git clone https://github.com/BWTECH-github/openidconnect.git
cd openidconnect
composer install --no-dev
chown -R www-data:www-data .
cd ../..
sudo -u www-data ./occ app:enable openidconnect
```

Replace `www-data` with the user under which your web server runs.

## Configuration

The app reads its configuration from `config/config.php` under the
`openid-connect` key (or - if present - from the `appconfig` table). Minimum
configuration:

```php
<?php
$CONFIG = [
    'openid-connect' => [
        'provider-url'  => 'https://idp.example.com',
        'client-id'     => 'owncloud-online',
        'client-secret' => 'change-me',
        'loginButtonName' => 'Login via OpenID Connect',
        'mode'          => 'userid',          // or 'email'
        'search-attribute' => 'preferred_username',
    ],
];
```

### Common keys

| Key | Type | Description |
| --- | --- | --- |
| `provider-url` | string | Issuer URL of the IdP. |
| `client-id` | string | OAuth2 client id registered with the IdP. |
| `client-secret` | string | OAuth2 client secret. |
| `scopes` | string[] | Scopes to request. Defaults to `['openid', 'profile', 'email']`. |
| `mode` | string | `userid` (default) maps the IdP attribute to the owncloud.online user id; `email` looks the user up by email. |
| `search-attribute` | string | Claim used to identify the user. Defaults to `email`. |
| `loginButtonName` | string | Label of the alternative login button. |
| `autoRedirectOnLoginPage` | bool | If `true`, the login page redirects to the IdP automatically. |
| `redirect-url` | string | Override the OAuth2 redirect URL. |
| `post_logout_redirect_uri` | string | URL to redirect to after IdP logout. |
| `auto-provision` | array | See *Auto provisioning* below. |
| `allowed-user-backends` | string[] | Restrict logins to users from these backend classes. |
| `provider-params` | array | Static OpenID configuration if `.well-known` is unavailable. |
| `auth-params` | array | Extra query parameters added to the authorization request. |
| `token-introspection-endpoint-client-id` | string | Client used for RFC 7662 introspection. |
| `token-introspection-endpoint-client-secret` | string | Secret for the introspection client. |
| `exchange-token-mode-before-introspection` | string | `access-token` or `refresh-token`; performs an RFC 8693 exchange before introspection. |
| `use-access-token-payload-for-user-info` | bool | Use the JWT payload instead of `userinfo`. |
| `use-access-token-introspection-for-user-info` | bool | Use introspection results as the user-info source. |
| `jwt-self-signed-jwk-header-supported` | bool | Accept a JWK embedded in the token header. The key must be one of the provider's JWKS (`jwks_uri`). |
| `accepted-issuers` | string[] | Optional. Tokens are only accepted from these `iss` values (trailing slash ignored). Unset: every issuer the provider's keys sign for, as before. |
| `allow-unverified-email` | bool | Off by default: when the provider marks the e-mail address as unverified (`email_verified: false`) and the identity claim is `email`, an administrator or group administrator account is bound to the provider's `sub` at its first such login and afterwards only accepts that `sub` (a different provider URL binds anew). Working logins are not affected; other accounts, verified addresses and providers without the claim (Entra ID) neither. `true` switches the binding off. Reset a binding with `occ user:setting <uid> openidconnect admin-subject --delete`. |
| `token-aud-check` | bool | **On by default.** The access token must name this relying party, so a token the same issuer minted for another client is rejected (OC10-115, OC10-147). The token is accepted when `aud` contains the expected audience (the `client-id`, or `audience` below); failing that, when the most authoritative client-naming claim it carries — `azp`, then `appid`, then `client_id` (RFC 7662 §2.2) — equals the `client-id`. That is why an IdP that puts a resource name into `aud` or leaves it out (Keycloak writes `account` or nothing, Entra ID v1.0 the App ID URI, AD FS `microsoft:identityserver:…`) keeps working, including configurations taken over from server version 10. Set to `false` only for an IdP that can neither be fixed nor name this instance: that reopens both findings. |
| `audience` | string or list | Optional, same key as upstream openidconnect 2.3.5/2.4.2. The value(s) the provider sends in `aud`; they **replace** the `client-id` as the expected audience and switch the `azp`/`appid`/`client_id` fallback off. Only set it to a value that only this instance can be issued a token for. An empty string or list rejects every token. |
| `ocis-routing-policy-claim` | string | User-info claim that drives the routing-policy cookie. |
| `ocis-routing-policy-cookie` | string | Cookie name (default `owncloud-selector`). Letters, digits, `-` and `_`; names of the server's own cookies (`oc_…`, `oc<instance id>`) are refused. |
| `ocis-routing-policy-cookie-directives` | string | Cookie directives (default `path=/;`). Taken over: `path`, `max-age`, `expires`, `samesite`, `secure`, `httponly`; `domain` only outside owncloud.online SaaS. |

`use-token-introspection-endpoint` from openidconnect 1.0.0–2.1.x is not
evaluated any more, as upstream since 2.2.0: a JWT is verified locally against
the provider's JWKS and stays valid until its `exp`, even if the provider has
revoked it; only opaque tokens are sent to introspection. Configurations taken
over from those versions keep the key, but it has no effect. The same holds
for `insecure` (removed from the settings page in 3.1.1): requests to the
provider go through the core HTTP client, which always verifies TLS. Import
the provider's CA with `occ security:certificates:import <file>` instead.

Outside the configuration block, `config.php` takes
`'openid-connect.restrict-outbound' => true|false` (strings like `"true"` from
`occ config:system:set` count as well). When on, requests to the provider
(discovery, JWKS, token, user info, introspection, profile picture) only reach
public addresses: the host must resolve to public IPs only (IPv4 through the
system resolver including `/etc/hosts`, IPv6 from DNS), the connection is
pinned to all checked addresses, numeric host forms such as `2130706433` are
refused and every redirect is checked the same way (`Authorization` is not
sent on to another host). Behind a proxy (`proxy` in `config.php`) the proxy
resolves the name itself, so the check applies but not the pinning. The
connection setup may take 5 seconds; a failed discovery request is remembered
for one minute. Default: on in owncloud.online
SaaS, off everywhere else, so a self-hosted provider in the local network keeps
working. `'openid-connect.outbound-allow' => ['idp.intern.example',
'10.20.0.0/16']` allows single hosts or networks despite the check (provider
in the own data centre or behind a VPN).

The settings page never shows stored secrets (`client-secret`,
`token-introspection-endpoint-client-secret`); leaving the field empty keeps
the stored value, and the generated configuration shows `********` instead
(fill in the secret yourself when copying it). Without a client secret, tokens
signed with HMAC (`HS256` …) are refused.

### Which claim identifies the account

The account is found through the claim in `search-attribute`. With `email`
(the default) every account is only as safe as the provider's check of the
address: in `mode` `userid` the address is taken as the user id (guests, for
example, have their address as user id), in `mode` `email` the account with
that address is used. The binding described under `allow-unverified-email`
covers administrator and group administrator accounts only, needs
`email_verified: false` and a `sub` from the provider and starts with the first
such login. So let the provider verify addresses that users can change
(Keycloak: *Verify email*, or users cannot edit their e-mail), or identify
accounts by a claim users cannot change themselves (e.g. `preferred_username`
when the provider does not let users edit it, `sub`, Entra ID `oid`), and limit
`allowed-user-backends` to the backends the provider is responsible for.

### Auto provisioning

```php
'openid-connect' => [
    // ...
    'auto-provision' => [
        'enabled' => true,
        'groups'  => ['oidc-users'],
        'email-claim'        => 'email',
        'display-name-claim' => 'name',
        'picture-claim'      => 'picture',
        'provisioning-claim'     => 'roles',
        'provisioning-attribute' => 'owncloud-online-user',
        'update' => [
            'enabled' => true,   // sync e-mail and display name on each login
        ],
    ],
],
```

`provisioning-claim` and `provisioning-attribute` together gate provisioning:
the user is only created if the claim contains the listed attribute.

### Group sync (roles from the provider)

On every web login the groups listed in `map` follow the values of a
claim, for example the app roles of a Microsoft Entra ID app registration.
Also editable in *Administration → OpenID Connect → Groups from the provider*.

```php
'openid-connect' => [
    // ...
    'group-sync' => [
        'claim' => 'roles',              // nested keys with dots, e.g. realm_access.roles (Keycloak)
        'map'   => [
            'Lehrkraft'    => 'Lehrkräfte',   // value in the claim => existing group
            'Verwaltung'   => 'Verwaltung',
            'Schulleitung' => 'Schulleitung',
        ],
    ],
],
```

- Only the groups in `map` are managed: a matching value adds the account, a
  missing one removes it. Other groups are never touched, no group is created
  (the settings form refuses groups that do not exist).
- The claim is read from the verified ID token first (Entra puts `roles` and
  `groups` only there), then from the user info.
- A missing claim means "no role": Entra omits `roles` when nothing is
  assigned, and a revoked role must really end the access. If the sync fails,
  the login is refused.
- Use values only administrators of the provider can assign: app roles
  (`roles`) or group object IDs. Never map display names of groups users can
  create themselves (Teams, Microsoft 365 groups).
- Token renewals of the web session adjust the groups as well when the new ID
  token carries the claim. Bearer tokens do so only when the provider issued
  them to this client (`azp`/`appid`/`client_id` = `client-id`); tokens of
  desktop and mobile clients, which have client IDs of their own, change no
  groups. A token without the claim leaves the groups as they are; only the
  web login treats a missing claim as "no role".
- A claim name is first looked up as a whole (e.g.
  `https://example.org/roles`), then as a path with dots.
- Entra: define the app roles in the app registration (*App roles*), assign
  them under *Enterprise applications → Users and groups*. With more than 200
  groups Entra sends no `groups` claim at all (overage) - another reason to use
  app roles.

## OCC commands

This app does not register any custom OCC commands. Operate it through the
standard ones:

| Command | Purpose |
| --- | --- |
| `occ app:enable openidconnect` | Enable the app. |
| `occ app:disable openidconnect` | Disable the app. |
| `occ config:list system` | Inspect the configured `openid-connect` block. |
| `occ config:system:set openid-connect ...` | Edit configuration without touching `config.php`. |
| `occ user:delete <uid>` | Remove a provisioned user. |

## Daily usage

- Users open `/login` and are either redirected to the IdP automatically (if
  `autoRedirectOnLoginPage` is set) or click the configured login button. An
  empty `loginButtonName` shows "OpenID Connect".
- After the IdP login users land on the page they originally requested
  (`redirect_url`, e.g. a file link or an OAuth2 authorization of a client),
  otherwise on the start page. Targets containing `@` are dropped, as in the
  core login.
- If the identity from the IdP matches no usable account (unknown user,
  not unique, wrong user backend, auto provisioning off), users see a
  translated page with a link back to the login page (no link when
  `autoRedirectOnLoginPage` is set) and, if the IdP publishes an
  `end_session_endpoint`, a link to sign out there (otherwise the IdP signs the
  same account in again). The log names the cause without the identity, e.g.
  `OpenID::login: the account belongs to a user backend that is not in
  allowed-user-backends (OC\User\Database)`.
- Desktop and mobile clients send the IdP's access token in the `Authorization`
  header (`Bearer ...` or `PoP ...`). The auth module verifies the token via
  signature or introspection, looks up / provisions the user and continues.
- Logout from owncloud.online calls `revokeToken` and `signOut` on the IdP. The
  back-channel logout endpoint at `/apps/openidconnect/logout` accepts an `iss`
  / `sid` pair from the IdP and invalidates the cached session.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `A real distributed mem cache setup is required` on boot | No memcache configured. | Configure Redis, Memcached or APCu in `config.php` (`memcache.distributed`). |
| `Configuration issue in openidconnect app` thrown on login | `openid-connect` config missing or unreadable. | Verify `config:list system` output and provider URL. |
| `Self signed JWK header is not valid` | IdP issues self-signed JWK headers. | Set `jwt-self-signed-jwk-header-supported => true` if you trust the IdP. |
| `Token cannot be verified` | Signature check failed (clock skew, wrong issuer, stale JWKS). | Check IdP `jwks_uri` reachability and server time sync. |
| Page `Sign-in with the identity provider failed`, `/apps/openidconnect/config` answers `503`, Bearer requests get `401`, OIDC sessions end; log warning `OpenID Connect provider request failed: <method> <url>: <exception>: <message>` | The IdP could not be reached, answered with an error status or returned no usable discovery document. The warning names the URL and the cause. | Check DNS, firewall, proxy and TLS from the server to the IdP, e.g. `curl <provider-url>/.well-known/openid-configuration`. Requests to the IdP time out after 60 s. |
| Page "The login with your external account did not work" | See the `OpenID::login:` warning in the log: `no account matches the identity` (create the account or enable auto provisioning), `several accounts match the identity` (de-duplicate e-mails or use `mode=userid`), `... not in allowed-user-backends (<class>)`, `the configured claim is missing in the user info (<claim>)` (fix `search-attribute`), `the claim or value required for auto provisioning is missing (<claim>)`, `creating the account failed`. | As named in the log line. |
| Login ends on the start page instead of the requested page | owncloud.online 11.1 core with openidconnect older than 3.0.0 (the core no longer evaluates `redirect_url` for the default page). | Update to 3.0.0. |
| Login loop on `/login` | `autoRedirectOnLoginPage` plus an IdP that bounces back without a session. | Disable `autoRedirectOnLoginPage` while debugging. |
| Bearer auth fails on WebDAV | Token expired or `oca.openid-connect.2` cache stale. | Re-authenticate; clear the memcache namespace `oca.openid-connect.2`. |

Enable debug logging in `config.php` (`'loglevel' => 0`) to capture the verbose
trace messages this app emits via the `OpenID` log context.

## Attribution

Fork of an open-source app licensed under GPLv2; the original copyright notices
are kept in the source files and the upstream history is preserved. This fork
is maintained by BW-Tech GmbH under the same licence. Issues and pull requests
go to <https://github.com/BWTECH-github/openidconnect/issues>.
