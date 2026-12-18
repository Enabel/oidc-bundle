# Enabel OIDC

## Why

Impala and EAgle each carried their own copy of the same code: the client authentication against
Entra with a certificate, the failure handler, the entry point, the guards, the staff check, the
photo sync, the command checking the credential and the script rotating the certificate. This
bundle is that common core. The application keeps what is its own: the user, the user provider,
the login page and its texts.

The authenticator itself is Symfony's `oidc_login`. The bundle provides the services it refers to,
by service id, in the application's firewall.

## Installation

```bash
composer require enabel/oidc-bundle
```

The Flex recipe (`Enabel/recipes`) adds `config/packages/enabel_oidc.yaml`, the routes file and the
`OIDC_*` variables to `.env`. It only adds files, it never removes one. If the application already
has a `config/routes/security.yaml`, the recipe leaves it alone: check it loads
`security.route_loader` (see [routes](#routes)).

Without the recipe, create the three by hand as described below.

`SyncProfilePictureListener` flushes the profile picture through the `doctrine` service when there
is one (`doctrine/doctrine-bundle` is only suggested). Without Doctrine the photo is still set on
the user, but nothing is flushed: saving it is up to the application.

## Configuration

```yaml
# config/packages/enabel_oidc.yaml
enabel_oidc:
    login_route: app_login
    staff_domain: enabel.be
    # firewall: main
    # failure_display: flash
    # enabled: '%env(bool:default::OIDC_ENABLED)%'
```

| Key | Default | Meaning |
|---|---|---|
| `login_route` | required | Route of the local login form: where a refused sign-in goes back to, and where the entry point leads while OIDC is off. |
| `staff_domain` | required | E-mail domain of the staff. An empty string refuses every OIDC sign-in: no domain is staff, it does not lift the restriction. |
| `firewall` | `main` | Name of the firewall holding `oidc_login`. The start route, the entry point and the guard of a failed start follow it. |
| `failure_display` | `flash` | How a refused sign-in is shown: `flash` or `session`, see [failure display](#failure-display). |
| `enabled` | `%env(bool:default::OIDC_ENABLED)%` | Whether the staff sign-in goes through OIDC. While false, `/auth/oidc/*` answers 404 and the entry point leads to the login form. |

Environment variables:

| Variable | Meaning |
|---|---|
| `OIDC_ENABLED` | `true` to sign the staff in through OIDC. |
| `OIDC_PROVIDER_URI` | The tenant, e.g. `https://login.microsoftonline.com/<tenant>/v2.0`. |
| `OIDC_CLIENT_ID` | Application (client) id of the App Registration. |
| `OIDC_CLIENT_CERTIFICATE` | The certificate in PEM, then its private key in PEM (not encrypted). Preferred. |
| `OIDC_CLIENT_SECRET` | Client secret, used when there is no certificate. |
| `OIDC_USER_IDENTIFIER_CLAIM` | Claim identifying the user. Set `preferred_username` in production: it is the sign-in address in Entra v2.0 ID tokens, while `email` may be absent or differ. |

An application that does not declare some of them at all (not even empty) still compiles, also in
`prod`, and runs with OIDC off. Using a credential that is missing fails, with a message naming the
variable.

The bundle declares the Monolog channel `oidc` and exposes the Twig global `oidc_enabled`.

## Routes

The `/auth/oidc/start` and `/auth/oidc/check` routes are created by the firewall's `oidc_login`.
They exist only if the application loads the security route loader:

```yaml
# config/routes/security.yaml
security_routes:
    resource: security.route_loader
    type: service
```

An application that only loads `security.route_loader.logout` has no `/auth/oidc/*` route.

## The firewall

This is the block of the test kernel (`tests/Kernel/TestKernel.php`), the reference the tests run
against. Paste it and change the provider and the names.

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            lazy: true
            provider: app_user_provider
            entry_point: Enabel\OidcBundle\Security\OidcEntryPoint
            oidc_login:
                # A variable that is not declared at all still lets the container compile.
                provider_uri: '%env(string:default::OIDC_PROVIDER_URI)%'
                client_id: '%env(string:default::OIDC_CLIENT_ID)%'
                client_authentication: Enabel\OidcBundle\Security\OidcClientAuthentication
                scope: [openid, profile, email]
                user_data_source: id_token
                user_identifier_claim: '%env(default:enabel_oidc.default_claim:OIDC_USER_IDENTIFIER_CLAIM)%'
                # The default is 0: a provider whose clock runs a fraction of a second ahead of
                # ours would have its ID tokens refused.
                allowed_time_drift: 30
                start_path: /auth/oidc/start
                check_path: /auth/oidc/check
                failure_handler: Enabel\OidcBundle\Security\OidcLoginFailureHandler
                http_client: enabel_oidc.http_client

    access_control:
        - { path: ^/auth/oidc/, roles: PUBLIC_ACCESS }
```

The block needs nothing else: the bundle defines the parameter `enabel_oidc.default_claim`
(`preferred_username`), the claim used when `OIDC_USER_IDENTIFIER_CLAIM` is empty. Entra v2.0 ID
tokens carry the sign-in address in `preferred_username`, not always in `email`. To use another
default, redefine the parameter in the application (the application's value wins). Replace the
placeholder by the claim your tenant fills with the sign-in address; the bundle's test kernel sets
`email`, which is a test value, not a recommendation:

```yaml
parameters:
    enabel_oidc.default_claim: <claim_name>
```

If the application configures `nelmio_security`, the provider's host belongs in
`nelmio_security.external_redirects.allow_list`: `login.microsoftonline.com` in production, and
AuthProxy's host on previews. Without it the redirect to the provider is blocked, and the bundle does
not add it for the application. If a CSP is enforced, the same hosts go in its `form-action`.

```yaml
nelmio_security:
    external_redirects:
        allow_list:
            - login.microsoftonline.com
```

The four service ids are `Enabel\OidcBundle\Security\OidcClientAuthentication` (certificate or
secret), `Enabel\OidcBundle\Security\OidcLoginFailureHandler`, `Enabel\OidcBundle\Security\OidcEntryPoint`
and `enabel_oidc.http_client` (an alias of `http_client`). These four ids are public API, covered
by semver: the firewalls of the applications name them. Keep `allowed_time_drift: 30` and the
`PUBLIC_ACCESS` rule: without the rule, the callback is itself behind the login.

A firewall that is not called `main` (an admin firewall): set the `firewall` key to its name.

## What stays in the application

- **The user provider** calls the staff check before it loads or creates the account:

  ```php
  public function __construct(private StaffIdentifier $staffIdentifier, ...) {}

  public function loadUserByIdentifier(string $identifier, array $attributes = []): UserInterface
  {
      $user = $this->users->findOneBy(['email' => $identifier]);
      // Claims are only present on the OIDC path: the local form's accounts are not staff.
      if ([] !== $attributes) {
          $this->staffIdentifier->assertStaff($identifier, $user?->getEmail());
      }
      // ...
  }
  ```

  The provider implements `AttributesBasedUserProviderInterface`. An application that identifies
  its users by another claim (OpenEnabel, with `oid`) still checks the sign-in address: it passes
  the e-mail claim from `$attributes` to `assertStaff()`, not the identifier.

  `assertStaff($identifier, $storedAddress)` refuses an address that is not a plain one on
  `staff_domain`, and an address that only looks like the stored one (case and accent composition
  may vary, nothing else). The second argument is the address already known for this identifier,
  or `null`. It throws a `CustomUserMessageAuthenticationException` with the message key
  `enabel_oidc.not_staff`.
- **The last-login listener**, if the application records one.
- **The login page**, with its link to `/auth/oidc/start` while `oidc_enabled`.
- **The texts**, see [translation](#translation).
- **The profile picture**: a user implementing `Enabel\OidcBundle\User\ProfilePictureAwareInterface`
  (`setProfilePicture(string $bytes)`, with any return type: a fluent `: static` setter is fine) receives the photo read on Microsoft Graph at sign-in,
  and the listener flushes through the `doctrine` service when it exists (without it, nothing is
  flushed). A sign-in never fails because of the
  photo. The provider's access and refresh tokens are removed from the security token (so from the
  session) for every OIDC sign-in.

## Failure display

A refused sign-in is logged on the `oidc` channel, then redirected to `login_route`.

- `flash` (default): a translated message is added to the `danger` flash bag. The login page shows
  the flash messages. With no session, or a session without flash bag, the redirect and the log
  still happen.
- `session`: a fresh exception, carrying only the message key and its data (never the reason or
  the provider's answer), is stored under `SecurityRequestAttributes::AUTHENTICATION_ERROR`. The
  login page reads it with `AuthenticationUtils::getLastAuthenticationError()` and translates
  `$error->getMessageKey()` and `getMessageData()` in the `security` domain, as the stock Symfony
  login form does.

In both modes the user only gets the message key of the exception: the reason is in the log.

## Translation

The staff check message is `enabel_oidc.not_staff`, in the `security` domain, with a `{domain}`
parameter. English, French and Dutch are provided. To reword it, translate the key in the
application:

```yaml
# translations/security+intl-icu.en.yaml
enabel_oidc.not_staff: 'Sign in with your Enabel account (@{domain}).'
```

## Logs

The bundle declares the Monolog channel `oidc`. In production the application writes it:

```yaml
# config/packages/monolog.yaml
when@prod:
    monolog:
        handlers:
            oidc:
                type: stream
                path: php://stderr
                level: info
                channels: [oidc]
                formatter: monolog.formatter.json
```

Logged: codes, claim names, reasons written by the code. The bundle never writes a secret, a key, a
token or a claim value, and the provider's `error_description` reaches neither the `oidc` channel nor
the authenticator-failure record that Symfony writes on the `security` channel (its message holds the
description: the bundle redacts it there).

That guarantee stops there. With the default `response_mode=query`, the callback URL carries the
`error_description` in its query string, and two places outside the bundle record that URL: the
`request` channel (Symfony's "Matched route" record, at info level, with the `request_uri`) and the
web server's access log. An application that cares can lower or exclude the `request` channel in
production: exclude it from the production handler with `channels: ['!request']` (on the
`fingers_crossed` handler if you use one); the access
log is the host's to configure.

## Credential check

```bash
symfony console enabel:oidc:check-credential
symfony console enabel:oidc:check-credential --thumbprint
```

The first asks the provider for a token of its own (`client_credentials`), authenticated as a
sign-in is, and ends with `[OK]` when the provider accepts the credential. Neither the token nor
the provider's error description is printed. `--thumbprint` only prints the SHA-1 thumbprint of the
certificate, without calling the provider.

Never read a file that may contain `OIDC_CLIENT_CERTIFICATE` (`.env.local` included) with `cat`,
`grep` or an editor tool: list the names (`grep -oE '^[A-Z_]+=' .env.local`) or use `--thumbprint`.

## Tests

`Enabel\OidcBundle\Test\FakeOidcProvider` is an in-memory provider (discovery document, signing
keys, token endpoint) that stands in for the HTTP client of `oidc_login`: ID tokens are really
signed and verified. Its client id is `app-test`, its issuer `https://idp.test`, its secret
`test-secret`. `Enabel\OidcBundle\Test\SelfSignedCertificate::create()` generates a certificate
and its key (nothing is stored in the repository).

```yaml
# config/services.yaml
when@test:
    services:
        Enabel\OidcBundle\Test\FakeOidcProvider: ~
        enabel_oidc.http_client:
            alias: Enabel\OidcBundle\Test\FakeOidcProvider
```

Set `OIDC_PROVIDER_URI=https://idp.test`, `OIDC_CLIENT_ID=app-test` and
`OIDC_CLIENT_SECRET=test-secret` for the test environment, then drive the flow. Also set
`OIDC_ENABLED=true` for the tests that go through the flow (the OIDC routes answer 404 while it is
false; the bundle's own tests set it per test). Set `OIDC_USER_IDENTIFIER_CLAIM=email` in `.env.test`:
`FakeOidcProvider::willIssue()` issues an `email` claim, not a `preferred_username` one.

```php
FakeOidcProvider::willIssue(['email' => 'jane.doe@enabel.be', 'sub' => 'abc']);
FakeOidcProvider::trustCertificate($certificate);   // from now on, only an assertion signed with it
FakeOidcProvider::willServePhoto($bytes);
FakeOidcProvider::reset();                          // between two tests
```

`lastTokenRequest()`, `photoRequests()`, `requestCount()`, `breakKeys()` and `actAs()` are there to
assert on what the application sent and to make the provider misbehave. The state is static: the
kernel is rebuilt between two requests.

## Rotating the certificate

```bash
vendor/bin/enabel-oidc-certificate --app <name> [options]
```

Run it from the application's root. It generates a certificate (`/CN=<name>`, named
`<name> <date>` on the App Registration), adds it to Entra, checks it from this machine with
`enabel:oidc:check-credential` (again and again while Entra propagates the key; nothing is stored
unless it answers `[OK]`), stores it on the Upsun environment (which redeploys), then checks it
there.

| Option | Meaning |
|---|---|
| `--app <name>` | Required. Letters, digits, `.`, `_`, `-`. |
| `--project <id>` | Upsun project, passed as `-p` to every `upsun` call. For a repository that is not linked to its project. |
| `--environment <env>` | Upsun environment the certificate is stored on (default `main`). |
| `--console "<command>"` | How to run the console on this machine, split on spaces (default `symfony console`). |
| `--before-merge` | The environment has no `enabel:oidc:check-credential` yet (the one-cut migration): skip the check there and print what to run once deployed. |
| `--dry-run` | Generate only, show what would be done. |
| `--prune` | Remove from Entra the certificates of the environment that are no longer used. Those of developers' machines are left alone. Run it only after the acceptance and the clean-up of the former sign-in: if that one still uses a certificate of the same App Registration, `--prune` offers to delete it, and that certificate is the revert path. |
| `--local` | Give this machine a certificate of its own, written to `.env.local` (`--local --dry-run` shows what it would do). |
| `-h`, `--help` | Show the help. |

Environment: `CERT_DAYS` (validity, default 365), `ENABEL_OIDC_CHECK_INTERVAL` (seconds between two
checks, default 10), `ENABEL_OIDC_CHECK_TIMEOUT` (seconds before giving up, default 120).

Requirements: `openssl`, `jq`, `az` (logged in on the tenant), the console, and `upsun` (logged in)
or, with `--local`, the Symfony CLI: the variables are read with `symfony php -r`.

With `--console "docker compose exec ..."` the check runs in a container: the script's variables
(`OIDC_CLIENT_CERTIFICATE`, `OIDC_PROVIDER_URI`, `OIDC_CLIENT_ID`) must be passed into it with
`-e`, for instance `--console "docker compose exec -e OIDC_CLIENT_CERTIFICATE -e OIDC_PROVIDER_URI -e OIDC_CLIENT_ID php php bin/console"`.
Otherwise the check fails, on purpose, before anything is stored.

The private key is written to a temporary directory removed on exit. It is also passed as an
argument to the `upsun` CLI, so it is briefly visible in the local process list: run this on a
machine you do not share. With `--local` it ends up in `.env.local`, which git ignores.

A developer's machine renews its own certificate with a Makefile line:

```make
oidc-local-cert: ; vendor/bin/enabel-oidc-certificate --app <name> --local
```
