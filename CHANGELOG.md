# Changelog

## 1.0.0-rc.1 - 2026-12-18

First release candidate.

- `oidc_login` services to refer to from the firewall: client authentication (certificate or
  secret), failure handler (`flash` or `session` display), entry point. The four service ids
  (`Enabel\OidcBundle\Security\OidcClientAuthentication`, `OidcLoginFailureHandler`,
  `OidcEntryPoint` and `enabel_oidc.http_client`) are public API, covered by semver.
- `staff_domain` is validated at compile time: no `@`, no whitespace (an empty string still refuses
  every sign-in).
- Guards: the start and check paths answer 404 while `OIDC_ENABLED` is false; a start that fails
  goes back to the login page instead of looping.
- `StaffIdentifier::assertStaff()`: plain address on the staff domain, no look-alike of a known
  account.
- Profile photo read on Microsoft Graph at sign-in; the provider's access and refresh tokens are
  dropped from the security token.
- `enabel:oidc:check-credential`: asks the provider for a token of its own; `--thumbprint` prints
  the thumbprint of the certificate.
- Monolog `oidc` channel; the provider's `error_description` is redacted from the `security`
  channel.
- `Enabel\OidcBundle\Test\FakeOidcProvider` and `SelfSignedCertificate` for the applications' tests.
- `vendor/bin/enabel-oidc-certificate`: rotates the certificate of the App Registration, checks it
  before storing it, stores it on Upsun or on a developer's machine.
