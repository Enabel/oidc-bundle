# Enabel OIDC for Symfony

[![CI](https://github.com/Enabel/oidc-bundle/actions/workflows/ci.yml/badge.svg)](https://github.com/Enabel/oidc-bundle/actions/workflows/ci.yml)

Staff sign-in through OpenID Connect (Entra ID) for Enabel's Symfony applications, on top of the
native `oidc_login` authenticator: client authentication with a certificate or a secret, failure
handling, entry point, guards while the sign-in is off, staff check, profile photo, a command that
checks the credential against the provider, test doubles for the application's own tests and the
script that rotates the certificate.

```yaml
# config/packages/enabel_oidc.yaml
enabel_oidc:
    login_route: app_login
    staff_domain: enabel.be
```

## Documentation

Read the [documentation](docs/index.md): installation, configuration, the firewall block, what
stays in the application, the test doubles and the rotation of the certificate.

## Installation

```bash
composer require enabel/oidc-bundle
```

## License

MIT License (MIT): see the [License File](LICENSE) for more details.
