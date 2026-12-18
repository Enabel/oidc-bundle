<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

/*
 * This file is part of a Symfony Application built by Enabel.
 * Copyright (c) Enabel <https://github.com/Enabel>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Enabel\OidcBundle\Security;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Psr\Clock\ClockInterface;
use Symfony\Component\Security\Http\OAuth2\ClientAuthentication\ClientAuthenticationInterface;

/**
 * How the application proves who it is at the token endpoint of the OIDC provider.
 *
 * With a certificate (production, against Entra) it signs the assertion Entra
 * documents: PS256, the certificate named by "x5t#S256", the token endpoint as
 * audience. Symfony's own private_key_jwt names the key with "kid" and uses
 * another "typ", which Entra does not document.
 *
 * Without one (previews through AuthProxy, a developer's machine) it sends the
 * secret in the request body. When both are configured the certificate wins and
 * the secret is not sent.
 *
 * Nothing is read in the constructor: production runs with every OIDC variable
 * empty for as long as the sign-in is switched off. A credential that is missing
 * or cannot be read only fails when it is used, as a refused authentication.
 *
 * @see https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
 */
final readonly class OidcClientAuthentication implements ClientAuthenticationInterface
{
    private const string ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    /** Entra asks for a short-lived assertion: five to ten minutes at most. */
    private const int ASSERTION_LIFETIME = 300;

    public function __construct(
        #[\SensitiveParameter]
        private string $clientSecret,
        #[\SensitiveParameter]
        private string $clientCertificate,
        private ClockInterface $clock,
    ) {
    }

    public function authenticate(string $clientId, string $tokenEndpoint, array $options): array
    {
        $body = \is_array($options['body'] ?? null) ? $options['body'] : [];

        if ($this->hasCertificate()) {
            unset($body['client_secret']);
            $body['client_assertion_type'] = self::ASSERTION_TYPE;
            $body['client_assertion'] = $this->assertion($clientId, $tokenEndpoint);
        } elseif ('' !== $this->clientSecret) {
            $body['client_secret'] = $this->clientSecret;
        } else {
            throw new OidcCredentialException('The OIDC client has no credential: set OIDC_CLIENT_CERTIFICATE (a certificate and its private key) or OIDC_CLIENT_SECRET.');
        }

        $options['body'] = $body;

        return $options;
    }

    public function getMethod(): string
    {
        return $this->hasCertificate() ? 'private_key_jwt' : 'client_secret_post';
    }

    /**
     * The thumbprint as the Entra portal lists it (SHA-1, upper-case
     * hexadecimal), or null when no certificate is configured.
     */
    public function certificateThumbprint(): ?string
    {
        if (!$this->hasCertificate()) {
            return null;
        }

        return strtoupper(hash('sha1', $this->certificateDer()));
    }

    public function certificateExpiry(): ?\DateTimeImmutable
    {
        if (!$this->hasCertificate()) {
            return null;
        }

        $this->certificateDer();
        $validTo = (openssl_x509_parse($this->pem('CERTIFICATE')) ?: [])['validTo_time_t'] ?? null;
        if (!\is_int($validTo)) {
            throw new OidcCredentialException('The certificate in OIDC_CLIENT_CERTIFICATE cannot be read.');
        }

        return new \DateTimeImmutable('@'.$validTo);
    }

    private function hasCertificate(): bool
    {
        return '' !== trim($this->clientCertificate);
    }

    private function assertion(string $clientId, string $tokenEndpoint): string
    {
        $now = $this->clock->now()->getTimestamp();
        $header = [
            'alg' => 'PS256',
            'typ' => 'JWT',
            'x5t#S256' => rtrim(strtr(base64_encode(hash('sha256', $this->certificateDer(), true)), '+/', '-_'), '='),
        ];
        $payload = json_encode([
            'aud' => $tokenEndpoint,
            'iss' => $clientId,
            'sub' => $clientId,
            'jti' => bin2hex(random_bytes(16)),
            'nbf' => $now,
            'iat' => $now,
            'exp' => $now + self::ASSERTION_LIFETIME,
        ], \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);

        $privateKey = $this->pem('(?:[A-Z]+ )?PRIVATE KEY');
        // Checked here: OpenSSL would ask for the passphrase on a terminal.
        if (str_contains($privateKey, 'ENCRYPTED')) {
            throw new OidcCredentialException('The private key in OIDC_CLIENT_CERTIFICATE is encrypted: it must not be.');
        }

        try {
            $jws = new JWSBuilder(new AlgorithmManager([new PS256()]))
                ->withPayload($payload)
                ->addSignature(new JWKFactory()->fromKey($privateKey), $header)
                ->build();

            return new CompactSerializer()->serialize($jws, 0);
        } catch (\Throwable) {
            // Not chained: the trace of the library's exception holds the key as an argument.
            throw new OidcCredentialException('The private key in OIDC_CLIENT_CERTIFICATE cannot sign the assertion: an RSA key in PEM is expected.');
        }
    }

    /**
     * The certificate in binary (DER), which is what a thumbprint is the hash of.
     */
    private function certificateDer(): string
    {
        $pem = $this->pem('CERTIFICATE');
        $der = base64_decode((string) preg_replace('/-----[A-Z ]+-----|\s+/', '', $pem), true);

        // openssl_x509_parse() answers false for what is no certificate; the
        // other OpenSSL functions raise a warning, an exception in debug mode.
        if (false === $der || false === openssl_x509_parse($pem)) {
            throw new OidcCredentialException('The certificate in OIDC_CLIENT_CERTIFICATE cannot be read.');
        }

        return $der;
    }

    /**
     * One PEM block of the variable, which holds the certificate followed by
     * its private key, on several lines or on one line with literal "\n".
     */
    private function pem(string $label): string
    {
        $value = str_replace('\n', "\n", $this->clientCertificate);

        if (1 !== preg_match('/-----BEGIN ('.$label.')-----.+?-----END \1-----/s', $value, $matches)) {
            throw new OidcCredentialException('CERTIFICATE' === $label ? 'OIDC_CLIENT_CERTIFICATE holds no complete certificate in PEM.' : 'OIDC_CLIENT_CERTIFICATE holds no complete private key: the PEM of the key must follow the PEM of the certificate.');
        }

        return $matches[0];
    }
}
