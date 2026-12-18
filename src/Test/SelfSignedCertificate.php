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

namespace Enabel\OidcBundle\Test;

/**
 * A certificate and its private key, generated when the test runs: no key is
 * ever stored in the repository. Its thumbprints are computed by OpenSSL, not
 * the way the application computes them.
 */
final readonly class SelfSignedCertificate
{
    private function __construct(
        public string $certificatePem,
        public string $privateKeyPem,
    ) {
    }

    public static function create(int $days = 30): self
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        if (false === $key) {
            throw new \RuntimeException('OpenSSL could not generate a private key: '.openssl_error_string());
        }

        $request = openssl_csr_new(['commonName' => 'oidc-bundle-test'], $key, ['digest_alg' => 'sha256']);
        if (!$request instanceof \OpenSSLCertificateSigningRequest) {
            throw new \RuntimeException('OpenSSL could not build a certificate request: '.openssl_error_string());
        }

        $certificate = openssl_csr_sign($request, null, $key, $days, ['digest_alg' => 'sha256']);
        if (false === $certificate || !openssl_x509_export($certificate, $certificatePem) || !openssl_pkey_export($key, $privateKeyPem)) {
            throw new \RuntimeException('OpenSSL could not sign the certificate: '.openssl_error_string());
        }

        return new self((string) $certificatePem, (string) $privateKeyPem);
    }

    /**
     * The value of OIDC_CLIENT_CERTIFICATE: the certificate, then its key.
     */
    public function bundle(): string
    {
        return $this->certificatePem.$this->privateKeyPem;
    }

    /**
     * What the "x5t#S256" header of an assertion signed with this certificate must be.
     */
    public function sha256Thumbprint(): string
    {
        return rtrim(strtr(base64_encode((string) openssl_x509_fingerprint($this->certificatePem, 'sha256', true)), '+/', '-_'), '=');
    }

    /**
     * The thumbprint as the Entra portal lists it: SHA-1, upper-case hexadecimal.
     */
    public function sha1Thumbprint(): string
    {
        return strtoupper((string) openssl_x509_fingerprint($this->certificatePem, 'sha1'));
    }
}
