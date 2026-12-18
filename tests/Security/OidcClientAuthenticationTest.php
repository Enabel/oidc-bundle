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

namespace Enabel\OidcBundle\Tests\Security;

use Enabel\OidcBundle\Security\OidcClientAuthentication;
use Enabel\OidcBundle\Security\OidcCredentialException;
use Enabel\OidcBundle\Test\SelfSignedCertificate;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;

/**
 * How the application proves who it is at the token endpoint: with the secret
 * (AuthProxy, a developer's machine) or, when a certificate is configured, with
 * the signed assertion Entra documents.
 *
 * @see https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
 */
final class OidcClientAuthenticationTest extends TestCase
{
    private const string TOKEN_ENDPOINT = 'https://idp.test/token';
    private const string CLIENT_ID = 'impala-test';
    private const string ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    /** 2026-12-16 12:00:00 UTC */
    private const int NOW = 1797422400;

    public function testTheSecretGoesInTheBodyWithoutACertificate(): void
    {
        $authentication = $this->authentication(secret: 's3cret');

        $body = $this->authenticate($authentication);

        self::assertSame('s3cret', $body['client_secret']);
        self::assertArrayNotHasKey('client_assertion', $body);
        self::assertArrayNotHasKey('client_assertion_type', $body);
        self::assertSame('client_secret_post', $authentication->getMethod());
    }

    public function testACertificateSignsTheAssertionEntraDocuments(): void
    {
        $certificate = SelfSignedCertificate::create();
        $authentication = $this->authentication(certificate: $certificate->bundle());

        $body = $this->authenticate($authentication);

        self::assertSame(self::ASSERTION_TYPE, $body['client_assertion_type']);
        $assertion = $this->parse($body['client_assertion']);
        self::assertSame(
            ['alg' => 'PS256', 'typ' => 'JWT', 'x5t#S256' => $certificate->sha256Thumbprint()],
            $assertion->getSignature(0)->getProtectedHeader(),
        );
        $claims = $this->claims($assertion);
        self::assertSame(self::TOKEN_ENDPOINT, $claims['aud']);
        self::assertSame(self::CLIENT_ID, $claims['iss']);
        self::assertSame(self::CLIENT_ID, $claims['sub']);
        self::assertSame(self::NOW, $claims['nbf']);
        self::assertSame(self::NOW, $claims['iat']);
        self::assertSame(self::NOW + 300, $claims['exp']);
        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $claims['jti']);
        self::assertTrue(
            new JWSVerifier(new AlgorithmManager([new PS256()]))
                ->verifyWithKey($assertion, JWKFactory::createFromCertificate($certificate->certificatePem), 0),
            'The assertion is signed with the private key of the certificate.',
        );
        self::assertSame('private_key_jwt', $authentication->getMethod());
    }

    /**
     * On Upsun, production inherits the secret previews use from the project
     * level: it must never be sent to Entra alongside the assertion.
     */
    public function testTheCertificateWinsAndTheSecretIsNotSent(): void
    {
        $authentication = $this->authentication(secret: 's3cret', certificate: SelfSignedCertificate::create()->bundle());

        $body = $this->authenticate($authentication);

        self::assertArrayNotHasKey('client_secret', $body);
        self::assertArrayHasKey('client_assertion', $body);
        self::assertSame('private_key_jwt', $authentication->getMethod());
    }

    /**
     * An Upsun variable holds one line: the line breaks of the PEM are written "\n".
     */
    public function testACertificateOnOneLineWithLiteralNewlinesIsAccepted(): void
    {
        $certificate = SelfSignedCertificate::create();
        $oneLine = str_replace("\n", '\n', $certificate->bundle());
        self::assertStringNotContainsString("\n", $oneLine);

        $body = $this->authenticate($this->authentication(certificate: $oneLine));

        $assertion = $this->parse($body['client_assertion']);
        self::assertSame($certificate->sha256Thumbprint(), $assertion->getSignature(0)->getProtectedHeader()['x5t#S256']);
        self::assertTrue(
            new JWSVerifier(new AlgorithmManager([new PS256()]))
                ->verifyWithKey($assertion, JWKFactory::createFromCertificate($certificate->certificatePem), 0),
        );
    }

    /**
     * A provider remembers the "jti" of an assertion: the same one twice is a replay.
     */
    public function testTwoAssertionsNeverShareAJti(): void
    {
        $authentication = $this->authentication(certificate: SelfSignedCertificate::create()->bundle());

        $first = $this->claims($this->parse($this->authenticate($authentication)['client_assertion']));
        $second = $this->claims($this->parse($this->authenticate($authentication)['client_assertion']));

        self::assertNotSame($first['jti'], $second['jti']);
    }

    public function testTheRestOfTheRequestIsLeftUntouched(): void
    {
        $options = [
            'body' => ['client_id' => self::CLIENT_ID, 'grant_type' => 'authorization_code', 'code' => 'the-code'],
            'timeout' => 7,
        ];

        foreach ([$this->authentication(secret: 's3cret'), $this->authentication(certificate: SelfSignedCertificate::create()->bundle())] as $authentication) {
            $authenticated = $authentication->authenticate(self::CLIENT_ID, self::TOKEN_ENDPOINT, $options);

            self::assertSame(7, $authenticated['timeout']);
            self::assertSame(self::CLIENT_ID, $authenticated['body']['client_id']);
            self::assertSame('authorization_code', $authenticated['body']['grant_type']);
            self::assertSame('the-code', $authenticated['body']['code']);
        }
    }

    /**
     * Production runs with every OIDC variable empty until the switch: building
     * the service must not fail, only using it.
     */
    public function testWithoutAnyCredentialTheExchangeFailsNotTheConstructor(): void
    {
        $authentication = $this->authentication();
        self::assertSame('client_secret_post', $authentication->getMethod());

        try {
            $this->authenticate($authentication);
            self::fail('Authenticating without any credential must fail.');
        } catch (OidcCredentialException $e) {
            self::assertStringContainsString('OIDC_CLIENT_SECRET', $e->getMessage());
            self::assertStringContainsString('OIDC_CLIENT_CERTIFICATE', $e->getMessage());
        }
    }

    public function testACertificateWithoutItsPrivateKeyIsRefusedByName(): void
    {
        $authentication = $this->authentication(secret: 's3cret', certificate: SelfSignedCertificate::create()->certificatePem);

        try {
            $this->authenticate($authentication);
            self::fail('A certificate without its private key cannot sign anything.');
        } catch (OidcCredentialException $e) {
            self::assertStringContainsString('OIDC_CLIENT_CERTIFICATE', $e->getMessage());
            self::assertStringContainsString('private key', $e->getMessage());
        }
    }

    /**
     * What a variable looks like once it was cut, pasted with something else
     * or filled with the wrong file: each is refused by name, and none of the
     * variable ends up in the message.
     */
    #[DataProvider('unusableCertificates')]
    public function testAnUnusableCertificateIsRefusedByName(\Closure $variable): void
    {
        $certificate = SelfSignedCertificate::create();
        $authentication = $this->authentication(secret: 's3cret', certificate: $variable($certificate));

        try {
            $this->authenticate($authentication);
            self::fail('A certificate that cannot be used must not authenticate anything, and the secret is no fallback.');
        } catch (OidcCredentialException $e) {
            self::assertStringContainsString('OIDC_CLIENT_CERTIFICATE', $e->getMessage());
            self::assertStringNotContainsString(substr($certificate->privateKeyPem, 100, 40), $e->getMessage());
            self::assertNull($e->getPrevious(), 'The trace of a library exception would carry the key.');
        }
    }

    public function testACertificateThatCannotBeReadHasNoThumbprintToShow(): void
    {
        $authentication = $this->authentication(certificate: "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n");

        foreach ([$authentication->certificateThumbprint(...), $authentication->certificateExpiry(...)] as $read) {
            try {
                $read();
                self::fail('Nothing can be read from it.');
            } catch (OidcCredentialException $e) {
                self::assertStringContainsString('OIDC_CLIENT_CERTIFICATE', $e->getMessage());
            }
        }
    }

    /**
     * @return iterable<string, array{\Closure(SelfSignedCertificate): string}>
     */
    public static function unusableCertificates(): iterable
    {
        yield 'cut before the end of the key' => [static fn (SelfSignedCertificate $c): string => substr($c->bundle(), 0, -300)];
        yield 'not PEM at all' => [static fn (): string => 'MIIC-not-a-pem'];
        yield 'a certificate that is not one' => [static fn (SelfSignedCertificate $c): string => "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n".$c->privateKeyPem];
        yield 'a key that is not one' => [static fn (SelfSignedCertificate $c): string => $c->certificatePem."-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n"];
        yield 'an encrypted key' => [static function (SelfSignedCertificate $c): string {
            $key = openssl_pkey_get_private($c->privateKeyPem);
            self::assertNotFalse($key);
            openssl_pkey_export($key, $encrypted, 'a passphrase');

            return $c->certificatePem.$encrypted;
        }];
    }

    public function testThumbprintAndExpiryDescribeTheCertificate(): void
    {
        $certificate = SelfSignedCertificate::create(days: 30);
        $authentication = $this->authentication(certificate: $certificate->bundle());

        self::assertSame($certificate->sha1Thumbprint(), $authentication->certificateThumbprint());
        self::assertMatchesRegularExpression('/^[0-9A-F]{40}$/', (string) $authentication->certificateThumbprint());
        $expiry = $authentication->certificateExpiry();
        self::assertNotNull($expiry);
        self::assertGreaterThan(new \DateTimeImmutable('+29 days'), $expiry);
        self::assertLessThan(new \DateTimeImmutable('+31 days'), $expiry);

        $withoutCertificate = $this->authentication(secret: 's3cret');
        self::assertNull($withoutCertificate->certificateThumbprint());
        self::assertNull($withoutCertificate->certificateExpiry());
    }

    private function authentication(string $secret = '', string $certificate = ''): OidcClientAuthentication
    {
        return new OidcClientAuthentication($secret, $certificate, new MockClock('2026-12-16 12:00:00 UTC'));
    }

    /**
     * The body of a token request once the client has authenticated it.
     *
     * @return array<string, string>
     */
    private function authenticate(OidcClientAuthentication $authentication): array
    {
        $options = $authentication->authenticate(self::CLIENT_ID, self::TOKEN_ENDPOINT, ['body' => ['client_id' => self::CLIENT_ID]]);

        self::assertIsArray($options['body']);

        /** @var array<string, string> */
        return $options['body'];
    }

    private function parse(string $assertion): JWS
    {
        return new CompactSerializer()->unserialize($assertion);
    }

    /**
     * @return array<string, mixed>
     */
    private function claims(JWS $assertion): array
    {
        /** @var array<string, mixed> */
        return json_decode((string) $assertion->getPayload(), true, flags: \JSON_THROW_ON_ERROR);
    }
}
