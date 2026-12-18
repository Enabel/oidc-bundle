<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Test;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;
use Symfony\Contracts\HttpClient\ResponseStreamInterface;

/**
 * An OpenID Connect provider answered in memory, standing in for the HTTP
 * client of the oidc_login authenticator in the test environment: discovery
 * document, signing keys and token endpoint. ID tokens are really signed
 * (RS256), so the application verifies them as it would in production.
 *
 * The client authenticates with its secret, or, once a certificate is trusted,
 * only with the signed assertion Entra documents, which is really verified.
 *
 * The state is static: the kernel, and this service with it, is rebuilt
 * between two requests of a functional test.
 */
final class FakeOidcProvider implements HttpClientInterface
{
    public const string ISSUER = 'https://idp.test';
    public const string CLIENT_ID = 'app-test';
    public const string CLIENT_SECRET = 'test-secret';
    public const string CLIENT_CREDENTIALS_TOKEN = 'fake-client-credentials-token';
    public const string ACCESS_TOKEN = 'fake-access-token';
    public const string GRAPH_PHOTO_URL = 'https://graph.microsoft.com/v1.0/me/photo/$value';

    private const string KEY_ID = 'fake-oidc-provider';
    private const string ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    /** Generated once per process: this is the slow part. */
    private static ?JWK $key = null;

    /** @var array<string, mixed>|null */
    private static ?array $nextClaims = null;

    private static bool $signWithAnotherKey = false;

    private static ?SelfSignedCertificate $trustedCertificate = null;

    /** @var array<string, string> */
    private static array $lastTokenRequest = [];

    private static int $requestCount = 0;

    private static string $issuer = self::ISSUER;

    private static int $keysStatus = 200;

    private static ?string $photo = null;

    /** 0 stands for a network failure. */
    private static int $photoStatus = 404;

    /** @var list<array{authorization: string}> */
    private static array $photoRequests = [];

    /** The longest the last photo request was allowed to take, in seconds (0: no limit). */
    private static float $photoMaxDuration = 0.0;

    private MockHttpClient $client;

    public function __construct()
    {
        $this->client = new MockHttpClient($this->respond(...));
    }

    /**
     * Claims of the next ID token; iss, aud, iat and exp are filled in when absent.
     *
     * @param array<string, mixed> $claims
     */
    public static function willIssue(array $claims, bool $signedWithAnotherKey = false): void
    {
        self::$nextClaims = $claims;
        self::$signWithAnotherKey = $signedWithAnotherKey;
    }

    /**
     * From now on the token endpoint only accepts an assertion signed with
     * this certificate, as Entra does for a client registered with one. Any
     * other request is refused the way Entra refuses it.
     */
    public static function trustCertificate(SelfSignedCertificate $certificate): void
    {
        self::$trustedCertificate = $certificate;
    }

    /**
     * Form fields of the last token request.
     *
     * @return array<string, string>
     */
    public static function lastTokenRequest(): array
    {
        return self::$lastTokenRequest;
    }

    /**
     * Presents the provider under another issuer, e.g. the one of an Entra
     * tenant; OIDC_PROVIDER_URI has to name the same.
     */
    public static function actAs(string $issuer): void
    {
        self::$issuer = $issuer;
    }

    public static function issuer(): string
    {
        return self::$issuer;
    }

    /**
     * The signing keys cannot be fetched any more: the provider answers this status.
     */
    public static function breakKeys(int $status = 503): void
    {
        self::$keysStatus = $status;
    }

    /**
     * What Microsoft Graph answers when asked for the photo of the signed-in
     * user; without this call there is none (404). Status 0 is a network failure.
     */
    public static function willServePhoto(?string $bytes, int $status = 200): void
    {
        self::$photo = $bytes;
        self::$photoStatus = $status;
    }

    /**
     * The requests Microsoft Graph received for a photo.
     *
     * @return list<array{authorization: string}>
     */
    public static function photoRequests(): array
    {
        return self::$photoRequests;
    }

    /**
     * The longest the last photo request was allowed to take, in seconds;
     * 0 when it was sent without a limit.
     */
    public static function photoMaxDuration(): float
    {
        return self::$photoMaxDuration;
    }

    /**
     * How many requests the provider has received, whatever the endpoint.
     */
    public static function requestCount(): int
    {
        return self::$requestCount;
    }

    public static function reset(): void
    {
        self::$requestCount = 0;
        self::$issuer = self::ISSUER;
        self::$keysStatus = 200;
        self::$photo = null;
        self::$photoStatus = 404;
        self::$photoRequests = [];
        self::$photoMaxDuration = 0.0;
        self::$nextClaims = null;
        self::$signWithAnotherKey = false;
        self::$trustedCertificate = null;
        self::$lastTokenRequest = [];
    }

    /**
     * @param array<string, mixed> $options
     */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        return $this->client->request($method, $url, $options);
    }

    public function stream(ResponseInterface|iterable $responses, ?float $timeout = null): ResponseStreamInterface
    {
        return $this->client->stream($responses, $timeout);
    }

    /**
     * @param array<string, mixed> $options
     */
    public function withOptions(array $options): static
    {
        $clone = clone $this;
        $clone->client = $this->client->withOptions($options);

        return $clone;
    }

    /**
     * @param array<string, mixed> $options
     */
    private function respond(string $method, string $url, array $options): MockResponse
    {
        ++self::$requestCount;

        return match ($method.' '.$url) {
            'GET '.self::$issuer.'/.well-known/openid-configuration' => self::json([
                'issuer' => self::$issuer,
                'authorization_endpoint' => self::$issuer.'/authorize',
                'token_endpoint' => self::$issuer.'/token',
                'jwks_uri' => self::$issuer.'/jwks',
                'response_types_supported' => ['code'],
                'subject_types_supported' => ['public'],
                'id_token_signing_alg_values_supported' => ['RS256'],
            ]),
            'GET '.self::$issuer.'/jwks' => 200 === self::$keysStatus
                ? self::json(['keys' => [self::key()->toPublic()->jsonSerialize()]])
                : self::json(['error' => 'temporarily_unavailable'], self::$keysStatus),
            'POST '.self::$issuer.'/token' => $this->token($options),
            'GET '.self::GRAPH_PHOTO_URL => self::photo($options),
            default => self::json(['error' => 'not_found'], 404),
        };
    }

    /**
     * @param array<string, mixed> $options
     */
    private function token(array $options): MockResponse
    {
        parse_str(\is_string($options['body'] ?? null) ? $options['body'] : '', $parsed);
        $form = [];
        foreach ($parsed as $name => $value) {
            if (\is_string($value)) {
                $form[(string) $name] = $value;
            }
        }
        self::$lastTokenRequest = $form;

        if (!self::clientIsAuthenticated($form)) {
            return null === self::$trustedCertificate
                ? self::json(['error' => 'invalid_client'], 401)
                : self::json([
                    'error' => 'invalid_client',
                    'error_description' => 'AADSTS700027: Client assertion failed signature validation. Trace ID: 00000000-0000-0000-0000-000000000000',
                    'error_codes' => [700027],
                ], 401);
        }

        // The provider's own token for the client itself, with no user involved.
        if ('client_credentials' === ($form['grant_type'] ?? null)) {
            return self::json(['access_token' => self::CLIENT_CREDENTIALS_TOKEN, 'token_type' => 'Bearer', 'expires_in' => 3599]);
        }

        if (null === self::$nextClaims || 'authorization_code' !== ($form['grant_type'] ?? null) || '' === ($form['code'] ?? '')) {
            return self::json(['error' => 'invalid_grant'], 400);
        }

        return self::json([
            'access_token' => self::ACCESS_TOKEN,
            'token_type' => 'Bearer',
            'expires_in' => 300,
            'id_token' => self::sign(self::$nextClaims + [
                'iss' => self::$issuer,
                'aud' => self::CLIENT_ID,
                'iat' => time(),
                'exp' => time() + 300,
            ]),
        ]);
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function photo(array $options): MockResponse
    {
        $headers = \is_array($options['normalized_headers'] ?? null) ? $options['normalized_headers'] : [];
        $authorization = \is_array($headers['authorization'] ?? null) ? (string) ($headers['authorization'][0] ?? '') : '';
        self::$photoRequests[] = ['authorization' => trim(substr($authorization, \strlen('Authorization:')))];
        self::$photoMaxDuration = (float) ($options['max_duration'] ?? 0);

        if (0 === self::$photoStatus) {
            return new MockResponse('', ['error' => 'Connection timed out']);
        }

        return new MockResponse(200 === self::$photoStatus ? (string) self::$photo : '', [
            'http_code' => self::$photoStatus,
            'response_headers' => ['Content-Type' => 'image/jpeg'],
        ]);
    }

    /**
     * @param array<string, string> $form
     */
    private static function clientIsAuthenticated(array $form): bool
    {
        if (self::CLIENT_ID !== ($form['client_id'] ?? null)) {
            return false;
        }

        if (null === self::$trustedCertificate) {
            return self::CLIENT_SECRET === ($form['client_secret'] ?? null);
        }

        if (self::ASSERTION_TYPE !== ($form['client_assertion_type'] ?? null)) {
            return false;
        }

        try {
            $assertion = new CompactSerializer()->unserialize($form['client_assertion'] ?? '');
            $header = $assertion->getSignature(0)->getProtectedHeader();
            $claims = json_decode((string) $assertion->getPayload(), true, flags: \JSON_THROW_ON_ERROR);

            return \is_array($claims)
                && 'PS256' === ($header['alg'] ?? null)
                && self::$trustedCertificate->sha256Thumbprint() === ($header['x5t#S256'] ?? null)
                && self::$issuer.'/token' === ($claims['aud'] ?? null)
                && self::CLIENT_ID === ($claims['iss'] ?? null)
                && \is_int($claims['exp'] ?? null) && $claims['exp'] > time()
                && new JWSVerifier(new AlgorithmManager([new PS256()]))->verifyWithKey(
                    $assertion,
                    JWKFactory::createFromCertificate(self::$trustedCertificate->certificatePem),
                    0,
                );
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * @param array<string, mixed> $claims
     */
    private static function sign(array $claims): string
    {
        $key = self::$signWithAnotherKey ? self::newKey() : self::key();

        $jws = new JWSBuilder(new AlgorithmManager([new RS256()]))
            ->withPayload(json_encode($claims, \JSON_THROW_ON_ERROR))
            ->addSignature($key, ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => self::KEY_ID])
            ->build();

        return new CompactSerializer()->serialize($jws, 0);
    }

    private static function key(): JWK
    {
        return self::$key ??= self::newKey();
    }

    private static function newKey(): JWK
    {
        return JWKFactory::createRSAKey(2048, ['use' => 'sig', 'alg' => 'RS256', 'kid' => self::KEY_ID]);
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function json(array $data, int $status = 200): MockResponse
    {
        return new MockResponse(json_encode($data, \JSON_THROW_ON_ERROR), [
            'http_code' => $status,
            'response_headers' => ['Content-Type' => 'application/json'],
        ]);
    }
}
