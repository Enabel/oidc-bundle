<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Functional;

use Enabel\OidcBundle\Test\FakeOidcProvider;
use Enabel\OidcBundle\Test\SelfSignedCertificate;
use Enabel\OidcBundle\Tests\EnvironmentOverrides;
use Enabel\OidcBundle\Tests\Kernel\TestKernel;
use Monolog\Handler\TestHandler;
use Monolog\LogRecord;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * The whole OpenID Connect sign-in, from /auth/oidc/start to an authenticated
 * page, against FakeOidcProvider: discovery, signing keys and token endpoint
 * are answered in memory, the ID token is really signed and really verified.
 */
final class OidcLoginFlowTest extends WebTestCase
{
    use EnvironmentOverrides;

    private const array BASE_CONFIG = ['login_route' => 'app_login', 'staff_domain' => 'enabel.be'];

    protected function setUp(): void
    {
        parent::setUp();

        $this->setEnv('OIDC_ENABLED', 'false');
        $this->setEnv('OIDC_PROVIDER_URI', FakeOidcProvider::ISSUER);
        $this->setEnv('OIDC_CLIENT_ID', FakeOidcProvider::CLIENT_ID);
        $this->setEnv('OIDC_CLIENT_SECRET', FakeOidcProvider::CLIENT_SECRET);
        $this->setEnv('OIDC_USER_IDENTIFIER_CLAIM', 'email');
    }

    protected function tearDown(): void
    {
        FakeOidcProvider::reset();
        parent::tearDown();
    }

    /**
     * @param array<string, mixed> $options "oidc": configuration of the enabel_oidc extension
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        /** @var array<string, mixed> $oidc */
        $oidc = $options['oidc'] ?? [];

        return new TestKernel($oidc + self::BASE_CONFIG);
    }

    public function testStartSendsTheBrowserToTheProviderWithStateNonceAndPkce(): void
    {
        $query = $this->start($this->clientWithOidcEnabled());

        self::assertSame('code', $query['response_type']);
        self::assertSame(FakeOidcProvider::CLIENT_ID, $query['client_id']);
        self::assertStringEndsWith('/auth/oidc/check', $query['redirect_uri']);
        self::assertSame('S256', $query['code_challenge_method']);
        self::assertNotSame('', $query['state']);
        self::assertNotSame('', $query['nonce']);
        self::assertNotSame('', $query['code_challenge']);
    }

    /**
     * Production: the provider only accepts an assertion signed with the
     * certificate it was given, and the secret inherited from the project
     * level never leaves the application.
     */
    public function testSignInWithACertificateSendsASignedAssertionAndNoSecret(): void
    {
        $certificate = SelfSignedCertificate::create();
        $this->setEnv('OIDC_CLIENT_CERTIFICATE', $certificate->bundle());
        FakeOidcProvider::trustCertificate($certificate);

        $query = $this->start($client = $this->clientWithOidcEnabled());
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => 'new.user@enabel.be', 'name' => 'New User', 'nonce' => $query['nonce']]);
        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);

        self::assertResponseRedirects();
        $client->request('GET', '/private');
        self::assertResponseIsSuccessful();

        $token = FakeOidcProvider::lastTokenRequest();
        self::assertArrayNotHasKey('client_secret', $token);
        self::assertSame('urn:ietf:params:oauth:client-assertion-type:jwt-bearer', $token['client_assertion_type']);
        self::assertSame(FakeOidcProvider::CLIENT_ID, $token['client_id']);
    }

    /**
     * The secret is no way around a provider that expects the certificate.
     */
    public function testAProviderThatExpectsTheCertificateRefusesTheSecret(): void
    {
        FakeOidcProvider::trustCertificate(SelfSignedCertificate::create());

        $query = $this->start($client = $this->clientWithOidcEnabled());
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => 'new.user@enabel.be', 'nonce' => $query['nonce']]);
        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);

        self::assertResponseRedirects('/login');
        $client->request('GET', '/private');
        self::assertResponseRedirects('/auth/oidc/start');
    }

    public function testAnAnonymousVisitorGoesThroughTheProviderAndComesBackToTheRequestedPage(): void
    {
        $client = $this->clientWithOidcEnabled();
        $client->request('GET', '/private');
        self::assertResponseRedirects('/auth/oidc/start');

        $query = $this->start($client);
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => 'new.user@enabel.be', 'nonce' => $query['nonce']]);
        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);

        self::assertResponseRedirects('http://localhost/private');
        $client->followRedirect();
        self::assertResponseIsSuccessful();
    }

    public function testARefusedSignInLogsItsReason(): void
    {
        $this->start($client = $this->clientWithOidcEnabled());
        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => 'forged']);

        $records = $this->oidcLog()->getRecords();
        self::assertCount(1, $records);
        self::assertSame(['WARNING', 'OIDC sign-in refused.'], [$records[0]->level->getName(), $records[0]->message]);
        self::assertSame(['reason' => 'Invalid OIDC state parameter.'], $records[0]->context);
    }

    /**
     * Entra describes an error in a sentence that may name the user: the log
     * keeps the error and its AADSTS codes, which is what one searches for.
     */
    public function testAProviderErrorIsLoggedByCodeNeverByDescription(): void
    {
        $query = $this->start($client = $this->clientWithOidcEnabled());
        $client->request('GET', '/auth/oidc/check', [
            'error' => 'access_denied',
            'error_description' => "AADSTS50105: The signed in user 'jdoe@enabel.be' is not assigned to a role for the application.",
            'state' => $query['state'],
        ]);

        self::assertResponseRedirects('/login');
        $records = $this->oidcLog()->getRecords();
        self::assertCount(1, $records);
        self::assertSame(['WARNING', 'OIDC sign-in refused.'], [$records[0]->level->getName(), $records[0]->message]);
        self::assertSame(['reason' => 'The provider returned an error.', 'error' => 'access_denied', 'codes' => [50105]], $records[0]->context);
        self::assertStringNotContainsString('jdoe@enabel.be', json_encode($records[0]->toArray(), \JSON_THROW_ON_ERROR));

        $client->followRedirect();
        self::assertSelectorExists('.alert-danger');
        self::assertStringNotContainsString('jdoe@enabel.be', (string) $client->getResponse()->getContent());
    }

    /**
     * The security channel holds the "Authenticator failed." record, whose
     * exception message carries the description: a form_post callback must be
     * redacted as the query string one is.
     */
    public function testTheDescriptionSentWithFormPostIsRemovedToo(): void
    {
        $query = $this->start($client = $this->clientWithOidcEnabled());
        // Symfony's authenticator reads the response from the POST body when the callback is posted.
        $client->request('POST', '/auth/oidc/check', [
            'error' => 'access_denied',
            'error_description' => 'secret text',
            'state' => $query['state'],
        ]);

        self::assertResponseRedirects('/login');

        $security = $this->securityLog()->getRecords();
        $failures = array_filter($security, static fn (LogRecord $record): bool => ($record->context['exception'] ?? null) instanceof \Throwable);
        // Not vacuous: the failure was logged on the channel, with its fixed part.
        self::assertNotEmpty($failures);
        foreach ($failures as $record) {
            self::assertStringStartsWith('OIDC provider returned an error', $record->context['exception']->getMessage());
        }
        foreach ($security as $record) {
            self::assertStringNotContainsString('secret text', $this->textOf($record));
        }

        $oidc = $this->oidcLog()->getRecords();
        self::assertCount(1, $oidc);
        self::assertSame('access_denied', $oidc[0]->context['error']);
        self::assertStringNotContainsString('secret text', $this->textOf($oidc[0]));
    }

    /**
     * An error nobody asked the provider for (unknown state) is not the
     * provider's: it stays a forged callback, its text is not logged, and it
     * cannot alter the reason that is.
     */
    #[TestWith(['text chosen by a stranger'])]
    #[TestWith(['O'])]
    #[TestWith(['Invalid OIDC state parameter.'])]
    public function testAForgedCallbackCannotPassItsTextOffAsAProviderError(string $description): void
    {
        $this->start($client = $this->clientWithOidcEnabled());
        $client->request('GET', '/auth/oidc/check', ['error' => 'access_denied', 'error_description' => $description, 'state' => 'forged']);

        $records = $this->oidcLog()->getRecords();
        self::assertCount(1, $records);
        self::assertSame(['reason' => 'Invalid OIDC state parameter.'], $records[0]->context);
    }

    /**
     * A certificate that expired, or that was removed from the App
     * Registration, is refused when the code is exchanged: the status and the
     * codes say so, where the exception only says "401 returned".
     */
    public function testARefusalAtTheTokenEndpointIsLoggedWithItsCodes(): void
    {
        $this->setEnv('OIDC_CLIENT_CERTIFICATE', SelfSignedCertificate::create()->bundle());
        FakeOidcProvider::trustCertificate(SelfSignedCertificate::create());

        $query = $this->start($client = $this->clientWithOidcEnabled());
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => 'new.user@enabel.be', 'nonce' => $query['nonce']]);
        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);

        self::assertResponseRedirects('/login');
        $records = $this->oidcLog()->getRecords();
        self::assertCount(1, $records);
        self::assertSame(
            ['reason' => 'The token endpoint refused the request.', 'status' => 401, 'error' => 'invalid_client', 'codes' => [700027]],
            $records[0]->context,
        );
        self::assertStringNotContainsString('Client assertion failed', json_encode($records[0]->toArray(), \JSON_THROW_ON_ERROR));
    }

    /**
     * A certificate variable that was cut when it was pasted is a mistake of
     * ours, not of the user: they go back to the login page, nothing is sent
     * to the provider, and the log says which variable to look at, as an error.
     */
    public function testAnUnreadableCertificateSendsTheUserBackAndNamesTheVariable(): void
    {
        $bundle = SelfSignedCertificate::create()->bundle();
        $this->setEnv('OIDC_CLIENT_CERTIFICATE', substr($bundle, 0, -300));
        $client = $this->clientWithOidcEnabled();

        $this->signIn($client, 'new.user@enabel.be');

        self::assertResponseRedirects('/login');
        self::assertSame([], FakeOidcProvider::lastTokenRequest());
        $records = $this->oidcLog()->getRecords();
        self::assertCount(1, $records);
        self::assertSame(['ERROR', 'OIDC sign-in refused.'], [$records[0]->level->getName(), $records[0]->message]);
        self::assertSame(['reason'], array_keys($records[0]->context));
        self::assertStringContainsString('OIDC_CLIENT_CERTIFICATE', $records[0]->context['reason']);
        // Not a line of the variable itself.
        self::assertStringNotContainsString(substr($bundle, 100, 40), json_encode($records[0]->toArray(), \JSON_THROW_ON_ERROR));

        // No session was opened.
        $client->request('GET', '/private');
        self::assertResponseRedirects('/auth/oidc/start');
    }

    public function testNoCredentialAtAllSendsTheUserBackAndNamesTheVariables(): void
    {
        $this->setEnv('OIDC_CLIENT_SECRET', '');
        $client = $this->clientWithOidcEnabled();

        $this->signIn($client, 'new.user@enabel.be');

        self::assertResponseRedirects('/login');
        self::assertSame([], FakeOidcProvider::lastTokenRequest());
        $records = $this->oidcLog()->getRecords();
        self::assertCount(1, $records);
        self::assertSame('ERROR', $records[0]->level->getName());
        self::assertStringContainsString('OIDC_CLIENT_SECRET', $records[0]->context['reason']);
        self::assertStringContainsString('OIDC_CLIENT_CERTIFICATE', $records[0]->context['reason']);
    }

    /**
     * A "status" in the log points at the credential: only a refusal of the
     * token endpoint may carry one, not a provider that cannot serve its keys.
     */
    public function testAFailureToFetchTheKeysIsNotBlamedOnTheTokenEndpoint(): void
    {
        $client = $this->clientWithOidcEnabled();
        FakeOidcProvider::breakKeys(503);

        $this->signIn($client, 'new.user@enabel.be');

        self::assertResponseRedirects('/login');
        $records = $this->oidcLog()->getRecords();
        self::assertCount(1, $records);
        self::assertSame(['reason'], array_keys($records[0]->context));
        self::assertStringContainsString('JWKS', $records[0]->context['reason']);
    }

    public function testACallbackCannotBeReplayed(): void
    {
        $query = $this->start($client = $this->clientWithOidcEnabled());
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => 'new.user@enabel.be', 'nonce' => $query['nonce']]);
        $callback = ['code' => 'the-code', 'state' => $query['state']];

        $client->request('GET', '/auth/oidc/check', $callback);
        self::assertResponseRedirects();
        self::assertStringNotContainsString('/login', (string) $client->getResponse()->headers->get('Location'));

        $client->request('GET', '/auth/oidc/check', $callback);
        self::assertResponseRedirects('/login');
    }

    public function testAFewSecondsOfClockSkewAreTolerated(): void
    {
        $query = $this->start($client = $this->clientWithOidcEnabled());
        // The provider's clock runs a little ahead of ours.
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => 'new.user@enabel.be', 'nonce' => $query['nonce'], 'iat' => time() + 5]);

        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);

        self::assertResponseRedirects();
        $client->request('GET', '/private');
        self::assertResponseIsSuccessful();
    }

    /**
     * @param array<string, mixed> $claims
     */
    #[DataProvider('refusals')]
    public function testRefusedCallbackLandsOnTheLoginPage(array $claims, ?string $state): void
    {
        $query = $this->start($client = $this->clientWithOidcEnabled());
        FakeOidcProvider::willIssue($claims + ['sub' => 'abc', 'nonce' => $query['nonce']]);

        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $state ?? $query['state']]);

        // Back on the login page, with a message and without a session.
        self::assertResponseRedirects('/login');
        $client->followRedirect();
        self::assertSelectorExists('.alert-danger');
        $client->request('GET', '/private');
        self::assertResponseRedirects();
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string|null}>
     */
    public static function refusals(): iterable
    {
        yield 'unknown state' => [['email' => 'jdoe@enabel.be'], 'forged'];
        yield 'another nonce' => [['email' => 'jdoe@enabel.be', 'nonce' => 'other'], null];
        yield 'another audience' => [['email' => 'jdoe@enabel.be', 'aud' => 'another-client'], null];
        yield 'another issuer' => [['email' => 'jdoe@enabel.be', 'iss' => 'https://evil.test'], null];
        yield 'expired token' => [['email' => 'jdoe@enabel.be', 'iat' => time() - 7200, 'exp' => time() - 3600], null];
        yield 'foreign domain' => [['email' => 'x@gmail.com'], null];
        yield 'no identity claim' => [[], null];
    }

    #[DataProvider('oidcPaths')]
    public function testTheOidcRoutesAnswer404WhileSwitchedOff(string $path): void
    {
        static::createClient()->request('GET', $path);

        self::assertResponseStatusCodeSame(404);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function oidcPaths(): iterable
    {
        yield 'start' => ['/auth/oidc/start'];
        yield 'check' => ['/auth/oidc/check'];
        yield 'callback' => ['/auth/oidc/check?code=x&state=y'];
        // The path is matched decoded, as the router and the authenticator do.
        yield 'start, percent-encoded letter' => ['/auth/%6Fidc/start'];
        yield 'start, percent-encoded slash' => ['/auth/oidc%2Fstart'];
        yield 'callback, percent-encoded letter' => ['/auth/%6Fidc/check?code=x&state=y'];
        yield 'callback, percent-encoded slash' => ['/auth/oidc%2Fcheck?code=x&state=y'];
    }

    public function testAProtectedPageStillSendsToTheLoginFormWhileSwitchedOff(): void
    {
        static::createClient()->request('GET', '/private');

        self::assertResponseRedirects('/login');
    }

    /**
     * The `enabled` key is the kill switch: it wins over OIDC_ENABLED, the
     * variable it defaults to.
     */
    public function testTheEnabledKeyOverridesTheVariableToSwitchOff(): void
    {
        $this->setEnv('OIDC_ENABLED', 'true');
        $client = static::createClient(['oidc' => ['enabled' => false]]);

        $client->request('GET', '/auth/oidc/start');
        self::assertResponseStatusCodeSame(404);
        $client->request('GET', '/private');
        self::assertResponseRedirects('/login');
    }

    public function testTheEnabledKeyOverridesTheVariableToSwitchOn(): void
    {
        $this->setEnv('OIDC_ENABLED', 'false');
        $client = static::createClient(['oidc' => ['enabled' => true]]);

        $client->request('GET', '/private');
        self::assertResponseRedirects('/auth/oidc/start');
    }

    public function testAForeignAccountIsRefusedWithTheStaffMessage(): void
    {
        $query = $this->start($client = $this->clientWithOidcEnabled());
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => 'someone@partner.org', 'nonce' => $query['nonce']]);

        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);

        self::assertResponseRedirects('/login');
        $client->followRedirect();
        self::assertSelectorTextContains('.alert-danger', 'Only @enabel.be accounts can sign in.');
    }

    public function testATokenSignedWithAnotherKeyIsRefused(): void
    {
        $query = $this->start($client = $this->clientWithOidcEnabled());
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => 'jdoe@enabel.be', 'nonce' => $query['nonce']], signedWithAnotherKey: true);

        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);

        self::assertResponseRedirects('/login');
        $client->request('GET', '/private');
        self::assertResponseRedirects('/auth/oidc/start');
    }

    /**
     * The start itself can fail, before anything is sent to the provider: it
     * is down, or a variable names nothing. The firewall would answer that by
     * calling the entry point, which leads to the start again, for ever.
     */
    #[TestWith([false])]
    #[TestWith([true])]
    public function testAStartThatFailsLeadsToTheLoginPageNotToALoop(bool $providerNotConfigured): void
    {
        if ($providerNotConfigured) {
            $this->setEnv('OIDC_PROVIDER_URI', '');
        } else {
            // The configured provider answers nothing at its discovery address.
            FakeOidcProvider::actAs('https://elsewhere.test');
        }
        $client = $this->clientWithOidcEnabled();

        $client->request('GET', '/private');
        self::assertResponseRedirects('/auth/oidc/start');

        $client->request('GET', '/auth/oidc/start');
        self::assertResponseRedirects('/login');
        $records = $this->oidcLog()->getRecords();
        self::assertCount(1, $records);
        self::assertSame(['WARNING', 'OIDC sign-in refused.'], [$records[0]->level->getName(), $records[0]->message]);
        self::assertSame(['reason'], array_keys($records[0]->context));

        $client->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertSelectorExists('.alert-danger');
    }

    /**
     * Once the provider answers again, the page that was asked for before the
     * failed start is still the one the user comes back to.
     */
    public function testAFailedStartDoesNotForgetTheRequestedPage(): void
    {
        FakeOidcProvider::actAs('https://elsewhere.test');
        $client = $this->clientWithOidcEnabled();
        $client->request('GET', '/private');
        $client->request('GET', '/auth/oidc/start');
        self::assertResponseRedirects('/login');

        FakeOidcProvider::actAs(FakeOidcProvider::ISSUER);
        $this->signIn($client, 'new.user@enabel.be');

        self::assertResponseRedirects('http://localhost/private');
    }

    /**
     * A fresh checkout has no OIDC variable set: every page must keep working.
     */
    public function testTheApplicationRunsWithoutAnyOidcConfiguration(): void
    {
        foreach (['OIDC_ENABLED', 'OIDC_PROVIDER_URI', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET'] as $name) {
            $this->setEnv($name, '');
        }

        $client = static::createClient();
        $client->request('GET', '/login');
        self::assertResponseIsSuccessful();

        $client->loginUser(new InMemoryUser('jdoe@enabel.be', null, ['ROLE_USER']), 'main');
        $client->request('GET', '/private');
        self::assertResponseIsSuccessful();

        $client->request('GET', '/auth/oidc/start');
        self::assertResponseStatusCodeSame(404);
    }

    /**
     * Review focus: an application that does not declare an OIDC variable at
     * all (not even empty) compiles in prod and runs with OIDC off. A fresh
     * cache directory: a stale one would hide a wiring error.
     */
    public function testTheKernelBootsWithoutAnyOidcVariable(): void
    {
        $names = array_unique(array_filter(
            [...array_keys($_ENV), ...array_keys($_SERVER), ...array_keys(getenv())],
            static fn (int|string $name): bool => str_starts_with((string) $name, 'OIDC_'),
        ));
        foreach ($names as $name) {
            $this->forgetEnv((string) $name);
        }
        foreach (['OIDC_ENABLED', 'OIDC_PROVIDER_URI', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET', 'OIDC_CLIENT_CERTIFICATE', 'OIDC_USER_IDENTIFIER_CLAIM'] as $name) {
            $this->forgetEnv($name);
        }

        $cacheDir = sys_get_temp_dir().'/enabel-oidc-bundle-prod-'.bin2hex(random_bytes(6));
        $kernel = new TestKernel(self::BASE_CONFIG, 'prod', false, $cacheDir);

        try {
            $response = $kernel->handle(Request::create('/private'));

            self::assertTrue($response->isRedirect('/login'), (string) $response->headers->get('Location'));

            $response = $kernel->handle(Request::create('/auth/oidc/start'));
            self::assertSame(404, $response->getStatusCode());
        } finally {
            $kernel->shutdown();
            new Filesystem()->remove($cacheDir);
        }
    }

    /**
     * Review focus: a firewall that is not called "main" follows the
     * configuration: its entry point, its start route and the guard of a start
     * that fails.
     */
    public function testAFirewallWithAnotherNameStartsOnItsOwnRoute(): void
    {
        $this->setEnv('OIDC_ENABLED', 'true');
        $client = static::createClient(['oidc' => ['firewall' => 'admin']]);

        $client->request('GET', '/private');
        $router = self::getContainer()->get('router');
        self::assertInstanceOf(UrlGeneratorInterface::class, $router);
        $start = $router->generate('_oidc_login_start_admin');
        self::assertResponseRedirects($start);

        FakeOidcProvider::actAs('https://elsewhere.test');
        $client->request('GET', $start);
        self::assertResponseRedirects('/login');
        self::assertCount(1, $this->oidcLog()->getRecords());
    }

    private function clientWithOidcEnabled(): KernelBrowser
    {
        $this->setEnv('OIDC_ENABLED', 'true');

        return static::createClient();
    }

    /**
     * Goes through the whole flow, up to the response of the callback.
     */
    private function signIn(KernelBrowser $client, string $email): void
    {
        $query = $this->start($client);
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => $email, 'name' => 'John Doe', 'nonce' => $query['nonce']]);
        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);
    }

    /**
     * Starts the flow and returns the parameters of the authorization request.
     *
     * @return array<string, string>
     */
    private function start(KernelBrowser $client): array
    {
        $client->request('GET', '/auth/oidc/start');
        self::assertResponseStatusCodeSame(302);
        $location = (string) $client->getResponse()->headers->get('Location');
        self::assertStringStartsWith(FakeOidcProvider::issuer().'/authorize?', $location);

        parse_str((string) parse_url($location, \PHP_URL_QUERY), $query);

        /** @var array<string, string> $query */
        return $query;
    }

    /**
     * What the last request wrote on the "oidc" log channel.
     */
    private function oidcLog(): TestHandler
    {
        $handler = self::getContainer()->get('monolog.handler.oidc');
        self::assertInstanceOf(TestHandler::class, $handler);

        return $handler;
    }

    /**
     * What the last request wrote on the "security" log channel.
     */
    private function securityLog(): TestHandler
    {
        $handler = self::getContainer()->get('monolog.handler.security');
        self::assertInstanceOf(TestHandler::class, $handler);

        return $handler;
    }

    /**
     * Everything a record would print, the message of its exception included.
     */
    private function textOf(LogRecord $record): string
    {
        $text = $record->message;
        foreach ($record->context as $value) {
            if ($value instanceof \Throwable) {
                for ($e = $value; null !== $e; $e = $e->getPrevious()) {
                    $text .= ' '.$e->getMessage();
                }
            } else {
                $text .= ' '.json_encode($value, \JSON_PARTIAL_OUTPUT_ON_ERROR);
            }
        }

        return $text;
    }
}
