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
use Enabel\OidcBundle\Tests\EnvironmentOverrides;
use Enabel\OidcBundle\Tests\Fixtures\FlushCountingManagerRegistry;
use Enabel\OidcBundle\Tests\Fixtures\StaffUserProvider;
use Enabel\OidcBundle\Tests\Kernel\TestKernel;
use PHPUnit\Framework\Attributes\TestWith;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

/**
 * The photo read on Microsoft Graph at sign-in, and the tokens that must not
 * stay in the session, through the whole flow against FakeOidcProvider.
 */
final class ProfilePictureTest extends WebTestCase
{
    use EnvironmentOverrides;

    protected function setUp(): void
    {
        parent::setUp();

        StaffUserProvider::$pictures = [];
        FlushCountingManagerRegistry::$flushes = 0;
        $this->setEnv('OIDC_ENABLED', 'true');
        $this->setEnv('OIDC_PROVIDER_URI', FakeOidcProvider::ISSUER);
        $this->setEnv('OIDC_CLIENT_ID', FakeOidcProvider::CLIENT_ID);
        $this->setEnv('OIDC_CLIENT_SECRET', FakeOidcProvider::CLIENT_SECRET);
        $this->setEnv('OIDC_USER_IDENTIFIER_CLAIM', 'email');
    }

    protected function tearDown(): void
    {
        FakeOidcProvider::reset();
        StaffUserProvider::$pictures = [];
        FlushCountingManagerRegistry::$flushes = 0;
        parent::tearDown();
    }

    /**
     * @param array<string, mixed> $options
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        return new TestKernel(['login_route' => 'app_login', 'staff_domain' => 'enabel.be'], withDoctrine: false !== ($options['doctrine'] ?? true));
    }

    public function testASignInAgainstEntraStoresTheProfilePicture(): void
    {
        $client = $this->clientAgainstEntra();
        FakeOidcProvider::willServePhoto('jpeg-bytes');

        $this->signIn($client, 'jdoe@enabel.be');

        self::assertResponseRedirects();
        self::assertSame('jpeg-bytes', StaffUserProvider::$pictures['jdoe@enabel.be'] ?? null);
        self::assertSame(1, FlushCountingManagerRegistry::$flushes);
        self::assertSame([['authorization' => 'Bearer '.FakeOidcProvider::ACCESS_TOKEN]], FakeOidcProvider::photoRequests());
    }

    /**
     * No photo in the directory (404), Graph down (503) or unreachable (0):
     * the sign-in goes through and the picture already known is kept.
     */
    #[TestWith([404])]
    #[TestWith([503])]
    #[TestWith([0])]
    public function testASignInSucceedsWhenGraphFailsAndThePictureIsKept(int $status): void
    {
        $client = $this->clientAgainstEntra();
        FakeOidcProvider::willServePhoto(null, $status);
        StaffUserProvider::$pictures['jdoe@enabel.be'] = 'old';

        $this->signIn($client, 'jdoe@enabel.be');

        self::assertResponseRedirects();
        self::assertStringNotContainsString('/login', (string) $client->getResponse()->headers->get('Location'));
        self::assertCount(1, FakeOidcProvider::photoRequests());
        self::assertSame('old', StaffUserProvider::$pictures['jdoe@enabel.be']);
        self::assertSame(0, FlushCountingManagerRegistry::$flushes);
        $this->assertTokensAreGone($client);
        $client->request('GET', '/private');
        self::assertResponseIsSuccessful();
    }

    /**
     * The timeout of an HTTP request only bounds its silences: a Graph that
     * answers slowly but steadily is also cut short, so that the photo never
     * holds a sign-in for long.
     */
    public function testThePictureNeverHoldsASignInForMoreThanFiveSeconds(): void
    {
        $client = $this->clientAgainstEntra();
        FakeOidcProvider::willServePhoto('jpeg-bytes');

        $this->signIn($client, 'jdoe@enabel.be');

        self::assertResponseRedirects();
        self::assertGreaterThan(0.0, FakeOidcProvider::photoMaxDuration());
        self::assertLessThanOrEqual(5.0, FakeOidcProvider::photoMaxDuration());
    }

    /**
     * Only Entra's access token is one for Microsoft Graph: the token of
     * another provider is never sent there.
     */
    public function testAnotherProviderIsNeverAskedForAPicture(): void
    {
        $client = static::createClient();
        FakeOidcProvider::willServePhoto('jpeg-bytes');
        StaffUserProvider::$pictures['jdoe@enabel.be'] = 'old';

        $this->signIn($client, 'jdoe@enabel.be');

        self::assertResponseRedirects();
        self::assertSame([], FakeOidcProvider::photoRequests());
        self::assertSame('old', StaffUserProvider::$pictures['jdoe@enabel.be']);
    }

    /**
     * Doctrine is only suggested: without it the container compiles, the
     * picture is set on the user (nothing flushes it) and the tokens go.
     */
    public function testWithoutDoctrineTheTokensAreStillRemovedAndThePictureStillSet(): void
    {
        $client = $this->clientAgainstEntra(['doctrine' => false]);
        FakeOidcProvider::willServePhoto('jpeg-bytes');

        $this->signIn($client, 'jdoe@enabel.be');

        self::assertResponseRedirects();
        self::assertFalse(self::getContainer()->has('doctrine'));
        self::assertSame('jpeg-bytes', StaffUserProvider::$pictures['jdoe@enabel.be'] ?? null);
        self::assertSame(0, FlushCountingManagerRegistry::$flushes);
        $this->assertTokensAreGone($client);
    }

    public function testAUserWithoutAPictureIsNeverAskedForOne(): void
    {
        $client = $this->clientAgainstEntra();
        FakeOidcProvider::willServePhoto('jpeg-bytes');

        $this->signIn($client, 'nopicture.jdoe@enabel.be');

        self::assertResponseRedirects();
        self::assertSame([], FakeOidcProvider::photoRequests());
        self::assertSame([], StaffUserProvider::$pictures);
        $this->assertTokensAreGone($client);
    }

    /**
     * Symfony keeps the tokens of the provider on the security token, hence
     * in the session. The application has no use for them once signed in,
     * whichever the provider and whether the user takes a picture or not.
     */
    #[TestWith(['https://idp.test', 'new.user@enabel.be'])]
    #[TestWith(['https://login.microsoftonline.com/tenant/v2.0', 'new.user@enabel.be'])]
    #[TestWith(['https://idp.test', 'nopicture.user@enabel.be'])]
    public function testTheAccessTokenDoesNotStayInTheSession(string $issuer, string $email): void
    {
        $client = FakeOidcProvider::ISSUER === $issuer ? static::createClient() : $this->clientAgainstEntra();

        $this->signIn($client, $email);

        self::assertResponseRedirects();
        $this->assertTokensAreGone($client);
        // The session is still a signed-in one.
        $client->request('GET', '/private');
        self::assertResponseIsSuccessful();
    }

    private function assertTokensAreGone(KernelBrowser $client): void
    {
        $serialized = $client->getRequest()->getSession()->get('_security_main');
        self::assertIsString($serialized);
        self::assertStringNotContainsString(FakeOidcProvider::ACCESS_TOKEN, $serialized);
        $storage = self::getContainer()->get('security.token_storage');
        self::assertInstanceOf(TokenStorageInterface::class, $storage);
        $token = $storage->getToken();
        self::assertNotNull($token);
        self::assertNull($token->getAttribute('oauth2_access_token'));
        self::assertNull($token->getAttribute('oauth2_refresh_token'));
    }

    /**
     * A provider that answers as Entra does: its issuer is under
     * login.microsoftonline.com.
     */
    /**
     * @param array<string, mixed> $options
     */
    private function clientAgainstEntra(array $options = []): KernelBrowser
    {
        $issuer = 'https://login.microsoftonline.com/tenant/v2.0';
        $this->setEnv('OIDC_PROVIDER_URI', $issuer);
        FakeOidcProvider::actAs($issuer);

        return static::createClient($options);
    }

    private function signIn(KernelBrowser $client, string $email): void
    {
        $client->request('GET', '/auth/oidc/start');
        self::assertResponseStatusCodeSame(302);
        parse_str((string) parse_url((string) $client->getResponse()->headers->get('Location'), \PHP_URL_QUERY), $query);
        /** @var array<string, string> $query */
        FakeOidcProvider::willIssue(['sub' => 'abc', 'email' => $email, 'name' => 'John Doe', 'nonce' => $query['nonce']]);

        $client->request('GET', '/auth/oidc/check', ['code' => 'the-code', 'state' => $query['state']]);
    }
}
