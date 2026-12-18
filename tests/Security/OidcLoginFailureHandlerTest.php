<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Security;

use Enabel\OidcBundle\Security\OidcCredentialException;
use Enabel\OidcBundle\Security\OidcLoginFailureHandler;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Exception\ClientException;
use Symfony\Component\HttpClient\Exception\TransportException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\SecurityRequestAttributes;
use Symfony\Component\Translation\IdentityTranslator;
use Symfony\Contracts\HttpClient\ResponseInterface;
use Symfony\Contracts\Translation\TranslatorInterface;

final class OidcLoginFailureHandlerTest extends TestCase
{
    private TestHandler $log;

    protected function setUp(): void
    {
        $this->log = new TestHandler();
    }

    public function testATokenRefusalWhoseBodyCannotBeReadIsStillARefusal(): void
    {
        $request = Request::create('/auth/oidc/check', 'GET', ['code' => 'the-code', 'state' => 'known']);
        $request->setSession(new Session(new MockArraySessionStorage()));
        $refusal = new AuthenticationException('The OIDC token endpoint request failed.', 0, new ClientException($this->unreadableResponse(502)));

        $response = $this->handler()->onAuthenticationFailure($request, $refusal);

        self::assertSame('/auth/login', $response->headers->get('Location'));
        self::assertCount(1, $this->log->getRecords());
        self::assertSame(
            ['reason' => 'The token endpoint refused the request.', 'status' => 502, 'error' => '', 'codes' => []],
            $this->log->getRecords()[0]->context,
        );
    }

    public function testFlashModeAddsTheTranslatedMessageAsADangerFlash(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $request = $this->requestFor($session);

        $this->handler(translator: $this->translatorSaying('Translated.'))
            ->onAuthenticationFailure($request, new CustomUserMessageAuthenticationException('enabel_oidc.not_staff'));

        self::assertSame(['danger' => ['Translated.']], $session->getFlashBag()->all());
        self::assertNull($session->get(SecurityRequestAttributes::AUTHENTICATION_ERROR));
    }

    public function testFlashModeWithoutATranslatorAddsTheKeyAsIs(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $request = $this->requestFor($session);

        $this->handler(translator: null)
            ->onAuthenticationFailure($request, new CustomUserMessageAuthenticationException('enabel_oidc.not_staff'));

        self::assertSame(['danger' => ['enabel_oidc.not_staff']], $session->getFlashBag()->all());
    }

    public function testAnOrdinaryRefusalIsLoggedAsAWarningWithItsReason(): void
    {
        $this->handler()->onAuthenticationFailure($this->requestFor(new Session(new MockArraySessionStorage())), new AuthenticationException('The state is unknown.'));

        $record = $this->log->getRecords()[0];
        self::assertSame('OIDC sign-in refused.', $record->message);
        self::assertSame(Level::Warning, $record->level);
        self::assertSame(['reason' => 'The state is unknown.'], $record->context);
    }

    public function testAnUnusableCredentialIsLoggedAsAnError(): void
    {
        $this->handler()->onAuthenticationFailure($this->requestFor(new Session(new MockArraySessionStorage())), new OidcCredentialException('No credential.'));

        self::assertSame(Level::Error, $this->log->getRecords()[0]->level);
    }

    public function testAProviderErrorIsLoggedByNameAndCodeNeverByDescription(): void
    {
        $request = Request::create('/auth/oidc/check', 'GET', ['error' => 'access_denied', 'error_description' => 'AADSTS50105: secret text for jane@enabel.be']);
        $request->setSession(new Session(new MockArraySessionStorage()));

        $this->handler()->onAuthenticationFailure($request, new AuthenticationException('OIDC provider returned an error: "secret text"'));

        $record = $this->log->getRecords()[0];
        self::assertSame('The provider returned an error.', $record->context['reason']);
        self::assertSame('access_denied', $record->context['error']);
        self::assertSame([50105], $record->context['codes']);
        self::assertStringNotContainsString('secret text', serialize($record->context));
    }

    public function testSessionModeStoresOnlyTheMessageKeyAndItsData(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $request = $this->requestFor($session);

        $response = $this->handler(display: 'session')->onAuthenticationFailure(
            $request,
            new CustomUserMessageAuthenticationException('enabel_oidc.not_staff', ['domain' => 'enabel.be']),
        );

        $stored = $session->get(SecurityRequestAttributes::AUTHENTICATION_ERROR);
        self::assertInstanceOf(CustomUserMessageAuthenticationException::class, $stored);
        self::assertSame('enabel_oidc.not_staff', $stored->getMessageKey());
        self::assertSame(['domain' => 'enabel.be'], $stored->getMessageData());
        self::assertNull($stored->getPrevious());
        self::assertSame([], $session->getFlashBag()->all());
        self::assertSame('/auth/login', $response->headers->get('Location'));
    }

    public function testSessionModeNeverStoresTheProviderDescription(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $request = $this->requestFor($session);

        $this->handler(display: 'session')->onAuthenticationFailure(
            $request,
            new AuthenticationException('OIDC provider returned an error: "secret text"'),
        );

        self::assertStringNotContainsString('secret text', serialize($session->get(SecurityRequestAttributes::AUTHENTICATION_ERROR)));
    }

    public function testSessionModeWithoutASessionStillRedirectsAndLogs(): void
    {
        $response = $this->handler(display: 'session')->onAuthenticationFailure(Request::create('/auth/oidc/check'), new AuthenticationException('The state is unknown.'));

        self::assertSame('/auth/login', $response->headers->get('Location'));
        self::assertCount(1, $this->log->getRecords());
    }

    public function testFlashModeWithoutAFlashBagStillRedirectsAndLogs(): void
    {
        $withoutFlashBag = Request::create('/auth/oidc/check');
        $withoutFlashBag->setSession($this->createStub(SessionInterface::class));
        $withoutSession = Request::create('/auth/oidc/check');

        foreach ([$withoutFlashBag, $withoutSession] as $request) {
            $response = $this->handler()->onAuthenticationFailure($request, new AuthenticationException('The state is unknown.'));

            self::assertSame('/auth/login', $response->headers->get('Location'));
        }

        self::assertCount(2, $this->log->getRecords());
        self::assertSame('OIDC sign-in refused.', $this->log->getRecords()[1]->message);
    }

    private function handler(?TranslatorInterface $translator = new IdentityTranslator(), string $display = 'flash'): OidcLoginFailureHandler
    {
        return new OidcLoginFailureHandler($this->urls(), new Logger('oidc', [$this->log]), $translator, 'enabel_login', $display);
    }

    private function requestFor(Session $session): Request
    {
        $request = Request::create('/auth/oidc/check');
        $request->setSession($session);

        return $request;
    }

    private function translatorSaying(string $text): TranslatorInterface
    {
        return new class($text) implements TranslatorInterface {
            public function __construct(private readonly string $text)
            {
            }

            /**
             * @param array<string, mixed> $parameters
             */
            public function trans(string $id, array $parameters = [], ?string $domain = null, ?string $locale = null): string
            {
                return 'security' === $domain ? $this->text : $id;
            }

            public function getLocale(): string
            {
                return 'en';
            }
        };
    }

    private function unreadableResponse(int $status): ResponseInterface
    {
        return new class($status) implements ResponseInterface {
            public function __construct(private readonly int $status)
            {
            }

            public function getStatusCode(): int
            {
                return $this->status;
            }

            public function getHeaders(bool $throw = true): array
            {
                return ['content-type' => ['text/html']];
            }

            public function getContent(bool $throw = true): string
            {
                throw new TransportException('Connection reset by peer.');
            }

            /**
             * @return array<string, mixed>
             */
            public function toArray(bool $throw = true): array
            {
                throw new TransportException('Connection reset by peer.');
            }

            public function cancel(): void
            {
            }

            public function getInfo(?string $type = null): mixed
            {
                $info = ['http_code' => $this->status, 'url' => 'https://idp.test/token', 'response_headers' => ['HTTP/1.1 '.$this->status, 'Content-Type: text/html']];

                return null === $type ? $info : ($info[$type] ?? null);
            }
        };
    }

    private function urls(): UrlGeneratorInterface
    {
        return new class implements UrlGeneratorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function generate(string $name, array $parameters = [], int $referenceType = self::ABSOLUTE_PATH): string
            {
                return 'enabel_login' === $name ? '/auth/login' : throw new \LogicException(\sprintf('Unexpected route "%s".', $name));
            }

            public function setContext(RequestContext $context): void
            {
            }

            public function getContext(): RequestContext
            {
                return new RequestContext();
            }
        };
    }
}
