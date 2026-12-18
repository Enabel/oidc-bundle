<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Security;

use Enabel\OidcBundle\Security\OidcEntryPoint;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Routing\RequestContext;

/**
 * Where an anonymous visitor is sent: straight into the OpenID Connect flow
 * when it is enabled, to the login page and its local form otherwise.
 */
final class OidcEntryPointTest extends TestCase
{
    public function testTheOidcFlowStartsWhenItIsEnabled(): void
    {
        self::assertSame('/auth/oidc/start', $this->entryPoint(true, '_oidc_login_start_main', 'enabel_login')->start($this->request())->getTargetUrl());
    }

    public function testTheLoginPageIsShownWhenOidcIsOff(): void
    {
        self::assertSame('/auth/login', $this->entryPoint(false, '_oidc_login_start_main', 'enabel_login')->start($this->request())->getTargetUrl());
    }

    public function testTheEntryPointUsesTheConfiguredRoutes(): void
    {
        self::assertSame('/admin/oidc/start', $this->entryPoint(true, '_oidc_login_start_admin', 'admin_login')->start($this->request())->getTargetUrl());
        self::assertSame('/admin/login', $this->entryPoint(false, '_oidc_login_start_admin', 'admin_login')->start($this->request())->getTargetUrl());
    }

    private function entryPoint(bool $enabled, string $startRoute, string $loginRoute): OidcEntryPoint
    {
        return new OidcEntryPoint($enabled, new class implements UrlGeneratorInterface {
            /**
             * @param array<string, mixed> $parameters
             */
            public function generate(string $name, array $parameters = [], int $referenceType = self::ABSOLUTE_PATH): string
            {
                return match ($name) {
                    '_oidc_login_start_main' => '/auth/oidc/start',
                    'enabel_login' => '/auth/login',
                    '_oidc_login_start_admin' => '/admin/oidc/start',
                    'admin_login' => '/admin/login',
                    default => throw new \LogicException(\sprintf('Unexpected route "%s".', $name)),
                };
            }

            public function setContext(RequestContext $context): void
            {
            }

            public function getContext(): RequestContext
            {
                return new RequestContext();
            }
        }, $startRoute, $loginRoute);
    }

    private function request(): Request
    {
        return Request::create('https://app.example/en/projects/42');
    }
}
