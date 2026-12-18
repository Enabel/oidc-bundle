<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Security;

use Enabel\OidcBundle\Security\OidcClientAuthentication;
use Enabel\OidcBundle\Security\OidcCredentialException;
use Enabel\OidcBundle\Tests\Kernel\TestKernel;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\FrameworkBundle\Test\TestContainer;

/**
 * An application that declares neither OIDC_CLIENT_SECRET nor
 * OIDC_CLIENT_CERTIFICATE still builds the service: only using it fails.
 */
final class OidcClientAuthenticationWiringTest extends TestCase
{
    private const VARIABLES = ['OIDC_CLIENT_SECRET', 'OIDC_CLIENT_CERTIFICATE'];

    /** @var array<string, array{env: string|null, server: string|null, getenv: string|false}> */
    private array $saved = [];

    private ?TestKernel $kernel = null;

    protected function setUp(): void
    {
        foreach (self::VARIABLES as $name) {
            $this->saved[$name] = [
                'env' => $_ENV[$name] ?? null,
                'server' => $_SERVER[$name] ?? null,
                'getenv' => getenv($name),
            ];
        }
    }

    protected function tearDown(): void
    {
        $this->kernel?->shutdown();
        $this->kernel = null;

        foreach ($this->saved as $name => $value) {
            null === $value['env'] ? $this->forget($_ENV, $name) : $_ENV[$name] = $value['env'];
            null === $value['server'] ? $this->forget($_SERVER, $name) : $_SERVER[$name] = $value['server'];
            false === $value['getenv'] ? putenv($name) : putenv($name.'='.$value['getenv']);
        }
    }

    /**
     * @param array<string, mixed> $bag
     */
    private function forget(array &$bag, string $name): void
    {
        unset($bag[$name]);
    }

    public function testTheServiceBuildsWithoutAnyCredentialVariable(): void
    {
        foreach (['OIDC_CLIENT_SECRET', 'OIDC_CLIENT_CERTIFICATE'] as $name) {
            unset($_ENV[$name], $_SERVER[$name]);
            putenv($name);
        }

        $this->kernel = new TestKernel(['login_route' => 'app_login', 'staff_domain' => 'enabel.be']);
        $this->kernel->boot();
        $container = $this->kernel->getContainer()->get('test.service_container');
        self::assertInstanceOf(TestContainer::class, $container);

        $authentication = $container->get(OidcClientAuthentication::class);
        self::assertInstanceOf(OidcClientAuthentication::class, $authentication);

        $this->expectException(OidcCredentialException::class);
        $this->expectExceptionMessage('The OIDC client has no credential');

        $authentication->authenticate('client', 'https://idp.test/token', ['body' => []]);
    }
}
