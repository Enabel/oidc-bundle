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
    public function testTheServiceBuildsWithoutAnyCredentialVariable(): void
    {
        foreach (['OIDC_CLIENT_SECRET', 'OIDC_CLIENT_CERTIFICATE'] as $name) {
            unset($_ENV[$name], $_SERVER[$name]);
            putenv($name);
        }

        $kernel = new TestKernel(['login_route' => 'app_login', 'staff_domain' => 'enabel.be']);
        $kernel->boot();
        $container = $kernel->getContainer()->get('test.service_container');
        self::assertInstanceOf(TestContainer::class, $container);

        $authentication = $container->get(OidcClientAuthentication::class);
        self::assertInstanceOf(OidcClientAuthentication::class, $authentication);

        $this->expectException(OidcCredentialException::class);
        $this->expectExceptionMessage('The OIDC client has no credential');

        $authentication->authenticate('client', 'https://idp.test/token', ['body' => []]);
    }
}
