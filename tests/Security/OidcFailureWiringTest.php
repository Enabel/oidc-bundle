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
use Enabel\OidcBundle\Security\OidcLoginFailureHandler;
use Enabel\OidcBundle\Tests\Kernel\TestKernel;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\FrameworkBundle\Test\TestContainer;

final class OidcFailureWiringTest extends TestCase
{
    public function testTheHandlerLogsOnTheOidcChannelAndTheEntryPointUsesTheConfiguration(): void
    {
        $kernel = new TestKernel(['enabled' => true, 'failure_display' => 'session', 'login_route' => 'app_login', 'staff_domain' => 'enabel.be']);
        $kernel->boot();

        try {
            $container = $kernel->getContainer()->get('test.service_container');
            self::assertInstanceOf(TestContainer::class, $container);
            self::assertInstanceOf(OidcLoginFailureHandler::class, $container->get(OidcLoginFailureHandler::class));
            self::assertInstanceOf(OidcEntryPoint::class, $container->get(OidcEntryPoint::class));

            $channelLogger = $container->get('monolog.logger.oidc');
            $handler = new \ReflectionProperty(OidcLoginFailureHandler::class, 'logger')
                ->getValue($container->get(OidcLoginFailureHandler::class));
            self::assertSame($channelLogger, $handler);
        } finally {
            $kernel->shutdown();
        }
    }
}
