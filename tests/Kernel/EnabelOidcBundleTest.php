<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Kernel;

use PHPUnit\Framework\TestCase;
use Symfony\Bundle\FrameworkBundle\Test\TestContainer;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Twig\Environment;

final class EnabelOidcBundleTest extends TestCase
{
    private const array BASE = ['login_route' => 'app_login', 'staff_domain' => 'enabel.be'];

    public function testTheDefaultsAreApplied(): void
    {
        $container = $this->boot(self::BASE);

        self::assertSame('main', $container->getParameter('enabel_oidc.firewall'));
        self::assertSame('flash', $container->getParameter('enabel_oidc.failure_display'));
        self::assertSame('_oidc_login_start_main', $container->getParameter('enabel_oidc.start_route'));
        self::assertSame('app_login', $container->getParameter('enabel_oidc.login_route'));
        self::assertSame('enabel.be', $container->getParameter('enabel_oidc.staff_domain'));
    }

    public function testAnUnknownFailureDisplayIsRefused(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->boot([...self::BASE, 'failure_display' => 'popup']);
    }

    public function testTheLoginRouteIsRequired(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->boot(['staff_domain' => 'enabel.be']);
    }

    public function testTheOidcChannelAndTheTwigGlobalAreDeclared(): void
    {
        $container = $this->boot(self::BASE);

        self::assertTrue($container->has('monolog.logger.oidc'));
        $twig = $container->get('twig');
        self::assertInstanceOf(Environment::class, $twig);
        self::assertArrayHasKey('oidc_enabled', $twig->getGlobals());
    }

    /**
     * @param array<string, mixed> $config
     */
    private function boot(array $config): TestContainer
    {
        $kernel = new TestKernel($config);
        $kernel->boot();

        $container = $kernel->getContainer()->get('test.service_container');
        self::assertInstanceOf(TestContainer::class, $container);

        return $container;
    }
}
