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
use PHPUnit\Framework\Attributes\DataProvider;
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

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function provideMalformedStaffDomains(): iterable
    {
        yield 'with an at sign' => ['@enabel.be'];
        yield 'a full address' => ['someone@enabel.be'];
        yield 'with a space' => ['enabel .be'];
        yield 'with a tab' => ["enabel.be\t"];
        yield 'not a string' => [['enabel.be']];
        yield 'an integer' => [42];
    }

    #[DataProvider('provideMalformedStaffDomains')]
    public function testAMalformedStaffDomainIsRefusedAtCompileTime(mixed $domain): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageMatches('/staff_domain/');

        $this->boot([...self::BASE, 'staff_domain' => $domain]);
    }

    public function testAnEmptyStaffDomainStaysAccepted(): void
    {
        $container = $this->boot([...self::BASE, 'staff_domain' => '']);

        self::assertSame('', $container->getParameter('enabel_oidc.staff_domain'));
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
     * An application that pastes the firewall block without declaring the
     * parameter still compiles: the bundle brings the production value.
     */
    public function testTheDefaultClaimIsDefinedByTheBundle(): void
    {
        $container = $this->boot(self::BASE, defaultClaim: null);

        self::assertSame('preferred_username', $container->getParameter('enabel_oidc.default_claim'));
    }

    /**
     * Parameter precedence between an extension and the application's own
     * configuration is not obvious: the application must win.
     */
    public function testTheApplicationCanOverrideTheDefaultClaim(): void
    {
        $container = $this->boot(self::BASE, defaultClaim: 'email');

        self::assertSame('email', $container->getParameter('enabel_oidc.default_claim'));
    }

    /**
     * @param array<string, mixed> $config
     */
    private function boot(array $config, ?string $defaultClaim = 'email'): TestContainer
    {
        $kernel = new TestKernel($config, defaultClaim: $defaultClaim);
        $kernel->boot();

        $container = $kernel->getContainer()->get('test.service_container');
        self::assertInstanceOf(TestContainer::class, $container);

        return $container;
    }
}
