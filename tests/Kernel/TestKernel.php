<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Kernel;

use Enabel\OidcBundle\EnabelOidcBundle;
use Enabel\OidcBundle\Security\OidcClientAuthentication;
use Enabel\OidcBundle\Security\OidcEntryPoint;
use Enabel\OidcBundle\Security\OidcLoginFailureHandler;
use Enabel\OidcBundle\Test\FakeOidcProvider;
use Enabel\OidcBundle\Tests\Fixtures\FlushCountingManagerRegistry;
use Enabel\OidcBundle\Tests\Fixtures\StaffUserProvider;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\MonologBundle\MonologBundle;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/**
 * A minimal application using the bundle as an app would: a firewall with the
 * oidc_login authenticator pointing at the bundle services, in-memory staff
 * accounts, a login page and a private page. In the test environment the
 * identity provider is FakeOidcProvider.
 */
final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    /**
     * @param array<string, mixed> $extraConfig configuration of the enabel_oidc extension; its "firewall" also names the firewall of the application
     */
    public function __construct(
        private readonly array $extraConfig = [],
        string $environment = 'test',
        bool $debug = true,
        private readonly ?string $cacheDir = null,
        private readonly bool $withDoctrine = true,
        private readonly ?string $defaultClaim = 'email',
    ) {
        parent::__construct($environment, $debug);
    }

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new SecurityBundle();
        yield new MonologBundle();
        yield new TwigBundle();
        yield new EnabelOidcBundle();
    }

    public function getProjectDir(): string
    {
        return \dirname(__DIR__, 2);
    }

    public function getCacheDir(): string
    {
        return $this->cacheDir ?? sys_get_temp_dir().'/enabel-oidc-bundle/'.md5(__FILE__.serialize($this->extraConfig).(int) $this->withDoctrine.$this->defaultClaim.$this->environment.(int) $this->debug).'/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir().'/enabel-oidc-bundle/'.md5(__FILE__).'/log';
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $firewall = \is_string($this->extraConfig['firewall'] ?? null) ? $this->extraConfig['firewall'] : 'main';

        $container->extension('framework', [
            'test' => true,
            'secret' => 'test',
            'http_method_override' => false,
            'default_locale' => 'en',
            'translator' => ['fallbacks' => ['en']],
            'session' => ['storage_factory_id' => 'session.storage.factory.mock_file'],
        ]);

        $container->extension('security', [
            'providers' => ['staff' => ['id' => StaffUserProvider::class]],
            'firewalls' => [
                $firewall => [
                    'lazy' => true,
                    'provider' => 'staff',
                    'entry_point' => OidcEntryPoint::class,
                    'oidc_login' => [
                        // An application that declares none of these variables still boots.
                        'provider_uri' => '%env(string:default::OIDC_PROVIDER_URI)%',
                        'client_id' => '%env(string:default::OIDC_CLIENT_ID)%',
                        'client_authentication' => OidcClientAuthentication::class,
                        'scope' => ['openid', 'profile', 'email'],
                        'user_data_source' => 'id_token',
                        'user_identifier_claim' => '%env(default:enabel_oidc.default_claim:OIDC_USER_IDENTIFIER_CLAIM)%',
                        // The default is 0: a provider whose clock runs a fraction of a
                        // second ahead of ours would have its ID tokens refused.
                        'allowed_time_drift' => 30,
                        'start_path' => '/auth/oidc/start',
                        'check_path' => '/auth/oidc/check',
                        'failure_handler' => OidcLoginFailureHandler::class,
                        'http_client' => 'enabel_oidc.http_client',
                    ],
                ],
            ],
            'access_control' => [
                ['path' => '^/auth/oidc/', 'roles' => 'PUBLIC_ACCESS'],
            ],
        ]);

        // The application's own value, which must win over the bundle's default.
        if (null !== $this->defaultClaim) {
            $container->parameters()->set('enabel_oidc.default_claim', $this->defaultClaim);
        }

        $container->extension('monolog', [
            'handlers' => [
                // Kept in memory so that the tests can read what was logged.
                'oidc' => ['type' => 'test', 'channels' => ['oidc']],
                'security' => ['type' => 'test', 'channels' => ['security']],
            ],
        ]);
        $container->extension('twig', ['default_path' => '%kernel.project_dir%/tests/Fixtures/templates']);

        $container->extension('enabel_oidc', $this->extraConfig);

        $services = $container->services();
        $services->set(StaffUserProvider::class)->autowire();
        // Doctrine is not booted: the photo listener flushes this registry's manager.
        if ($this->withDoctrine) {
            $services->set('doctrine', FlushCountingManagerRegistry::class);
        }

        if ('test' === $this->environment) {
            // The authenticator talks to an in-memory provider.
            $services->set(FakeOidcProvider::class);
            $services->alias('enabel_oidc.http_client', FakeOidcProvider::class);
        }
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->import('security.route_loader', 'service');
        $routes->import(__DIR__.'/../Fixtures/Controller/', 'attribute');
    }
}
