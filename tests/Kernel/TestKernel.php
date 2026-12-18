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
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\MonologBundle\MonologBundle;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel;

/**
 * A minimal application using the bundle as an app would. Task 6 adds the
 * oidc_login firewall pointing at the bundle services.
 */
final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    /**
     * @param array<string, mixed> $extraConfig configuration of the enabel_oidc extension
     */
    public function __construct(private readonly array $extraConfig = [])
    {
        parent::__construct('test', true);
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
        return sys_get_temp_dir().'/enabel-oidc-bundle/'.md5(__FILE__.serialize($this->extraConfig)).'/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir().'/enabel-oidc-bundle/'.md5(__FILE__).'/log';
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'test' => true,
            'secret' => 'test',
            'http_method_override' => false,
            'default_locale' => 'en',
            'translator' => ['fallbacks' => ['en']],
        ]);

        $container->extension('security', [
            'providers' => ['memory' => ['memory' => null]],
            'firewalls' => ['main' => ['lazy' => true]],
        ]);

        $container->extension('monolog', ['handlers' => []]);
        $container->extension('twig', ['default_path' => '%kernel.project_dir%/tests/Fixtures/templates']);

        $container->extension('enabel_oidc', $this->extraConfig);
    }
}
