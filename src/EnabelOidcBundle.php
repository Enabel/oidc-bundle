<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle;

use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

final class EnabelOidcBundle extends AbstractBundle
{
    private const string DEFAULT_ENABLED = '%env(bool:default::OIDC_ENABLED)%';

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->scalarNode('enabled')
                    ->info('Whether staff sign-in goes through OIDC.')
                    ->defaultValue(self::DEFAULT_ENABLED)
                ->end()
                ->scalarNode('firewall')
                    ->info('Name of the firewall holding oidc_login.')
                    ->defaultValue('main')
                    ->cannotBeEmpty()
                ->end()
                ->scalarNode('login_route')
                    ->info('Route of the local login form.')
                    ->isRequired()
                    ->cannotBeEmpty()
                ->end()
                ->enumNode('failure_display')
                    ->info('How a failed sign-in is shown: a flash message or a session attribute.')
                    ->values(['flash', 'session'])
                    ->defaultValue('flash')
                ->end()
                ->scalarNode('staff_domain')
                    ->info('E-mail domain of the staff; an empty string refuses every OIDC sign-in (no domain is staff).')
                    ->isRequired()
                    ->validate()
                        ->ifTrue(static fn (mixed $domain): bool => !\is_string($domain) || 1 === preg_match('/[@\s]/', $domain))
                        ->thenInvalid('The "staff_domain" must be a domain such as "enabel.be": a string without "@" or whitespace (an empty string refuses every sign-in). Got %s.')
                    ->end()
                ->end()
            ->end();
    }

    /**
     * @param array{enabled: mixed, firewall: string, login_route: string, failure_display: string, staff_domain: string} $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $container->parameters()
            ->set('enabel_oidc.firewall', $config['firewall'])
            ->set('enabel_oidc.login_route', $config['login_route'])
            ->set('enabel_oidc.failure_display', $config['failure_display'])
            ->set('enabel_oidc.staff_domain', $config['staff_domain'])
            ->set('enabel_oidc.start_route', '_oidc_login_start_'.$config['firewall'])
            // Fallback of the firewall's user_identifier_claim; the application may redefine it.
            ->set('enabel_oidc.default_claim', 'preferred_username');

        $container->import('../config/services.php');

        $container->services()->alias('enabel_oidc.http_client', 'http_client');
    }

    public function prependExtension(ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        // Twig reads its globals while loading, before loadExtension() runs: the
        // parameter must exist now, from the raw configuration (last one wins).
        $enabled = self::DEFAULT_ENABLED;
        foreach ($builder->getExtensionConfig('enabel_oidc') as $config) {
            $enabled = $config['enabled'] ?? $enabled;
        }
        $container->parameters()->set('enabel_oidc.enabled', $enabled);

        if ($builder->hasExtension('monolog')) {
            $container->extension('monolog', ['channels' => ['oidc']]);
        }

        if ($builder->hasExtension('twig')) {
            $container->extension('twig', ['globals' => ['oidc_enabled' => '%enabel_oidc.enabled%']]);
        }
    }
}
