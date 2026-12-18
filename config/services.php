<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

use Enabel\OidcBundle\Command\CheckCredentialCommand;
use Enabel\OidcBundle\EventListener\RefuseFailedOidcStartListener;
use Enabel\OidcBundle\EventListener\RefuseOidcWhenDisabledListener;
use Enabel\OidcBundle\EventListener\SyncProfilePictureListener;
use Enabel\OidcBundle\Log\RedactProviderErrorProcessor;
use Enabel\OidcBundle\Security\OidcClientAuthentication;
use Enabel\OidcBundle\Security\OidcEntryPoint;
use Enabel\OidcBundle\Security\OidcLoginFailureHandler;
use Enabel\OidcBundle\Security\StaffIdentifier;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

use function Symfony\Component\DependencyInjection\Loader\Configurator\env;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

return static function (ContainerConfigurator $container): void {
    $container->parameters()->set('enabel_oidc.empty_string', '');

    $services = $container->services();

    // A variable the application does not declare at all reads as '': the
    // sign-in is then off, and only using the credential fails.
    $services->set(OidcClientAuthentication::class)
        ->args([
            env('OIDC_CLIENT_SECRET')->default('enabel_oidc.empty_string'),
            env('OIDC_CLIENT_CERTIFICATE')->default('enabel_oidc.empty_string'),
            service('clock'),
        ]);

    // Asks the provider for a token of its own: the rotation script relies on it.
    $services->set(CheckCredentialCommand::class)
        ->args([
            service(OidcClientAuthentication::class),
            service('enabel_oidc.http_client'),
            env('OIDC_PROVIDER_URI')->default('enabel_oidc.empty_string'),
            env('OIDC_CLIENT_ID')->default('enabel_oidc.empty_string'),
        ])
        ->tag('console.command');

    // The logger argument is the oidc channel logger: the tag makes Monolog
    // swap it for it.
    $services->set(OidcLoginFailureHandler::class)
        ->args([
            service('router'),
            service('logger'),
            service('translator')->nullOnInvalid(),
            '%enabel_oidc.login_route%',
            '%enabel_oidc.failure_display%',
        ])
        ->tag('monolog.logger', ['channel' => 'oidc']);

    $services->set(OidcEntryPoint::class)
        ->args([
            '%enabel_oidc.enabled%',
            service('router'),
            '%enabel_oidc.start_route%',
            '%enabel_oidc.login_route%',
        ]);

    // Priority 16: after the router (32), before the firewall (8).
    $services->set(RefuseOidcWhenDisabledListener::class)
        ->args(['%enabel_oidc.enabled%'])
        ->tag('kernel.event_listener', ['event' => 'kernel.request', 'priority' => 16]);

    // Priority 8: before the firewall handles the failure (1).
    $services->set(RefuseFailedOidcStartListener::class)
        ->args([service(OidcLoginFailureHandler::class), '%enabel_oidc.start_route%'])
        ->tag('kernel.event_listener', ['event' => 'kernel.exception', 'priority' => 8]);

    // The photo is read with the bundle's HTTP client; a missing variable reads as ''.
    $services->set(SyncProfilePictureListener::class)
        ->args([
            service('enabel_oidc.http_client'),
            service('doctrine')->nullOnInvalid(),
            env('OIDC_PROVIDER_URI')->default('enabel_oidc.empty_string'),
        ])
        ->tag('kernel.event_listener', ['event' => LoginSuccessEvent::class]);

    $services->set(StaffIdentifier::class)
        ->args(['%enabel_oidc.staff_domain%']);

    $services->set(RedactProviderErrorProcessor::class)
        ->tag('monolog.processor', ['channel' => 'security']);
};
