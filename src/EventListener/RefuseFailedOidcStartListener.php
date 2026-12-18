<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\EventListener;

use Enabel\OidcBundle\Security\OidcLoginFailureHandler;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * The start of the OpenID Connect flow can fail before the browser is sent
 * anywhere: the provider is down, or OIDC_PROVIDER_URI names nothing. The
 * firewall answers an authentication failure by calling the entry point, which
 * leads to the start again: a redirect loop, and not a line in the log.
 *
 * Handled here first (the firewall listens with priority 1), like any refused
 * sign-in: logged on the "oidc" channel, then back to the login page with a
 * message. The page the user asked for stays the one they will come back to.
 *
 * Registered on kernel.exception with priority 8. The start route is the one
 * of the configured firewall.
 */
final readonly class RefuseFailedOidcStartListener
{
    public function __construct(
        private OidcLoginFailureHandler $failureHandler,
        private string $startRoute,
    ) {
    }

    public function __invoke(ExceptionEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || $this->startRoute !== $request->attributes->get('_route')) {
            return;
        }

        for ($exception = $event->getThrowable(); null !== $exception; $exception = $exception->getPrevious()) {
            if ($exception instanceof AuthenticationException) {
                $event->setResponse($this->failureHandler->onAuthenticationFailure($request, $exception));

                return;
            }
        }
    }
}
