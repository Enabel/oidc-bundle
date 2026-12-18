<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\EventListener;

use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * The oidc_login authenticator is always part of the firewall, so its two
 * paths always exist. While OIDC_ENABLED is false they answer 404, as if the
 * authenticator was not there.
 *
 * The router and the authenticator both match the decoded path, so the raw
 * one is not enough: /auth/%6Fidc/start is the start path too. The route name
 * is checked as well, should the paths ever be configured elsewhere.
 *
 * Registered on kernel.request with priority 16: after the router (32), before the firewall (8).
 */
final readonly class RefuseOidcWhenDisabledListener
{
    private const string PATH_PREFIX = '/auth/oidc/';

    private const string ROUTE_PREFIX = '_oidc_login_';

    public function __construct(private bool $enabled)
    {
    }

    public function __invoke(RequestEvent $event): void
    {
        if ($this->enabled || !$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();
        $route = $request->attributes->get('_route');

        if (str_starts_with(rawurldecode($request->getPathInfo()), self::PATH_PREFIX)
            || (\is_string($route) && str_starts_with($route, self::ROUTE_PREFIX))
        ) {
            throw new NotFoundHttpException();
        }
    }
}
