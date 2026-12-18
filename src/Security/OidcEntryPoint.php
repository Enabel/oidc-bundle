<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Security;

use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;

/**
 * Decides where an unauthenticated user is sent.
 *
 * When OpenID Connect sign-in is enabled, the flow of the oidc_login
 * authenticator starts right away. Otherwise there is no single sign-on, and
 * the login page offers the form of the local accounts.
 */
final readonly class OidcEntryPoint implements AuthenticationEntryPointInterface
{
    public function __construct(
        private bool $enabled,
        private UrlGeneratorInterface $urlGenerator,
        private string $startRoute,
        private string $loginRoute,
    ) {
    }

    public function start(Request $request, ?AuthenticationException $authException = null): RedirectResponse
    {
        return new RedirectResponse($this->urlGenerator->generate($this->enabled ? $this->startRoute : $this->loginRoute));
    }
}
