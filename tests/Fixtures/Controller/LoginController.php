<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Fixtures\Controller;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\Routing\Attribute\Route;

/**
 * A login page showing the flash messages the failure handler left.
 */
final class LoginController
{
    #[Route('/login', name: 'app_login')]
    public function __invoke(Request $request): Response
    {
        $messages = [];
        $session = $request->hasSession() ? $request->getSession() : null;
        if ($session instanceof FlashBagAwareSessionInterface) {
            $messages = $session->getFlashBag()->get('danger');
        }

        $html = '<html><body><h1>Login</h1>';
        foreach ($messages as $message) {
            $html .= '<div class="alert alert-danger">'.htmlspecialchars((string) $message).'</div>';
        }

        return new Response($html.'</body></html>');
    }
}
