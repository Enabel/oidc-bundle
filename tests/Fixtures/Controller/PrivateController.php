<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Fixtures\Controller;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final class PrivateController
{
    #[Route('/private', name: 'app_private')]
    #[IsGranted('ROLE_USER')]
    public function __invoke(): Response
    {
        return new Response('<html><body><h1>Private</h1></body></html>');
    }
}
