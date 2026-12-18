<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Fixtures;

use Symfony\Component\Security\Core\User\UserInterface;

/**
 * A staff account that keeps no picture.
 */
class StaffUser implements UserInterface
{
    /**
     * @param non-empty-string $identifier
     */
    public function __construct(private readonly string $identifier)
    {
    }

    public function getUserIdentifier(): string
    {
        return $this->identifier;
    }

    public function getRoles(): array
    {
        return ['ROLE_USER'];
    }

    public function eraseCredentials(): void
    {
    }
}
