<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Fixtures;

use Enabel\OidcBundle\Security\StaffIdentifier;
use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\User\AttributesBasedUserProviderInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * What an application's provider does on a sign-in: refuse what is not staff
 * through the bundle's StaffIdentifier, and give the account a user. Accounts
 * live in memory only.
 *
 * @implements AttributesBasedUserProviderInterface<InMemoryUser>
 */
final readonly class StaffUserProvider implements AttributesBasedUserProviderInterface
{
    public function __construct(private StaffIdentifier $staffIdentifier)
    {
    }

    /**
     * @param array<string, mixed> $attributes
     */
    public function loadUserByIdentifier(string $identifier, array $attributes = []): UserInterface
    {
        $this->staffIdentifier->assertStaff($identifier);

        return new InMemoryUser($identifier, null, ['ROLE_USER']);
    }

    public function refreshUser(UserInterface $user): UserInterface
    {
        if (!$user instanceof InMemoryUser) {
            throw new UnsupportedUserException();
        }

        return new InMemoryUser($user->getUserIdentifier(), null, ['ROLE_USER']);
    }

    public function supportsClass(string $class): bool
    {
        return InMemoryUser::class === $class;
    }
}
