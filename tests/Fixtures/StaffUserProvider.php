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
 * live in memory only. An identifier starting with "nopicture." gets a user
 * that keeps no picture; the others keep theirs in $pictures.
 *
 * @implements AttributesBasedUserProviderInterface<UserInterface>
 */
final class StaffUserProvider implements AttributesBasedUserProviderInterface
{
    /** @var array<string, string> the picture stored for each identifier */
    public static array $pictures = [];

    public function __construct(private readonly StaffIdentifier $staffIdentifier)
    {
    }

    /**
     * @param non-empty-string     $identifier
     * @param array<string, mixed> $attributes
     */
    public function loadUserByIdentifier(string $identifier, array $attributes = []): UserInterface
    {
        $this->staffIdentifier->assertStaff($identifier);

        return str_starts_with($identifier, 'nopicture.') ? new StaffUser($identifier) : new PictureStaffUser($identifier);
    }

    public function refreshUser(UserInterface $user): UserInterface
    {
        if ($user instanceof InMemoryUser) {
            return new InMemoryUser($user->getUserIdentifier(), null, ['ROLE_USER']);
        }
        if (!$user instanceof StaffUser) {
            throw new UnsupportedUserException();
        }

        return $user instanceof PictureStaffUser ? new PictureStaffUser($user->getUserIdentifier()) : new StaffUser($user->getUserIdentifier());
    }

    public function supportsClass(string $class): bool
    {
        return InMemoryUser::class === $class || is_a($class, StaffUser::class, true);
    }
}
