<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Security;

use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;

/**
 * Decides whether a sign-in identifier belongs to the staff: the address is a
 * plain one on the staff domain, and resembles no known account but by case.
 */
final readonly class StaffIdentifier
{
    public const string MESSAGE = 'enabel_oidc.not_staff';

    private const string PLAIN_ADDRESS = '/^[^@\s\p{C}\p{Z}]+@[^@\s\p{C}\p{Z}]+$/u';

    public function __construct(private string $staffDomain)
    {
    }

    /**
     * @param string|null $storedAddress the address of the account already known for this identifier, if any
     *
     * @throws CustomUserMessageAuthenticationException
     */
    public function assertStaff(string $identifier, ?string $storedAddress = null): void
    {
        $suffix = '@'.strtolower($this->staffDomain);

        if (
            '' === $this->staffDomain
            || !str_ends_with(strtolower($identifier), $suffix)
            || 1 !== preg_match(self::PLAIN_ADDRESS, $identifier)
            || (null !== $storedAddress && !self::isSameAddress($storedAddress, $identifier))
        ) {
            throw new CustomUserMessageAuthenticationException(self::MESSAGE, ['domain' => $this->staffDomain]);
        }
    }

    /**
     * Case is expected to vary, as is the composition of an accent (one
     * character, or a letter followed by a combining accent). Anything else the
     * database would still call equal is another address.
     *
     * Callers must pass valid UTF-8: invalid bytes are not rejected here
     * (assertStaff() rejects them through its plain-address regex).
     */
    public static function isSameAddress(string $stored, string $given): bool
    {
        $canonical = static fn (string $address): string => mb_strtolower(\Normalizer::normalize($address, \Normalizer::FORM_C) ?: $address);

        return $canonical($stored) === $canonical($given);
    }
}
