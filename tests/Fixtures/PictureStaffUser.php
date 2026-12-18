<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Fixtures;

use Enabel\OidcBundle\User\ProfilePictureAwareInterface;

/**
 * A staff account that keeps a picture, in StaffUserProvider's memory. Its
 * setter is fluent and nullable, as the applications' entities have it.
 */
final class PictureStaffUser extends StaffUser implements ProfilePictureAwareInterface
{
    public function setProfilePicture(?string $bytes): static
    {
        StaffUserProvider::$pictures[$this->getUserIdentifier()] = (string) $bytes;

        return $this;
    }
}
