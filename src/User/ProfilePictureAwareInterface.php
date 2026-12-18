<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\User;

/**
 * Implemented by the application's user when it keeps a profile picture: the
 * bundle then hands it the photo read on Microsoft Graph at sign-in.
 */
interface ProfilePictureAwareInterface
{
    /**
     * No return type on purpose: the applications' setters are fluent
     * (`: static` or `: self`), which PHP refuses to match against `void`.
     *
     * @return mixed ignored by the bundle
     */
    public function setProfilePicture(string $bytes);
}
