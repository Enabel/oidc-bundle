<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

/*
 * This file is part of a Symfony Application built by Enabel.
 * Copyright (c) Enabel <https://github.com/Enabel>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Enabel\OidcBundle\Security;

use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * The credential the application is configured with cannot be used: none is
 * set, or OIDC_CLIENT_CERTIFICATE cannot be read. The message names the
 * variable and never quotes it.
 *
 * It is an authentication failure on purpose: during a sign-in the user goes
 * back to the login page like for any refusal, instead of getting an error
 * page for a mistake that is not theirs.
 */
final class OidcCredentialException extends AuthenticationException
{
}
