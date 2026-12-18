<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Log;

use Monolog\LogRecord;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * Symfony logs "Authenticator failed." with the exception, whose message
 * carries the provider's error_description (a sentence that may name the
 * user). Registered on the security channel, this keeps only the fixed part.
 */
final readonly class RedactProviderErrorProcessor
{
    private const string PREFIX = 'OIDC provider returned an error';

    public function __invoke(LogRecord $record): LogRecord
    {
        $exception = $record->context['exception'] ?? null;

        if (!$exception instanceof AuthenticationException || !str_starts_with($exception->getMessage(), self::PREFIX)) {
            return $record;
        }

        return $record->with(context: [...$record->context, 'exception' => new AuthenticationException(self::PREFIX.'.')]);
    }
}
