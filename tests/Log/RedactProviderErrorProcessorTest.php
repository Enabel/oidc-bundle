<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Log;

use Enabel\OidcBundle\Log\RedactProviderErrorProcessor;
use Monolog\Level;
use Monolog\LogRecord;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;

final class RedactProviderErrorProcessorTest extends TestCase
{
    public function testTheDescriptionOfAProviderErrorIsRemoved(): void
    {
        $record = $this->record(new AuthenticationException('OIDC provider returned an error: "AADSTS50105: secret text"'));

        $processed = (new RedactProviderErrorProcessor())($record);

        $exception = $processed->context['exception'];
        self::assertInstanceOf(AuthenticationException::class, $exception);
        self::assertSame('OIDC provider returned an error.', $exception->getMessage());
        // The exception's own text is what a handler writes: dump both message and context.
        self::assertStringNotContainsString('secret text', var_export([$exception->getMessage(), $exception->getTraceAsString(), $processed->message, $processed->context['other']], true));
        self::assertStringNotContainsString('secret text', json_encode(['message' => $exception->getMessage(), 'context' => $processed->context['other']], \JSON_THROW_ON_ERROR));
    }

    public function testOtherRecordsAreLeftAlone(): void
    {
        $exception = new BadCredentialsException('Invalid credentials.');
        $record = $this->record($exception);

        $processed = (new RedactProviderErrorProcessor())($record);

        self::assertSame($exception, $processed->context['exception']);
    }

    private function record(\Throwable $exception): LogRecord
    {
        return new LogRecord(
            new \DateTimeImmutable(),
            'security',
            Level::Info,
            'Authenticator failed.',
            ['exception' => $exception, 'other' => 'kept'],
        );
    }
}
