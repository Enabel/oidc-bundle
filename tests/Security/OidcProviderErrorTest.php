<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Security;

use Enabel\OidcBundle\Security\OidcProviderError;
use PHPUnit\Framework\TestCase;

/**
 * What reaches a log from an error of the provider: a name and codes, never
 * free text. Both the callback parameters and a token response are inputs a
 * stranger may have written.
 */
final class OidcProviderErrorTest extends TestCase
{
    public function testACallbackErrorKeepsItsNameAndEveryAadstsCode(): void
    {
        $error = OidcProviderError::fromCallback('interaction_required', 'AADSTS50076: MFA required. AADSTS50079: enrol first. Trace ID: 1234');

        self::assertSame('interaction_required', $error->error);
        self::assertSame([50076, 50079], $error->codes);
    }

    public function testAnErrorNameIsReducedToATokenOfSixtyFourCharacters(): void
    {
        $error = OidcProviderError::fromCallback("access_denied\n<script>jdoe@enabel.be</script> ".str_repeat('a', 100), '');

        self::assertMatchesRegularExpression('/^[A-Za-z0-9_.-]{64}$/', $error->error);
        self::assertStringStartsWith('access_deniedscriptjdoeenabel.be', $error->error);
        self::assertSame([], $error->codes);
    }

    public function testATokenResponseGivesItsErrorAndItsIntegerCodes(): void
    {
        $error = OidcProviderError::fromTokenResponse('{"error":"invalid_client","error_description":"AADSTS700027: ...","error_codes":[700027,"7000215",{"a":1}]}');

        self::assertSame('invalid_client', $error->error);
        self::assertSame([700027], $error->codes);
    }

    public function testABodyThatIsNotTheExpectedJsonGivesNothing(): void
    {
        foreach (['', '<html>Bad gateway</html>', '"a string"', '{"error":["not","a","string"],"error_codes":"none"}'] as $body) {
            $error = OidcProviderError::fromTokenResponse($body);

            self::assertSame('', $error->error);
            self::assertSame([], $error->codes);
        }
    }
}
