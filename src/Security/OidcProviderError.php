<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Security;

/**
 * What may be kept of an error answered by the OIDC provider: its OAuth error
 * name and Entra's numeric codes. The description is dropped on purpose: it is
 * a sentence that may name the user, and the codes are what one searches for.
 */
final readonly class OidcProviderError
{
    /**
     * @param list<int> $codes
     */
    private function __construct(
        public string $error,
        public array $codes,
    ) {
    }

    /**
     * From the "error" and "error_description" parameters of a callback:
     * Entra writes its codes in the description, as "AADSTS50105: ...".
     */
    public static function fromCallback(string $error, string $description): self
    {
        preg_match_all('/AADSTS(\d{1,9})/', $description, $matches);

        return new self(self::name($error), array_map(intval(...), $matches[1]));
    }

    /**
     * From the JSON body of a token endpoint response ("error", "error_codes").
     */
    public static function fromTokenResponse(string $body): self
    {
        $answer = json_decode($body, true);
        $answer = \is_array($answer) ? $answer : [];
        $codes = \is_array($answer['error_codes'] ?? null) ? $answer['error_codes'] : [];

        return new self(
            self::name(\is_string($answer['error'] ?? null) ? $answer['error'] : ''),
            array_values(array_filter($codes, is_int(...))),
        );
    }

    /**
     * An error name is a short token (RFC 6749, Section 5.2); whatever else it
     * carries does not belong in a log.
     */
    private static function name(string $error): string
    {
        return substr((string) preg_replace('/[^A-Za-z0-9_.-]/', '', $error), 0, 64);
    }
}
