<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests;

use PHPUnit\Framework\Attributes\After;

/**
 * Sets environment variables for the next kernel boot of a test, and puts
 * them back afterwards.
 */
trait EnvironmentOverrides
{
    /** @var array<string, array{env: string|false, _ENV: string|null, _SERVER: string|null}> */
    private array $originalEnv = [];

    private function setEnv(string $name, string $value): void
    {
        $this->originalEnv[$name] ??= ['env' => getenv($name), '_ENV' => $_ENV[$name] ?? null, '_SERVER' => $_SERVER[$name] ?? null];

        putenv($name.'='.$value);
        $_ENV[$name] = $_SERVER[$name] = $value;
    }

    /**
     * Removes a variable as if the application never declared it.
     */
    private function forgetEnv(string $name): void
    {
        $this->originalEnv[$name] ??= ['env' => getenv($name), '_ENV' => $_ENV[$name] ?? null, '_SERVER' => $_SERVER[$name] ?? null];

        putenv($name);
        unset($_ENV[$name], $_SERVER[$name]);
    }

    #[After]
    protected function restoreEnv(): void
    {
        // Back to what it was before the test, in all three places.
        foreach ($this->originalEnv as $name => $original) {
            putenv(false === $original['env'] ? $name : $name.'='.$original['env']);
            unset($_ENV[$name], $_SERVER[$name]);
            if (null !== $original['_ENV']) {
                $_ENV[$name] = $original['_ENV'];
            }
            if (null !== $original['_SERVER']) {
                $_SERVER[$name] = $original['_SERVER'];
            }
        }
        $this->originalEnv = [];
    }
}
