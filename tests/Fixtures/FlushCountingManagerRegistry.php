<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Fixtures;

use Doctrine\Persistence\ManagerRegistry;
use Doctrine\Persistence\ObjectManager;

/**
 * Doctrine is not booted in the test kernel: this registry only knows the
 * manager of PictureStaffUser, and counts its flushes.
 */
final class FlushCountingManagerRegistry implements ManagerRegistry
{
    public static int $flushes = 0;

    public function getDefaultManagerName(): string
    {
        return 'default';
    }

    public function getManager(?string $name = null): ObjectManager
    {
        return $this->manager();
    }

    public function getManagers(): array
    {
        return ['default' => $this->manager()];
    }

    public function resetManager(?string $name = null): ObjectManager
    {
        return $this->manager();
    }

    public function getManagerNames(): array
    {
        return ['default' => 'default'];
    }

    public function getRepository(string $persistentObject, ?string $persistentManagerName = null): never
    {
        throw new \LogicException('Not used.');
    }

    public function getManagerForClass(string $class): ?ObjectManager
    {
        return PictureStaffUser::class === $class ? $this->manager() : null;
    }

    public function getDefaultConnectionName(): string
    {
        return 'default';
    }

    public function getConnection(?string $name = null): never
    {
        throw new \LogicException('Not used.');
    }

    public function getConnections(): array
    {
        return [];
    }

    public function getConnectionNames(): array
    {
        return [];
    }

    private function manager(): ObjectManager
    {
        return new class implements ObjectManager {
            public function find(string $className, mixed $id): ?object
            {
                return null;
            }

            public function persist(object $object): void
            {
            }

            public function remove(object $object): void
            {
            }

            public function clear(): void
            {
            }

            public function detach(object $object): void
            {
            }

            public function refresh(object $object): void
            {
            }

            public function flush(): void
            {
                ++FlushCountingManagerRegistry::$flushes;
            }

            public function getRepository(string $className): never
            {
                throw new \LogicException('Not used.');
            }

            public function getClassMetadata(string $className): never
            {
                throw new \LogicException('Not used.');
            }

            public function getMetadataFactory(): never
            {
                throw new \LogicException('Not used.');
            }

            public function initializeObject(object $obj): void
            {
            }

            public function isUninitializedObject(mixed $value): bool
            {
                return false;
            }

            public function contains(object $object): bool
            {
                return false;
            }
        };
    }
}
