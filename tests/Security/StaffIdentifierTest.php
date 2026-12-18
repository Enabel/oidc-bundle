<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Security;

use Enabel\OidcBundle\Security\StaffIdentifier;
use Enabel\OidcBundle\Tests\Kernel\TestKernel;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\FrameworkBundle\Test\TestContainer;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Contracts\Translation\TranslatorInterface;

final class StaffIdentifierTest extends TestCase
{
    /**
     * @return iterable<string, array{string}>
     */
    public static function refused(): iterable
    {
        yield 'other domain' => ['someone@partner.org'];
        yield 'domain as a prefix' => ['someone@enabel.be.evil.org'];
        yield 'no local part' => ['@enabel.be'];
        yield 'two at signs' => ['a@b@enabel.be'];
        yield 'space' => ['a b@enabel.be'];
        yield 'zero width space' => ["a\u{200B}b@enabel.be"];
        yield 'no-break space' => ["a\u{00A0}@enabel.be"];
        yield 'domain with a longer name' => ['x@notenabel.be'];
        yield 'subdomain' => ['x@sub.enabel.be'];
        yield 'trailing dot' => ['x@enabel.be.'];
        yield 'cyrillic palochka' => ["x@enabe\u{04CF}.be"];
        yield 'trailing newline' => ["x@enabel.be\n"];
    }

    #[DataProvider('refused')]
    public function testAnIdentifierOutsideTheStaffIsRefused(string $identifier): void
    {
        try {
            new StaffIdentifier('enabel.be')->assertStaff($identifier);
            self::fail('The identifier should have been refused.');
        } catch (CustomUserMessageAuthenticationException $e) {
            self::assertSame('enabel_oidc.not_staff', $e->getMessageKey());
            self::assertSame(['domain' => 'enabel.be'], $e->getMessageData());
        }
    }

    public function testAStaffAddressPassesWhateverItsCase(): void
    {
        new StaffIdentifier('enabel.be')->assertStaff('First.Last@Enabel.BE');
        new StaffIdentifier('Enabel.BE')->assertStaff('first.last@enabel.be');

        $this->addToAssertionCount(1);
    }

    public function testNobodyPassesWhenTheDomainIsEmpty(): void
    {
        $this->expectException(CustomUserMessageAuthenticationException::class);

        new StaffIdentifier('')->assertStaff('someone@enabel.be');
    }

    public function testALookAlikeOfAKnownAddressIsRefused(): void
    {
        $staff = new StaffIdentifier('enabel.be');

        $staff->assertStaff('JOSE@enabel.be', 'jose@enabel.be');

        $this->expectException(CustomUserMessageAuthenticationException::class);

        $staff->assertStaff("jose\u{0301}@enabel.be", 'jose@enabel.be');
    }

    public function testTheComparisonIgnoresCaseAndCompositionOnly(): void
    {
        self::assertTrue(StaffIdentifier::isSameAddress("jos\u{00E9}@enabel.be", "JOSE\u{0301}@enabel.be"));
        self::assertFalse(StaffIdentifier::isSameAddress('jose@enabel.be', "jose\u{0301}@enabel.be"));
    }

    public function testTheMessageIsTranslated(): void
    {
        $kernel = new TestKernel(['login_route' => 'app_login', 'staff_domain' => 'enabel.be']);
        $kernel->boot();

        try {
            $container = $kernel->getContainer()->get('test.service_container');
            self::assertInstanceOf(TestContainer::class, $container);
            $translator = $container->get(TranslatorInterface::class);
            self::assertInstanceOf(TranslatorInterface::class, $translator);

            self::assertSame(
                'Seuls les comptes @enabel.be peuvent se connecter.',
                $translator->trans('enabel_oidc.not_staff', ['domain' => 'enabel.be'], 'security', 'fr'),
            );
            self::assertSame(
                'Alleen @enabel.be-accounts kunnen zich aanmelden.',
                $translator->trans('enabel_oidc.not_staff', ['domain' => 'enabel.be'], 'security', 'nl'),
            );
            self::assertSame(
                'Only @enabel.be accounts can sign in.',
                $translator->trans('enabel_oidc.not_staff', ['domain' => 'enabel.be'], 'security', 'en'),
            );
        } finally {
            $kernel->shutdown();
        }
    }
}
