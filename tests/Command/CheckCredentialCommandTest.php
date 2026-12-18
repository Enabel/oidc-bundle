<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Command;

use Enabel\OidcBundle\Test\FakeOidcProvider;
use Enabel\OidcBundle\Test\SelfSignedCertificate;
use Enabel\OidcBundle\Tests\EnvironmentOverrides;
use Enabel\OidcBundle\Tests\Kernel\TestKernel;
use PHPUnit\Framework\Attributes\After;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpKernel\KernelInterface;

/**
 * The command proves, without any user signing in, that the provider accepts
 * the credential the application is configured with: before production is
 * switched to OIDC, and after each rotation of the certificate.
 */
final class CheckCredentialCommandTest extends KernelTestCase
{
    use EnvironmentOverrides;

    protected function setUp(): void
    {
        parent::setUp();

        $this->setEnv('OIDC_PROVIDER_URI', FakeOidcProvider::ISSUER);
        $this->setEnv('OIDC_CLIENT_ID', FakeOidcProvider::CLIENT_ID);
        $this->setEnv('OIDC_CLIENT_SECRET', FakeOidcProvider::CLIENT_SECRET);
        $this->setEnv('OIDC_CLIENT_CERTIFICATE', '');
    }

    /**
     * @param array<string, mixed> $options
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        return new TestKernel(['login_route' => 'app_login', 'staff_domain' => 'enabel.be']);
    }

    public function testAnAcceptedCertificateIsReportedWithItsThumbprintAndExpiry(): void
    {
        $certificate = SelfSignedCertificate::create(days: 30);
        $this->setEnv('OIDC_CLIENT_CERTIFICATE', $certificate->bundle());
        FakeOidcProvider::trustCertificate($certificate);

        $tester = $this->execute();

        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
        $display = $tester->getDisplay();
        self::assertStringContainsString('private_key_jwt', $display);
        self::assertStringContainsString($certificate->sha1Thumbprint(), $display);
        self::assertStringContainsString(new \DateTimeImmutable('+30 days', new \DateTimeZone('UTC'))->format('Y-m-d'), $display);
        self::assertStringContainsString('The provider accepted the credential.', $display);
        // The shape bin/enabel-oidc-certificate relies on to accept a check: a relabelling here would
        // block every rotation.
        self::assertStringContainsString('[OK]', $display);
        self::assertMatchesRegularExpression('/Certificate thumbprint[[:space:]]+'.$certificate->sha1Thumbprint().'([[:space:]]|$)/', $display);

        $request = FakeOidcProvider::lastTokenRequest();
        self::assertSame('client_credentials', $request['grant_type']);
        self::assertSame(FakeOidcProvider::CLIENT_ID, $request['client_id']);
        self::assertSame('https://graph.microsoft.com/.default', $request['scope']);
        self::assertArrayNotHasKey('client_secret', $request);
    }

    public function testARefusedCredentialGivesTheErrorCodesAndNoDescription(): void
    {
        $this->setEnv('OIDC_CLIENT_CERTIFICATE', SelfSignedCertificate::create()->bundle());
        // The provider knows another certificate: ours was removed, or never uploaded.
        FakeOidcProvider::trustCertificate(SelfSignedCertificate::create());

        $tester = $this->execute();

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        $display = $tester->getDisplay();
        self::assertStringContainsString('The provider refused the credential: invalid_client (700027)', $display);
        self::assertStringNotContainsString('AADSTS', $display);
        self::assertStringNotContainsString('Trace ID', $display);
    }

    public function testASecretIsCheckedTheSameWay(): void
    {
        $tester = $this->execute();

        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
        self::assertStringContainsString('client_secret_post', $tester->getDisplay());
        self::assertSame(FakeOidcProvider::CLIENT_SECRET, FakeOidcProvider::lastTokenRequest()['client_secret']);
    }

    public function testTheAccessTokenNeverReachesTheOutput(): void
    {
        $tester = $this->execute(verbosity: OutputInterface::VERBOSITY_DEBUG);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringNotContainsString(FakeOidcProvider::CLIENT_CREDENTIALS_TOKEN, $tester->getDisplay());
        self::assertStringNotContainsString(FakeOidcProvider::CLIENT_SECRET, $tester->getDisplay());
    }

    public function testThumbprintOptionPrintsOnlyTheThumbprint(): void
    {
        $certificate = SelfSignedCertificate::create();
        $this->setEnv('OIDC_CLIENT_CERTIFICATE', $certificate->bundle());

        $tester = $this->execute(['--thumbprint' => true]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame($certificate->sha1Thumbprint(), trim($tester->getDisplay()));
        self::assertSame(0, FakeOidcProvider::requestCount(), 'The provider is not called.');
    }

    /**
     * What the rotation script relies on to tell that an environment still
     * authenticates with a secret.
     */
    public function testThumbprintOptionFailsWithoutACertificate(): void
    {
        $tester = $this->execute(['--thumbprint' => true]);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertSame(0, FakeOidcProvider::requestCount());
    }

    public function testNothingConfiguredFailsWithAMessage(): void
    {
        foreach (['OIDC_PROVIDER_URI', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET'] as $name) {
            $this->setEnv($name, '');
        }

        $tester = $this->execute();

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('OIDC_PROVIDER_URI', $tester->getDisplay());
        self::assertSame(0, FakeOidcProvider::requestCount());
    }

    public function testAMissingCredentialFailsWithAMessageAndNoTokenRequest(): void
    {
        $this->setEnv('OIDC_CLIENT_SECRET', '');

        $tester = $this->execute();

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('OIDC_CLIENT_CERTIFICATE', $tester->getDisplay());
        self::assertSame([], FakeOidcProvider::lastTokenRequest());
    }

    #[After]
    protected function resetProvider(): void
    {
        FakeOidcProvider::reset();
    }

    /**
     * @param array<string, mixed> $input
     */
    private function execute(array $input = [], int $verbosity = OutputInterface::VERBOSITY_NORMAL): CommandTester
    {
        $tester = new CommandTester(new Application(self::bootKernel())->find('enabel:oidc:check-credential'));
        $tester->execute($input, ['verbosity' => $verbosity]);

        return $tester;
    }
}
