<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Tests\Bin;

use Enabel\OidcBundle\Test\SelfSignedCertificate;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Runs bin/enabel-oidc-certificate against stubs of az, upsun, symfony and
 * the application's console (tests/Bin/stubs), which record their arguments.
 *
 * The real CLIs must never be reached: they would change a production App
 * Registration or environment. PATH holds the stubs and a private directory
 * of links to a fixed list of tools, nothing else: /usr/bin, where az lives,
 * is not on it. setUp() checks that az, upsun and symfony resolve to the stubs.
 */
final class CertificateScriptTest extends TestCase
{
    private const string SCRIPT = __DIR__.'/../../bin/enabel-oidc-certificate';
    private const string STUBS = __DIR__.'/stubs';
    private const string TENANT = '11111111-2222-3333-4444-555555555555';
    private const string CLIENT_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

    /** What the script runs besides the stubs. Never az, upsun, symfony or curl. */
    private const array TOOLS = [
        'awk', 'basename', 'bash', 'cat', 'chmod', 'cp', 'cut', 'date', 'dirname', 'env', 'grep',
        'head', 'jq', 'mktemp', 'openssl', 'rm', 'sed', 'sleep', 'tr', 'uname',
    ];

    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir().'/enabel-oidc-certificate-'.bin2hex(random_bytes(6));
        foreach (['work', 'tools', 'state', 'tmp'] as $directory) {
            mkdir($this->root.'/'.$directory, 0o700, true);
        }
        file_put_contents($this->root.'/work/composer.json', '{}');
        touch($this->root.'/log');

        foreach (self::TOOLS as $tool) {
            $path = $this->findTool($tool);
            symlink($path, $this->root.'/tools/'.$tool);
        }

        // The safety net of every test: the CLIs that reach Azure and Upsun are the stubs.
        $resolved = $this->execute([$this->root.'/tools/bash', '-c', 'command -v az upsun symfony app-console curl || true']);
        self::assertSame(
            [realpath(self::STUBS).'/az', realpath(self::STUBS).'/upsun', realpath(self::STUBS).'/symfony', realpath(self::STUBS).'/app-console'],
            explode("\n", trim($resolved['stdout'])),
            'az, upsun and symfony must resolve to the stubs, and curl must not be found.',
        );
    }

    protected function tearDown(): void
    {
        $this->remove($this->root);
    }

    public function testTheApplicationNameIsRequired(): void
    {
        $result = $this->runScript([]);

        self::assertNotSame(0, $result['exit']);
        self::assertStringContainsString('--app', $result['stderr']);
        self::assertSame('', $this->log(), 'Nothing is called without an application name.');
    }

    public function testAnUnknownOptionIsRefused(): void
    {
        $result = $this->runScript(['--app', 'demo', '--nope']);

        self::assertNotSame(0, $result['exit']);
        self::assertStringContainsString('--nope', $result['stderr']);
        self::assertSame('', $this->log());
    }

    public function testTheHelpListsEveryOption(): void
    {
        $result = $this->runScript(['--help']);

        self::assertSame(0, $result['exit']);
        foreach (['--app', '--project', '--environment', '--local', '--prune', '--before-merge', '--console', '--dry-run', '--help', 'ENABEL_OIDC_CHECK_INTERVAL', 'ENABEL_OIDC_CHECK_TIMEOUT', 'CERT_DAYS'] as $option) {
            self::assertStringContainsString($option, $result['stdout']);
        }
        self::assertSame('', $this->log());
    }

    public function testTheProjectIsPassedToEveryUpsunCall(): void
    {
        $result = $this->runScript(['--app', 'demo', '--project', 'abc123', '--environment', 'pr-12']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        $upsunCalls = $this->calls('upsun');
        self::assertNotEmpty(array_filter($upsunCalls, static fn (string $call): bool => str_starts_with($call, 'upsun ssh ')));
        self::assertNotEmpty(array_filter($upsunCalls, static fn (string $call): bool => str_starts_with($call, 'upsun variable:create ')));
        foreach ($upsunCalls as $call) {
            self::assertStringContainsString(' -p abc123 ', $call.' ');
            self::assertStringContainsString(' -e pr-12 ', $call.' ');
        }
    }

    public function testWithoutAProjectUpsunFindsItFromTheRepository(): void
    {
        $result = $this->runScript(['--app', 'demo']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        foreach ($this->calls('upsun') as $call) {
            self::assertStringNotContainsString(' -p ', $call);
            self::assertStringContainsString(' -e main ', $call.' ');
        }
    }

    public function testTheCertificateIsIssuedAndRegisteredUnderTheApplicationName(): void
    {
        $result = $this->runScript(['--app', 'demo']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertCount(1, $reset = $this->calls('az ad app credential reset'));
        self::assertStringContainsString('--id '.self::CLIENT_ID.' ', $reset[0]);
        self::assertStringContainsString('--append --display-name demo '.date('Y-m-d').' ', $reset[0]);

        $stored = openssl_x509_parse(str_replace('\n', "\n", $this->stored()));
        self::assertIsArray($stored);
        self::assertSame('demo', $stored['subject']['CN']);
        self::assertStringContainsString('-----BEGIN PRIVATE KEY-----', str_replace('\n', "\n", $this->stored()), 'The key follows the certificate.');
    }

    public function testTheNewCertificateIsCheckedLocallyBeforeItIsStored(): void
    {
        $result = $this->runScript(['--app', 'demo']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        $thumbprint = $this->storedThumbprint();
        $log = $this->log();
        $check = strpos($log, \sprintf('app-console enabel:oidc:check-credential | certificate=%s provider=https://login.microsoftonline.com/%s/v2.0 client=%s', $thumbprint, self::TENANT, self::CLIENT_ID));
        self::assertNotFalse($check, 'The console checks the new certificate with the three variables it was given.');
        self::assertLessThan(strpos($log, 'upsun variable:create'), $check, 'Checked before it is stored.');
        self::assertStringContainsString('symfony console enabel:oidc:check-credential', $log, 'symfony console is the default console.');
    }

    public function testNothingIsStoredWhenTheLocalCheckFails(): void
    {
        $result = $this->runScript(['--app', 'demo'], ['STUB_LOCAL_CHECK' => 'error']);

        self::assertNotSame(0, $result['exit']);
        self::assertSame([], $this->calls('upsun variable:update'));
        self::assertSame([], $this->calls('upsun variable:create'));
        self::assertSame([], $this->calls('upsun ssh'));
        self::assertStringContainsString('invalid_client (700027)', $result['stderr'], 'The last answer of the check is shown.');
        self::assertStringContainsString('Nothing else was touched', $result['stderr']);
    }

    public function testAnOkFromAConsoleThatDoesNotUseTheNewCertificateStoresNothing(): void
    {
        // A console in a container the variables are not passed into checks the credential it already has.
        $result = $this->runScript(['--app', 'demo'], ['STUB_CONSOLE_IGNORES_CERTIFICATE' => 'yes', 'ENABEL_OIDC_CHECK_TIMEOUT' => '30']);

        self::assertNotSame(0, $result['exit']);
        self::assertSame([], $this->calls('upsun variable:update'));
        self::assertSame([], $this->calls('upsun variable:create'));
        self::assertCount(1, $this->calls('app-console enabel:oidc:check-credential |'), 'Waiting would not change it: no retry.');
        self::assertStringContainsString('without using the new certificate', $result['stderr']);
        self::assertStringContainsString('docker compose exec -e OIDC_CLIENT_CERTIFICATE', $result['stderr']);
    }

    public function testAnOkWithAFailingExitCodeStoresNothing(): void
    {
        $result = $this->runScript(['--app', 'demo'], ['STUB_LOCAL_CHECK' => 'ok-exit-1']);

        self::assertNotSame(0, $result['exit']);
        self::assertSame([], $this->calls('upsun variable:update'));
        self::assertSame([], $this->calls('upsun variable:create'));
    }

    public function testASuccessfulExitWithoutAnOkStoresNothing(): void
    {
        $result = $this->runScript(['--app', 'demo'], ['STUB_LOCAL_CHECK' => 'exit-0-no-ok']);

        self::assertNotSame(0, $result['exit']);
        self::assertSame([], $this->calls('upsun variable:update'));
        self::assertSame([], $this->calls('upsun variable:create'));
    }

    public function testTheLocalCheckIsRetriedWhileEntraPropagatesTheKey(): void
    {
        $result = $this->runScript(['--app', 'demo'], ['STUB_LOCAL_CHECK' => '2', 'ENABEL_OIDC_CHECK_TIMEOUT' => '30']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertCount(3, $this->calls('app-console enabel:oidc:check-credential |'));
        self::assertCount(1, $this->calls('upsun variable:create'));
    }

    public function testTheConsoleOptionSaysHowToRunTheApplicationConsole(): void
    {
        $result = $this->runScript(['--app', 'demo', '--console', 'app-console']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertSame([], $this->calls('symfony'));
        self::assertCount(1, $this->calls('app-console enabel:oidc:check-credential |'));
    }

    public function testTheCertificateNeverReachesTheOutput(): void
    {
        $result = $this->runScript(['--app', 'demo', '--project', 'abc123']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertCount(1, $this->calls('upsun variable:create'));
        foreach (['PRIVATE KEY', 'BEGIN CERTIFICATE', 'MII'] as $secret) {
            self::assertStringNotContainsString($secret, $result['stdout'].$result['stderr']);
        }
        self::assertStringContainsString('Rotation done', $result['stderr']);
    }

    public function testAnExistingVariableIsUpdated(): void
    {
        file_put_contents($this->root.'/state/upsun-certificate', SelfSignedCertificate::create()->bundle());

        $result = $this->runScript(['--app', 'demo']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertSame([], $this->calls('upsun variable:create'));
        self::assertCount(1, $update = $this->calls('upsun variable:update'));
        self::assertStringContainsString('env:OIDC_CLIENT_CERTIFICATE --level environment -e main --value=<value> --inheritable false --sensitive true --visible-build false --yes --wait', $update[0]);
    }

    public function testAFailingRemoteCheckExitsNonZero(): void
    {
        $result = $this->runScript(['--app', 'demo'], ['STUB_REMOTE_CHECK' => 'error']);

        self::assertNotSame(0, $result['exit']);
        self::assertCount(1, $this->calls('upsun variable:create'));
        self::assertStringContainsString('Do NOT run --prune', $result['stderr']);
    }

    public function testBeforeMergeSkipsTheRemoteCheckAndSaysWhatToRunAfterTheDeploy(): void
    {
        $result = $this->runScript(['--app', 'demo', '--project', 'abc123', '--before-merge'], ['STUB_REMOTE_CHECK' => 'error']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertCount(1, $this->calls('upsun variable:create'));
        self::assertSame([], $this->calls('upsun ssh'));
        self::assertStringContainsString('after the deploy', $result['stderr']);
        self::assertStringContainsString("upsun ssh -p abc123 -e main 'php bin/console enabel:oidc:check-credential'", $result['stderr']);
        self::assertStringContainsString($this->storedThumbprint(), $result['stderr']);
    }

    public function testADryRunTouchesNothing(): void
    {
        $result = $this->runScript(['--app', 'demo', '--dry-run']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertSame([], $this->calls('az ad app credential'));
        self::assertSame([], $this->calls('upsun variable:create'));
        self::assertSame([], $this->calls('app-console'));
        self::assertStringContainsString('Dry run', $result['stderr']);
    }

    public function testPruneRemovesOnlyTheFormerCertificatesOfTheEnvironment(): void
    {
        $current = SelfSignedCertificate::create();
        file_put_contents($this->root.'/state/upsun-certificate', $current->bundle());
        $certificates = json_encode([
            ['keyId' => 'key-current', 'thumbprint' => $current->sha1Thumbprint(), 'end' => '2027-12-18', 'name' => 'demo 2026-12-18'],
            ['keyId' => 'key-former', 'thumbprint' => 'FORMER', 'end' => '2027-01-01', 'name' => 'demo 2026-01-01'],
            ['keyId' => 'key-laptop', 'thumbprint' => 'LAPTOP', 'end' => '2027-06-01', 'name' => 'demo local laptop 2026-06-01'],
            ['keyId' => 'key-other', 'thumbprint' => 'OTHER', 'end' => '2027-03-01', 'name' => 'other local laptop 2026-03-01'],
        ], \JSON_THROW_ON_ERROR);

        $result = $this->runScript(['--app', 'demo', '--prune'], ['STUB_CERTIFICATES' => $certificates], "y\n");

        self::assertSame(0, $result['exit'], $result['stderr']);
        $deleted = $this->calls('az ad app credential delete');
        self::assertCount(2, $deleted);
        self::assertStringContainsString('--key-id key-former ', $deleted[0]);
        self::assertStringContainsString('--key-id key-other ', $deleted[1], 'Only the machines of this application are spared.');
        self::assertStringContainsString('LAPTOP demo local laptop', $result['stderr']);
        self::assertStringContainsString('FORMER "demo 2026-01-01"', $result['stderr'], 'Each removal shows its name.');
    }

    public function testPruneRefusesWhenTheCertificateInUseIsNotNamedAfterTheApplication(): void
    {
        $current = SelfSignedCertificate::create();
        file_put_contents($this->root.'/state/upsun-certificate', $current->bundle());
        $certificates = json_encode([
            ['keyId' => 'key-current', 'thumbprint' => $current->sha1Thumbprint(), 'end' => '2027-12-18', 'name' => 'eagle 2026-12-18'],
            ['keyId' => 'key-laptop', 'thumbprint' => 'LAPTOP', 'end' => '2027-06-01', 'name' => 'eagle local laptop 2026-06-01'],
        ], \JSON_THROW_ON_ERROR);

        // A wrong case in --app would make every developer's certificate look like a production one.
        $result = $this->runScript(['--app', 'EAgle', '--prune'], ['STUB_CERTIFICATES' => $certificates], "y\n");

        self::assertNotSame(0, $result['exit']);
        self::assertSame([], $this->calls('az ad app credential delete'));
        self::assertStringContainsString('"EAgle <date>"', $result['stderr']);
        self::assertStringContainsString('"EAgle local "', $result['stderr']);
        self::assertStringContainsString('Nothing removed', $result['stderr']);
    }

    /**
     * The only things between a mistake and a deletion on a production App Registration.
     */
    #[TestWith(["n\n"])]
    #[TestWith(["\n"])]
    #[TestWith(["yes please\n"])]
    #[TestWith([''])]
    public function testPruneRemovesNothingUnlessTheAnswerIsY(string $answer): void
    {
        $result = $this->runScript(['--app', 'demo', '--prune'], ['STUB_CERTIFICATES' => $this->certificatesWithAFormerOne()], $answer);

        self::assertNotSame(0, $result['exit']);
        self::assertSame([], $this->calls('az ad app credential delete'));
        self::assertStringContainsString('Nothing removed', $result['stderr']);
    }

    public function testPruneRemovesNothingWhenTheEnvironmentDoesNotPassTheCheck(): void
    {
        $result = $this->runScript(['--app', 'demo', '--prune'], ['STUB_CERTIFICATES' => $this->certificatesWithAFormerOne(), 'STUB_REMOTE_CHECK' => 'error'], "y\n");

        self::assertNotSame(0, $result['exit']);
        self::assertSame([], $this->calls('az ad app credential delete'));
        self::assertSame([], $this->calls('az ad app show'), 'The App Registration is not even listed.');
        self::assertStringContainsString('does not accept the credential', $result['stderr']);
        self::assertStringContainsString('Nothing removed', $result['stderr']);
    }

    public function testPruneStopsWhenTheCertificateInUseIsNotOnTheAppRegistration(): void
    {
        file_put_contents($this->root.'/state/upsun-certificate', SelfSignedCertificate::create()->bundle());
        $certificates = json_encode([
            ['keyId' => 'key-former', 'thumbprint' => 'FORMER', 'end' => '2027-01-01', 'name' => 'demo 2026-01-01'],
        ], \JSON_THROW_ON_ERROR);

        $result = $this->runScript(['--app', 'demo', '--prune'], ['STUB_CERTIFICATES' => $certificates], "y\n");

        self::assertNotSame(0, $result['exit']);
        self::assertSame([], $this->calls('az ad app credential delete'));
        self::assertStringContainsString('is not on the App Registration', $result['stderr']);
        self::assertStringContainsString('Nothing removed', $result['stderr']);
    }

    /**
     * The private key is written to a temporary directory while the script
     * runs: nothing of it stays there, whichever way the run ends.
     *
     * @param array<string, string> $environment
     */
    #[TestWith([[], 0])]
    #[TestWith([['STUB_LOCAL_CHECK' => 'error'], 1])]
    #[TestWith([['STUB_REMOTE_CHECK' => 'error'], 1])]
    public function testNothingStaysInTheTemporaryDirectory(array $environment, int $exit): void
    {
        $result = $this->runScript(['--app', 'demo'], $environment);

        self::assertSame(0 === $exit, 0 === $result['exit'], $result['stderr']);
        self::assertSame([], array_values(array_diff((array) scandir($this->root.'/tmp'), ['.', '..'])));
    }

    public function testLocalLeavesNothingInTheTemporaryDirectoryEither(): void
    {
        file_put_contents($this->root.'/work/.env.local', "OIDC_ENABLED=true\n");

        $result = $this->runScript(['--app', 'demo', '--local']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertSame([], array_values(array_diff((array) scandir($this->root.'/tmp'), ['.', '..'])));
    }

    public function testPruneAndBeforeMergeCannotBeCombined(): void
    {
        $result = $this->runScript(['--app', 'demo', '--prune', '--before-merge']);

        self::assertNotSame(0, $result['exit']);
        self::assertSame('', $this->log());
    }

    public function testLocalWritesTheCertificateToEnvLocalAndChecksIt(): void
    {
        $envLocal = $this->root.'/work/.env.local';
        file_put_contents($envLocal, "OIDC_ENABLED=true\nOIDC_CLIENT_CERTIFICATE=\nOTHER=kept\n");

        $result = $this->runScript(['--app', 'demo', '--local']);

        self::assertSame(0, $result['exit'], $result['stderr']);
        self::assertSame([], $this->calls('upsun'));
        self::assertCount(1, $reset = $this->calls('az ad app credential reset'));
        self::assertMatchesRegularExpression('/--display-name demo local \S+ '.date('Y-m-d').' /', $reset[0]);
        $lines = file($envLocal, \FILE_IGNORE_NEW_LINES);
        self::assertIsArray($lines);
        self::assertSame(['OIDC_ENABLED=true', 'OTHER=kept'], \array_slice($lines, 0, 2));
        self::assertStringStartsWith('OIDC_CLIENT_CERTIFICATE="-----BEGIN CERTIFICATE-----', $lines[2]);
        self::assertSame(0o600, fileperms($envLocal) & 0o777);
        // Checked with the new certificate given to the console, then as the application reads it from .env.local.
        self::assertCount(2, $this->calls('app-console enabel:oidc:check-credential |'));
        foreach (['PRIVATE KEY', 'BEGIN CERTIFICATE'] as $secret) {
            self::assertStringNotContainsString($secret, $result['stdout'].$result['stderr']);
        }
    }

    public function testLocalAndBeforeMergeCannotBeCombined(): void
    {
        file_put_contents($this->root.'/work/.env.local', "OIDC_ENABLED=true\n");

        $result = $this->runScript(['--app', 'demo', '--local', '--before-merge']);

        self::assertNotSame(0, $result['exit']);
        self::assertSame('', $this->log());
    }

    /**
     * Runs the script with the stubs first on PATH.
     *
     * @param list<string>          $arguments
     * @param array<string, string> $environment
     *
     * @return array{exit: int, stdout: string, stderr: string}
     */
    private function runScript(array $arguments, array $environment = [], string $input = ''): array
    {
        return $this->execute([self::SCRIPT, ...$arguments], $environment, $input);
    }

    /**
     * @param non-empty-list<string> $command
     * @param array<string, string>  $environment
     *
     * @return array{exit: int, stdout: string, stderr: string}
     */
    private function execute(array $command, array $environment = [], string $input = ''): array
    {
        $process = proc_open(
            $command,
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $this->root.'/work',
            [
                'PATH' => realpath(self::STUBS).':'.$this->root.'/tools',
                'HOME' => $this->root.'/work',
                'TMPDIR' => $this->root.'/tmp',
                'LC_ALL' => 'C',
                'STUB_LOG' => $this->root.'/log',
                'STUB_STATE' => $this->root.'/state',
                'STUB_TENANT' => self::TENANT,
                'STUB_CLIENT_ID' => self::CLIENT_ID,
                'ENABEL_OIDC_CHECK_INTERVAL' => '0',
                'ENABEL_OIDC_CHECK_TIMEOUT' => '0',
                ...$environment,
            ],
        );
        self::assertIsResource($process);
        fwrite($pipes[0], $input);
        fclose($pipes[0]);
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return ['exit' => proc_close($process), 'stdout' => $stdout, 'stderr' => $stderr];
    }

    private function certificatesWithAFormerOne(): string
    {
        $current = SelfSignedCertificate::create();
        file_put_contents($this->root.'/state/upsun-certificate', $current->bundle());

        return json_encode([
            ['keyId' => 'key-current', 'thumbprint' => $current->sha1Thumbprint(), 'end' => '2027-12-18', 'name' => 'demo 2026-12-18'],
            ['keyId' => 'key-former', 'thumbprint' => 'FORMER', 'end' => '2027-01-01', 'name' => 'demo 2026-01-01'],
        ], \JSON_THROW_ON_ERROR);
    }

    private function log(): string
    {
        return (string) file_get_contents($this->root.'/log');
    }

    /**
     * @return list<string>
     */
    private function calls(string $prefix): array
    {
        return array_values(array_filter(
            explode("\n", $this->log()),
            static fn (string $line): bool => str_starts_with($line, $prefix.' ') || $line === $prefix,
        ));
    }

    private function stored(): string
    {
        $stored = file_get_contents($this->root.'/state/upsun-certificate');
        self::assertIsString($stored, 'A certificate was stored on Upsun.');

        return $stored;
    }

    private function storedThumbprint(): string
    {
        $fingerprint = openssl_x509_fingerprint(str_replace('\n', "\n", $this->stored()));
        self::assertIsString($fingerprint);

        return strtoupper($fingerprint);
    }

    private function findTool(string $tool): string
    {
        foreach (['/usr/bin', '/bin'] as $directory) {
            if (is_executable($directory.'/'.$tool)) {
                return $directory.'/'.$tool;
            }
        }
        self::fail(\sprintf('%s is needed to run the script.', $tool));
    }

    private function remove(string $path): void
    {
        if (!is_dir($path)) {
            return;
        }
        $entries = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($entries as $entry) {
            \assert($entry instanceof \SplFileInfo);
            $entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
        }
        rmdir($path);
    }
}
