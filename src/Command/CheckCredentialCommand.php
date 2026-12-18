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

namespace Enabel\OidcBundle\Command;

use Enabel\OidcBundle\Security\OidcClientAuthentication;
use Enabel\OidcBundle\Security\OidcCredentialException;
use Enabel\OidcBundle\Security\OidcProviderError;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Attribute\Option;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpClientException;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Asks the OIDC provider for a token of its own (client_credentials grant),
 * authenticated exactly as a sign-in is: it proves that the provider accepts
 * the configured secret or certificate without any user going through OIDC.
 *
 * Run it on production before switching the sign-in to OIDC, and at the end
 * of each rotation of the certificate. Neither the token nor the provider's
 * error description is ever printed.
 */
#[AsCommand(
    name: 'enabel:oidc:check-credential',
    description: 'Check that the OIDC provider accepts the configured client credential',
)]
final readonly class CheckCredentialCommand
{
    /** Any application of the tenant may ask Entra for a token of this audience. */
    private const string SCOPE = 'https://graph.microsoft.com/.default';

    public function __construct(
        private OidcClientAuthentication $authentication,
        private HttpClientInterface $httpClient,
        private string $providerUri,
        private string $clientId,
    ) {
    }

    public function __invoke(
        SymfonyStyle $io,
        #[Option(description: 'Only print the SHA-1 thumbprint of the configured certificate, without calling the provider')]
        bool $thumbprint = false,
    ): int {
        try {
            return $thumbprint ? $this->printThumbprint($io) : $this->check($io);
        } catch (OidcCredentialException $e) {
            // A credential that is missing or cannot be read: the message names the variable.
            $io->error($e->getMessage());

            return Command::FAILURE;
        }
    }

    private function printThumbprint(SymfonyStyle $io): int
    {
        $thumbprint = $this->authentication->certificateThumbprint();
        if (null === $thumbprint) {
            $io->getErrorStyle()->error('No certificate is configured (OIDC_CLIENT_CERTIFICATE is empty).');

            return Command::FAILURE;
        }

        $io->writeln($thumbprint);

        return Command::SUCCESS;
    }

    private function check(SymfonyStyle $io): int
    {
        if ('' === $this->providerUri || '' === $this->clientId) {
            $io->error('OIDC_PROVIDER_URI and OIDC_CLIENT_ID must be set.');

            return Command::FAILURE;
        }

        $io->definitionList(
            ['Provider' => $this->providerUri],
            ['Method' => $this->authentication->getMethod()],
            ['Certificate thumbprint' => $this->authentication->certificateThumbprint() ?? 'none'],
            ['Certificate expires on' => $this->authentication->certificateExpiry()?->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i \U\T\C') ?? 'none'],
        );

        try {
            $discovery = $this->httpClient->request('GET', rtrim($this->providerUri, '/').'/.well-known/openid-configuration')->toArray();
            $tokenEndpoint = $discovery['token_endpoint'] ?? null;
            if (!\is_string($tokenEndpoint) || '' === $tokenEndpoint) {
                $io->error('The discovery document of the provider names no token endpoint.');

                return Command::FAILURE;
            }

            $response = $this->httpClient->request('POST', $tokenEndpoint, $this->authentication->authenticate($this->clientId, $tokenEndpoint, [
                'body' => ['client_id' => $this->clientId, 'grant_type' => 'client_credentials', 'scope' => self::SCOPE],
                'max_redirects' => 0,
            ]));
            $status = $response->getStatusCode();
            $content = $response->getContent(false);
        } catch (HttpClientException $e) {
            $io->error(\sprintf('The provider could not be reached (%s).', $e::class));

            return Command::FAILURE;
        }

        $answer = json_decode($content, true);
        if (200 === $status && \is_array($answer) && \is_string($answer['access_token'] ?? null) && '' !== $answer['access_token']) {
            $io->success('The provider accepted the credential.');

            return Command::SUCCESS;
        }

        $error = OidcProviderError::fromTokenResponse($content);
        $io->error(\sprintf(
            'The provider refused the credential: %s (%s)',
            '' !== $error->error ? $error->error : 'HTTP '.$status,
            [] !== $error->codes ? implode(', ', $error->codes) : 'no error code',
        ));

        return Command::FAILURE;
    }
}
