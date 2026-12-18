<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\Security;

use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authentication\AuthenticationFailureHandlerInterface;
use Symfony\Component\Security\Http\SecurityRequestAttributes;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpClientException;
use Symfony\Contracts\HttpClient\Exception\HttpExceptionInterface;
use Symfony\Contracts\Translation\TranslatorInterface;

/**
 * A refused OpenID Connect sign-in (forged or replayed callback, invalid ID
 * token, account outside the staff domain, deactivated account) goes back to
 * the login page: with a translated flash message ("flash" display), or through
 * the session where the login page reads the last refusal ("session" display).
 *
 * The reason is logged, never shown: the user only gets the message key of the
 * exception, which is generic unless the application chose the wording.
 *
 * What the provider says is logged by error name and code only, never by its
 * description, which may name the user.
 */
final readonly class OidcLoginFailureHandler implements AuthenticationFailureHandlerInterface
{
    /**
     * @param string $display "flash" or "session"
     */
    public function __construct(
        private UrlGeneratorInterface $urlGenerator,
        private LoggerInterface $logger,
        private ?TranslatorInterface $translator,
        private string $loginRoute,
        private string $display,
    ) {
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        // A credential of ours that cannot be used is not a refusal like the
        // others: nobody can sign in until it is fixed.
        $this->logger->log(
            $exception instanceof OidcCredentialException ? LogLevel::ERROR : LogLevel::WARNING,
            'OIDC sign-in refused.',
            $this->context($request, $exception),
        );

        if ('session' === $this->display) {
            // Where the login page reads the last refusal (AuthenticationUtils).
            // Only what the page shows is kept: the message of the exception may
            // quote the provider, and an account status exception carries the user.
            if ($request->hasSession()) {
                $request->getSession()->set(
                    SecurityRequestAttributes::AUTHENTICATION_ERROR,
                    new CustomUserMessageAuthenticationException($exception->getMessageKey(), $exception->getMessageData()),
                );
            }
        } elseif ($request->hasSession() && ($session = $request->getSession()) instanceof FlashBagAwareSessionInterface) {
            $session->getFlashBag()->add(
                'danger',
                $this->translator?->trans($exception->getMessageKey(), $exception->getMessageData(), 'security') ?? $exception->getMessageKey(),
            );
        }

        return new RedirectResponse($this->urlGenerator->generate($this->loginRoute));
    }

    /**
     * @return array{reason: string, status?: int, error?: string, codes?: list<int>}
     */
    private function context(Request $request, AuthenticationException $exception): array
    {
        // The provider answers in the query string, or in the body with "form_post".
        $parameters = $request->isMethod('POST') ? $request->request : $request->query;
        $error = $parameters->getString('error');
        $description = $parameters->getString('error_description');

        // The authenticator only reports a provider error once the state has
        // been recognised: before that, the parameters are a stranger's.
        if ('' !== $error && str_starts_with($exception->getMessage(), 'OIDC provider returned an error')) {
            $providerError = OidcProviderError::fromCallback($error, $description);

            return ['reason' => 'The provider returned an error.', 'error' => $providerError->error, 'codes' => $providerError->codes];
        }

        // Discovery and the signing keys are fetched over HTTP too: only a
        // refusal of the token endpoint says something about our credential.
        $previous = $exception->getPrevious();
        if ($previous instanceof HttpExceptionInterface && str_starts_with($exception->getMessage(), 'The OIDC token endpoint request failed')) {
            $response = $previous->getResponse();
            // The authenticator gave up on that response at its status: its body
            // may not have been read yet, and reading it can fail in turn.
            try {
                $body = $response->getContent(false);
            } catch (HttpClientException) {
                $body = '';
            }
            $providerError = OidcProviderError::fromTokenResponse($body);

            return [
                'reason' => 'The token endpoint refused the request.',
                'status' => $response->getStatusCode(),
                'error' => $providerError->error,
                'codes' => $providerError->codes,
            ];
        }

        // Written by the application or by Symfony, never by the caller: the
        // parameters of a callback whose state is unknown are not looked at.
        return ['reason' => $exception->getMessage()];
    }
}
