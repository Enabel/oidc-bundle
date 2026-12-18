<?php

/*
 * This file is part of the Enabel OIDC package.
 * Copyright (c) Enabel <https://enabel.be/>
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Enabel\OidcBundle\EventListener;

use Doctrine\Persistence\ManagerRegistry;
use Enabel\OidcBundle\User\ProfilePictureAwareInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Http\Authenticator\OidcLoginAuthenticator;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpClientException;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * After an OIDC sign-in against Entra, reads the user's photo on Microsoft
 * Graph with the access token just received, when the user keeps one. A
 * sign-in never fails because of the photo: no photo, Graph down or slow, the
 * picture already known is kept.
 *
 * Doctrine is optional: without it (no `doctrine` service) the photo is still
 * set on the user, but nothing is flushed, saving it is up to the application.
 *
 * Then, for every OIDC sign-in, the provider's tokens are dropped from the
 * security token: Symfony keeps them there, hence in the session, and the
 * application has no further use for them. The ID token stays; signing out at
 * the provider would need it.
 */
final readonly class SyncProfilePictureListener
{
    private const string GRAPH_PHOTO_URL = 'https://graph.microsoft.com/v1.0/me/photo/$value';

    /** Only an access token issued by Entra is one for Microsoft Graph. */
    private const string ENTRA_PREFIX = 'https://login.microsoftonline.com/';

    public function __construct(
        private HttpClientInterface $httpClient,
        private ?ManagerRegistry $doctrine,
        private string $providerUri,
    ) {
    }

    public function __invoke(LoginSuccessEvent $event): void
    {
        if (!$event->getAuthenticator() instanceof OidcLoginAuthenticator) {
            return;
        }

        $token = $event->getAuthenticatedToken();
        $user = $event->getUser();

        try {
            if ($user instanceof ProfilePictureAwareInterface && str_starts_with($this->providerUri, self::ENTRA_PREFIX)) {
                $this->syncProfilePicture($user, $token);
            }
        } finally {
            $token->setAttribute('oauth2_access_token', null);
            $token->setAttribute('oauth2_refresh_token', null);
        }
    }

    private function syncProfilePicture(ProfilePictureAwareInterface $user, TokenInterface $token): void
    {
        $accessToken = $token->hasAttribute('oauth2_access_token') ? $token->getAttribute('oauth2_access_token') : null;
        if (!\is_string($accessToken) || '' === $accessToken) {
            return;
        }

        try {
            $response = $this->httpClient->request('GET', self::GRAPH_PHOTO_URL, [
                'auth_bearer' => $accessToken,
                // timeout bounds the silences only; max_duration the whole request.
                'timeout' => 5,
                'max_duration' => 5,
            ]);

            if (200 !== $response->getStatusCode()) {
                return;
            }

            $bytes = $response->getContent(false);
        } catch (HttpClientException) {
            return;
        }

        if ('' === $bytes) {
            return;
        }

        $user->setProfilePicture($bytes);
        $this->doctrine?->getManagerForClass($user::class)?->flush();
    }
}
