<?php

declare(strict_types=1);

namespace Semitexa\Auth\Domain\Model;

/** One sign-in on its way through a provider: what only the browser it was begun in can finish. */
final readonly class ExternalSignInAttempt
{
    public function __construct(
        public string $provider,
        /** Comes back in the address, and has to be the one this browser was sent off with. */
        #[\SensitiveParameter] public string $state,
        /** For OpenID Connect: comes back inside the ID token, so a token of another sign-in is none of this one. */
        #[\SensitiveParameter] public string $nonce,
        /** PKCE: who shows it is who began. Given to the provider with the code, never to the browser. */
        #[\SensitiveParameter] public string $verifier,
        /** Where the provider sends the browser back to, as it is registered there. */
        public string $redirectUri,
        public int $startedAt,
    ) {}

    /** What the provider is told of the secret beforehand (`code_challenge`, method S256). */
    public function challenge(): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $this->verifier, true)), '+/', '-_'), '=');
    }
}
