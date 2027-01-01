<?php

declare(strict_types=1);

namespace Semitexa\Auth\Domain\Contract;

use Semitexa\Auth\Domain\Exception\ExternalSignInException;
use Semitexa\Auth\Domain\Model\ExternalIdentity;
use Semitexa\Auth\Domain\Model\ExternalSignInAttempt;
use Semitexa\Core\Http\Exception\HttpTransportException;

/**
 * An outside service people prove who they are with (OAuth 2.0, OpenID Connect). One adapter per
 * service, in a package of its own that a project installs when it wants it: a service
 * (#[AsService]) with #[AsExternalSignInProvider].
 *
 * The adapter knows addresses, scopes and the answers of its service, and nothing of this site's
 * accounts. What belongs to one sign-in, the state, the nonce, the PKCE secret, that it is used
 * once and by the browser it was begun in, is {@see \Semitexa\Auth\Application\Service\ExternalSignIn}'s.
 *
 * - Ask for who the person is and for their address, and for nothing else.
 * - Hand on only an address the service itself says it has verified ({@see ExternalIdentity}).
 * - Keep no access token: it is needed for the one or two calls below.
 */
interface ExternalSignInProviderInterface
{
    /** In addresses and beside the accounts, so it never changes: 'github'. Small letters, digits and hyphens, 32 at most. */
    public function id(): string;

    /** As people know it, for the button: 'GitHub'. A name, in no language. */
    public function name(): string;

    /** Whether the project gave it what it needs. One that is not configured is offered to nobody. */
    public function isConfigured(): bool;

    /** The service's own page where the person agrees: with the attempt's state, its PKCE challenge and its redirect address. */
    public function authorizationUrl(ExternalSignInAttempt $attempt): string;

    /**
     * Who agreed, for the code the service sent the browser back with. Repeat #[\SensitiveParameter]: PHP takes
     * it from the implementing method.
     *
     * @throws ExternalSignInException the service does not say, or says it of no verified address
     * @throws HttpTransportException the service could not be reached
     */
    public function identify(#[\SensitiveParameter] string $code, ExternalSignInAttempt $attempt): ExternalIdentity;
}
