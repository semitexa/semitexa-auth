<?php

declare(strict_types=1);

namespace Semitexa\Auth\Application\Service;

use Semitexa\Auth\Domain\Contract\ExternalSignInProviderInterface;
use Semitexa\Auth\Domain\Enum\ExternalSignInRefusal;
use Semitexa\Auth\Domain\Exception\ExternalSignInException;
use Semitexa\Auth\Domain\Model\ExternalIdentity;
use Semitexa\Auth\Domain\Model\ExternalSignInAttempt;
use Semitexa\Core\Attribute\AsService;
use Semitexa\Core\Attribute\InjectAsReadonly;
use Semitexa\Core\Log\FallbackErrorLogger;
use Semitexa\Core\Http\Exception\HttpTransportException;
use Semitexa\Core\Session\SessionInterface;

/**
 * Signing in through an outside provider, the part that is the same for each: begin() sends the
 * browser off, finish() says who came back. What a page does with the answer, and with an account
 * that has the address already, is not decided here: an identity opens nothing by itself.
 *
 * The browser that comes back has to be the one that was sent off, within ten minutes, with the
 * state it was given, from the provider it went to, and only once. Otherwise a stranger could send
 * somebody a link that signs them in as the stranger, or use an answer that was not theirs.
 */
#[AsService]
final class ExternalSignIn
{
    /** In seconds: to sign in at the provider, with a second factor, and agree. */
    public const int LIFETIME = 600;

    /** In seconds: how far the clocks of two servers of one site may be apart. */
    private const int CLOCKS_APART = 60;

    #[InjectAsReadonly]
    protected ExternalSignInProviders $providers;

    /** @return list<ExternalSignInProviderInterface> those a page can offer */
    public function offered(): array
    {
        return array_values($this->providers->configured());
    }

    /**
     * Begin: redirect the browser to the answer, with ResourceResponse::setExternalRedirect().
     *
     * @param string $redirectUri where the provider sends the browser back to, as the project states it and as it is
     *        registered there; never made of the request's Host header
     * @throws ExternalSignInException no such provider is configured here, or it cannot say where to send them
     */
    public function begin(SessionInterface $session, string $provider, string $redirectUri, ?int $now = null): string
    {
        $adapter = $this->provider($provider);
        $attempt = new ExternalSignInAttempt(
            provider: $provider,
            state: bin2hex(random_bytes(32)),
            nonce: bin2hex(random_bytes(32)),
            verifier: bin2hex(random_bytes(32)),
            redirectUri: $redirectUri,
            startedAt: $now ?? time(),
        );
        $url = $this->ask($provider, static fn (): string => $adapter->authorizationUrl($attempt));
        $session->setPayload(ExternalSignInSegment::of($attempt));

        return $url;
    }

    /**
     * The browser came back to the redirect address: who it is, as the provider says.
     *
     * @param string $provider the one whose redirect address it is
     * @param string $state    of the address, as `code` and `error` are
     * @throws ExternalSignInException nobody was identified; the attempt is over either way
     */
    public function finish(
        SessionInterface $session,
        string $provider,
        #[\SensitiveParameter] string $state,
        #[\SensitiveParameter] string $code,
        string $error = '',
        ?int $now = null,
    ): ExternalIdentity {
        $now ??= time();
        $attempt = $session->getPayload(ExternalSignInSegment::class)->attempt();
        if ($attempt !== null) {
            // Over, whatever comes of it: the same address opened again finds nothing to compare with. Opened twice at
            // the same moment, it is the same browser with the same code, which the provider takes from one of them.
            $session->setPayload(new ExternalSignInSegment());
        }

        if ($attempt === null || $attempt->provider !== $provider || !hash_equals($attempt->state, $state)
            || $now < $attempt->startedAt - self::CLOCKS_APART || $now - $attempt->startedAt > self::LIFETIME) {
            throw new ExternalSignInException(ExternalSignInRefusal::Expired);
        }
        if ($error !== '') {
            throw $error === 'access_denied'
                ? new ExternalSignInException(ExternalSignInRefusal::Cancelled)
                : $this->failed($provider, 'it answered ' . self::word($error));
        }
        if ($code === '') {
            throw $this->failed($provider, 'it sent the browser back without a code');
        }
        $adapter = $this->provider($provider);
        $identity = $this->ask($provider, static fn (): ExternalIdentity => $adapter->identify($code, $attempt));
        if ($identity->provider !== $provider) {
            throw $this->failed($provider, 'its adapter named somebody of ' . self::word($identity->provider));
        }

        return $identity;
    }

    /**
     * What the adapter answers.
     *
     * @template T
     * @param \Closure(): T $it
     * @return T
     * @throws ExternalSignInException whatever it threw, in the log without what was sent
     */
    private function ask(string $provider, \Closure $it): mixed
    {
        try {
            return $it();
        } catch (ExternalSignInException $e) {
            throw $e->why === ExternalSignInRefusal::ProviderFailed ? $this->failed($provider, $e->getMessage(), $e) : $e;
        } catch (HttpTransportException $e) {
            throw $this->failed($provider, $e->getMessage(), $e); // made for a log: nothing that was sent is in it
        } catch (\Throwable $e) {
            // Neither its message nor the exception itself: whatever the adapter holds may be in them, the code as well.
            throw $this->failed($provider, $e::class . ' at ' . basename($e->getFile()) . ':' . $e->getLine());
        }
    }

    /** @throws ExternalSignInException */
    private function provider(string $id): ExternalSignInProviderInterface
    {
        return $this->providers->configured()[$id] ?? throw new ExternalSignInException(ExternalSignInRefusal::Unavailable);
    }

    /** In the log as well: the person can only try again, whoever runs the site can mend it. */
    private function failed(string $provider, string $how, ?\Throwable $previous = null): ExternalSignInException
    {
        FallbackErrorLogger::log('Signing in through a provider failed', ['provider' => $provider, 'error' => $how]);

        return new ExternalSignInException(ExternalSignInRefusal::ProviderFailed, $how, $previous);
    }

    /** What came in an address, short enough and plain enough for a log. */
    private static function word(string $said): string
    {
        return "'" . substr((string) preg_replace('/[^A-Za-z0-9_.-]+/', '?', $said), 0, 64) . "'";
    }
}
