<?php

declare(strict_types=1);

namespace Semitexa\Auth\Application\Service;

use Semitexa\Auth\Domain\Enum\ExternalSignInRefusal;
use Semitexa\Auth\Domain\Exception\ExternalSignInException;
use Semitexa\Auth\Domain\Model\ExternalSignInAttempt;

/**
 * What an ID token says (OpenID Connect), once it is known to be for this site and this sign-in.
 *
 * For a token that came straight from the provider's token endpoint, over TLS, in answer to this
 * site's own secret: who made it is known from that, and its signature is not looked at (OpenID
 * Connect Core 1.0, 3.1.3.7, rule 6). One that came any other way, through the browser above all,
 * proves nothing here.
 */
final class IdToken
{
    /** In seconds: how far the provider's clock may be from this one. */
    private const int CLOCKS_APART = 60;

    /**
     * @param list<string> $issuers the names the provider goes by, as it writes them
     * @return array<string, mixed> its claims; `sub` is a non-empty string
     * @throws ExternalSignInException which check failed is in the message, and no claim is
     */
    public static function claims(#[\SensitiveParameter] string $token, array $issuers, string $clientId, ExternalSignInAttempt $attempt, ?int $now = null): array
    {
        $now ??= time();
        $parts = explode('.', $token);
        $claims = count($parts) === 3 ? json_decode((string) base64_decode(strtr($parts[1], '-_', '+/'), true), true) : null;
        if (!is_array($claims)) {
            throw self::refused('it is no ID token');
        }
        /** @var array<string, mixed> $claims */
        $audience = is_string($claims['aud'] ?? null) ? [$claims['aud']] : $claims['aud'] ?? [];
        $nonce = $claims['nonce'] ?? null;
        $expires = $claims['exp'] ?? null;
        $wrong = match (true) {
            !is_string($claims['iss'] ?? null) || $claims['iss'] === '' || !in_array($claims['iss'], $issuers, true) => 'it is of another issuer',
            // Meant for this application alone: one that names others too may have been passed on by them.
            $clientId === '' || $audience !== [$clientId] => 'it is for another application',
            isset($claims['azp']) && $claims['azp'] !== $clientId => 'it was asked for by another application',
            !is_int($expires) || $expires <= $now - self::CLOCKS_APART => 'it has expired',
            !is_string($nonce) || $attempt->nonce === '' || !hash_equals($attempt->nonce, $nonce) => 'it is of another sign-in',
            !is_string($claims['sub'] ?? null) || $claims['sub'] === '' => 'it names nobody',
            default => null,
        };

        return $wrong === null ? $claims : throw self::refused($wrong);
    }

    private static function refused(string $why): ExternalSignInException
    {
        return new ExternalSignInException(ExternalSignInRefusal::ProviderFailed, 'the ID token: ' . $why);
    }
}
