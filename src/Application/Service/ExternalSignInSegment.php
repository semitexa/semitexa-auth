<?php

declare(strict_types=1);

namespace Semitexa\Auth\Application\Service;

use Semitexa\Auth\Domain\Model\ExternalSignInAttempt;
use Semitexa\Core\Session\Attribute\SessionSegment;

/**
 * The sign-in this browser has under way at a provider, the last one begun. Written and read by
 * {@see ExternalSignIn} only.
 *
 * @internal
 */
#[SessionSegment('external-sign-in')]
final class ExternalSignInSegment
{
    /** @var array<string, int|string> */
    private array $attempt = [];

    public static function of(ExternalSignInAttempt $attempt): self
    {
        $segment = new self();
        $segment->attempt = [
            'provider' => $attempt->provider,
            'state' => $attempt->state,
            'nonce' => $attempt->nonce,
            'verifier' => $attempt->verifier,
            'redirectUri' => $attempt->redirectUri,
            'startedAt' => $attempt->startedAt,
        ];

        return $segment;
    }

    public function attempt(): ?ExternalSignInAttempt
    {
        $of = $this->attempt;
        $text = static fn (string $key): string => is_string($of[$key] ?? null) ? $of[$key] : '';
        foreach (['provider', 'state', 'nonce', 'verifier', 'redirectUri'] as $needed) {
            if ($text($needed) === '') {
                return null;
            }
        }

        return new ExternalSignInAttempt($text('provider'), $text('state'), $text('nonce'), $text('verifier'), $text('redirectUri'), (int) ($of['startedAt'] ?? 0));
    }

    /** @return array<string, int|string> session storage */
    public function getAttempt(): array
    {
        return $this->attempt;
    }

    /** @param array<string, int|string> $attempt session storage */
    public function setAttempt(#[\SensitiveParameter] array $attempt): void
    {
        $this->attempt = $attempt;
    }
}
