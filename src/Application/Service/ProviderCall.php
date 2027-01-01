<?php

declare(strict_types=1);

namespace Semitexa\Auth\Application\Service;

use Semitexa\Auth\Domain\Enum\ExternalSignInRefusal;
use Semitexa\Auth\Domain\Exception\ExternalSignInException;
use Semitexa\Core\Http\Client\HttpCallOptions;
use Semitexa\Core\Http\Client\HttpClientInterface;
use Semitexa\Core\Http\Client\HttpResponse;

/**
 * An adapter's call to its provider, for a person who waits for the page: short, sent once (a code
 * works once), never redirected (the secret would go along) and read only up to a size. The answer
 * is JSON, and anything else is a failure that says the status and the provider's own error word,
 * and nothing of what was sent.
 */
final class ProviderCall
{
    /**
     * The code for a token (RFC 6749, 4.1.3).
     *
     * @param array<string, string> $fields
     * @return array<mixed> the answer, with a non-empty `access_token`
     * @throws ExternalSignInException
     */
    public static function token(HttpClientInterface $http, string $url, #[\SensitiveParameter] array $fields): array
    {
        $answer = self::json($http->postForm($url, $fields, ['Accept' => 'application/json'], self::options()), 'the token');

        // An error with status 200 is GitHub's way.
        return is_string($answer['access_token'] ?? null) && $answer['access_token'] !== '' && !isset($answer['error'])
            ? $answer
            : throw self::failure('the token', 200, $answer);
    }

    /**
     * @param array<string, string> $headers
     * @return array<mixed>
     * @throws ExternalSignInException
     */
    public static function get(HttpClientInterface $http, string $url, #[\SensitiveParameter] string $accessToken, array $headers = []): array
    {
        return self::json($http->get($url, ['Authorization' => 'Bearer ' . $accessToken] + $headers + ['Accept' => 'application/json'], self::options()), (string) parse_url($url, PHP_URL_PATH));
    }

    private static function options(): HttpCallOptions
    {
        return new HttpCallOptions(timeout: 10.0, connectTimeout: 5.0, maxResponseBytes: 1024 * 1024);
    }

    /** @return array<mixed> */
    private static function json(HttpResponse $response, string $what): array
    {
        $answer = json_decode($response->body, true);

        return is_array($answer) && $response->isSuccessful() ? $answer : throw self::failure($what, $response->status, is_array($answer) ? $answer : []);
    }

    /** @param array<mixed> $answer */
    private static function failure(string $what, int $status, #[\SensitiveParameter] array $answer): ExternalSignInException
    {
        $error = is_string($answer['error'] ?? null) ? substr((string) preg_replace('/[^A-Za-z0-9_.-]+/', '?', $answer['error']), 0, 64) : '';

        return new ExternalSignInException(ExternalSignInRefusal::ProviderFailed, "{$what}: status {$status}" . ($error === '' ? '' : ", '{$error}'"));
    }
}
