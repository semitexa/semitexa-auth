<?php

declare(strict_types=1);

namespace Semitexa\Auth\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Semitexa\Auth\Application\Service\IdToken;
use Semitexa\Auth\Application\Service\ProviderCall;
use Semitexa\Auth\Domain\Enum\ExternalSignInRefusal;
use Semitexa\Auth\Domain\Exception\ExternalSignInException;
use Semitexa\Auth\Domain\Model\ExternalSignInAttempt;
use Semitexa\Core\Http\Client\FakeHttpClient;
use Semitexa\Core\Http\Client\HttpResponse;

/** What an adapter believes of its provider's answers. */
final class ProviderAnswersTest extends TestCase
{
    private const int NOW = 1_800_000_000;
    private const array GOOD = ['iss' => 'https://gitlab.example', 'aud' => 'this-site', 'sub' => '42', 'exp' => self::NOW + 120, 'nonce' => 'nonce-1', 'email' => 'ada@example.com'];

    #[Test]
    public function a_token_for_this_site_and_this_sign_in_is_read(): void
    {
        self::assertSame(self::GOOD, self::claims(self::GOOD));
        self::assertSame('42', self::claims(['aud' => ['this-site'], 'azp' => 'this-site'] + self::GOOD)['sub']);
        self::assertSame('42', self::claims(['exp' => self::NOW - 59] + self::GOOD)['sub'], 'the clocks are a minute apart');
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function others(): iterable
    {
        yield 'of another server' => [['iss' => 'https://gitlab.com']];
        yield 'of a server named like this one' => [['iss' => 'https://gitlab.example.evil.example']];
        yield 'of no server' => [['iss' => null]];
        yield 'for another application' => [['aud' => 'another']];
        yield 'for another application too' => [['aud' => ['this-site', 'another']]];
        yield 'for none' => [['aud' => null]];
        yield 'asked for by another application' => [['azp' => 'another']];
        yield 'expired' => [['exp' => self::NOW - 60]];
        yield 'without an end' => [['exp' => null]];
        yield 'with an end that is no number' => [['exp' => '9999999999']];
        yield 'of another sign-in' => [['nonce' => 'nonce-2']];
        yield 'of no sign-in' => [['nonce' => null]];
        yield 'of nobody' => [['sub' => '']];
        yield 'of a number, not a name' => [['sub' => 42]];
    }

    /** @param array<string, mixed> $instead */
    #[Test]
    #[DataProvider('others')]
    public function any_other_token_is_refused(array $instead): void
    {
        $this->expectExceptionObject(new ExternalSignInException(ExternalSignInRefusal::ProviderFailed, 'the ID token: '));

        self::claims($instead + self::GOOD);
    }

    #[Test]
    public function what_is_no_token_is_refused(): void
    {
        foreach (['', 'a.b', 'a.b.c', 'a.' . base64_encode('"text"') . '.c', 'a.' . base64_encode('{"iss"') . '.c'] as $token) {
            $refused = false;
            try {
                IdToken::claims($token, ['https://gitlab.example'], 'this-site', self::attempt('nonce-1'), self::NOW);
            } catch (ExternalSignInException) {
                $refused = true;
            }
            self::assertTrue($refused, $token);
        }
    }

    /** Settings that are missing must not match a token that lacks the same. */
    #[Test]
    public function nothing_matches_nothing(): void
    {
        foreach ([['', 'nonce-1', ['aud' => '']], ['this-site', '', ['nonce' => '']], ['this-site', 'nonce-1', ['iss' => '']]] as [$clientId, $nonce, $instead]) {
            $refused = false;
            try {
                IdToken::claims(self::token($instead + self::GOOD), ['https://gitlab.example', ''], $clientId, self::attempt($nonce), self::NOW);
            } catch (ExternalSignInException) {
                $refused = true;
            }
            self::assertTrue($refused);
        }
    }

    #[Test]
    public function a_code_is_exchanged_once_and_goes_nowhere_else(): void
    {
        $http = (new FakeHttpClient())->queue(HttpResponse::make(200, '{"access_token":"t-1","scope":"user:email"}'));

        self::assertSame('t-1', ProviderCall::token($http, 'https://one.example/token', ['code' => 'c-1'])['access_token']);

        $http->assertSentCount(1);
        self::assertSame('code=c-1', $http->recorded()[0]->body);
        self::assertSame('application/json', $http->recorded()[0]->header('Accept'));
        [$options] = $http->recordedOptions();
        self::assertSame([false, 1], [$options->followRedirects, $options->retry->maxAttempts]);
        // verify:accept-test-change the two upper bounds became the values themselves: zero passed them
        self::assertSame([10.0, 1024 * 1024], [$options->timeout, $options->maxResponseBytes]);
    }

    /** @return iterable<string, array{HttpResponse, string}> */
    public static function failures(): iterable
    {
        yield 'an error with status 200, as GitHub answers' => [HttpResponse::make(200, '{"error":"bad_verification_code","error_description":"The code c-1 is wrong"}'), "the token: status 200, 'bad_verification_code'"];
        yield 'an error beside a token' => [HttpResponse::make(200, '{"error":"x","access_token":"t-1"}'), "the token: status 200, 'x'"];
        yield 'a refusal' => [HttpResponse::make(401, '{"error":"invalid client\nforged"}'), 'the token: status 401, with an error that is no word'];
        yield 'what was sent, said back' => [HttpResponse::make(401, '{"error":"secret"}'), 'the token: status 401, with an error that is no word'];
        yield 'what was sent, as part of a word' => [HttpResponse::make(401, '{"error":"bad_secret"}'), 'the token: status 401, with an error that is no word'];
        yield 'what was sent, as part of it' => [HttpResponse::make(401, '{"error":"no such code: c-1"}'), 'the token: status 401, with an error that is no word'];
        yield 'no token' => [HttpResponse::make(200, '{}'), 'the token: status 200'];
        yield 'a token that is no text' => [HttpResponse::make(200, '{"access_token":["t-1"]}'), 'the token: status 200'];
        yield 'a page' => [HttpResponse::make(200, '<html>c-1</html>'), 'the token: status 200'];
        yield 'a redirect' => [HttpResponse::make(302, '{"access_token":"t-1"}', ['Location' => 'https://evil.example/']), 'the token: status 302'];
    }

    #[Test]
    #[DataProvider('failures')]
    public function an_answer_without_a_token_says_why_and_nothing_of_what_was_sent(HttpResponse $answer, string $said): void
    {
        try {
            ProviderCall::token((new FakeHttpClient())->queue($answer), 'https://one.example/token', ['code' => 'c-1', 'client_secret' => 'secret']);
            self::fail('no token came');
        } catch (ExternalSignInException $e) {
            self::assertSame([ExternalSignInRefusal::ProviderFailed, $said], [$e->why, $e->getMessage()]);
        }
    }

    #[Test]
    public function a_question_carries_the_token_in_its_header_only(): void
    {
        $http = (new FakeHttpClient())->queue(HttpResponse::make(200, '[{"id":1}]'));

        self::assertSame([['id' => 1]], ProviderCall::get($http, 'https://one.example/me', 't-1', ['Accept' => 'application/vnd.one+json']));
        self::assertSame(['Bearer t-1', 'application/vnd.one+json', 'https://one.example/me'], [$http->recorded()[0]->header('Authorization'), $http->recorded()[0]->header('Accept'), $http->recorded()[0]->url]);

        try {
            ProviderCall::get($http->queue(HttpResponse::make(403, '{"error":"bad_secret"}')), 'https://one.example/me', 't-1', ['X-Api-Key' => 'secret']);
            self::fail('the provider refused');
        } catch (ExternalSignInException $e) {
            self::assertSame('/me: status 403, with an error that is no word', $e->getMessage());
        }
        $http->queue(HttpResponse::make(403, '{"message":"no"}'));
        $this->expectExceptionMessage('/me: status 403');
        ProviderCall::get($http, 'https://one.example/me', 't-1');
    }

    /**
     * @param array<string, mixed> $claims
     * @return array<string, mixed>
     */
    private static function claims(array $claims): array
    {
        return IdToken::claims(self::token($claims), ['https://gitlab.example'], 'this-site', self::attempt('nonce-1'), self::NOW);
    }

    /** @param array<string, mixed> $claims */
    private static function token(array $claims): string
    {
        $part = static fn (array $of): string => rtrim(strtr(base64_encode((string) json_encode($of)), '+/', '-_'), '=');

        return $part(['alg' => 'RS256']) . '.' . $part($claims) . '.signature';
    }

    private static function attempt(string $nonce): ExternalSignInAttempt
    {
        return new ExternalSignInAttempt('one', 'state-1', $nonce, 'verifier-1', 'https://site.example/back', self::NOW - 30);
    }
}
