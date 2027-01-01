<?php

declare(strict_types=1);

namespace Semitexa\Auth\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Semitexa\Auth\Application\Service\ExternalSignIn;
use Semitexa\Auth\Application\Service\ExternalSignInProviders;
use Semitexa\Auth\Domain\Contract\ExternalSignInProviderInterface;
use Semitexa\Auth\Domain\Enum\ExternalSignInRefusal;
use Semitexa\Auth\Domain\Exception\ExternalSignInException;
use Semitexa\Auth\Domain\Model\ExternalIdentity;
use Semitexa\Auth\Domain\Model\ExternalSignInAttempt;
use Semitexa\Core\Http\Client\HttpTransportKind;
use Semitexa\Core\Http\Exception\HttpTransportException;
use Semitexa\Core\Session\Session;
use Semitexa\Core\Session\SessionHandlerInterface;

/** One sign-in is finished by the browser it was begun in, once, in time, and at the provider it went to. */
final class ExternalSignInTest extends TestCase
{
    private const int NOW = 1_800_000_000;
    private const string BACK = 'https://site.example/os/sign-in/one/callback';

    /** @var array<string, array<string, mixed>> what the browsers' sessions hold */
    private array $stored = [];

    private string $log = '';
    private string $logBefore = '';

    protected function setUp(): void
    {
        $this->log = (string) tempnam(sys_get_temp_dir(), 'log');
        $this->logBefore = (string) ini_set('error_log', $this->log);
    }

    protected function tearDown(): void
    {
        ini_set('error_log', $this->logBefore);
        unlink($this->log);
    }

    #[Test]
    public function the_browser_that_began_comes_back_and_is_somebody(): void
    {
        $provider = self::provider('one');
        $signIn = self::signIn($provider);

        $sent = $this->begin($signIn, 'browser-a');

        self::assertSame(self::BACK, $sent['redirect_uri']);
        self::assertSame(64, strlen($sent['state']));
        self::assertSame(43, strlen($sent['challenge']));
        $identity = $this->inBrowser('browser-a', static fn (Session $session): ExternalIdentity => $signIn->finish($session, 'one', $sent['state'], 'code-1', now: self::NOW + 599));

        self::assertSame(['one', 'https://one.example', '42', 'ada@example.com', 'Ada'], [$identity->provider, $identity->issuer, $identity->subject, $identity->email, $identity->name]);
        // What was begun is what the adapter gets, out of the session: the secret the challenge was made of.
        self::assertCount(1, $provider->asked);
        [$code, $attempt] = $provider->asked[0];
        self::assertSame('code-1', $code);
        self::assertSame($sent['challenge'], $attempt->challenge());
        self::assertSame($sent['nonce'], $attempt->nonce);
        self::assertSame(self::BACK, $attempt->redirectUri);
        self::assertCount(3, array_unique([$attempt->state, $attempt->nonce, $attempt->verifier]));
    }

    /** RFC 7636, appendix B. */
    #[Test]
    public function the_challenge_is_the_one_the_standard_makes(): void
    {
        $attempt = new ExternalSignInAttempt('one', 's', 'n', 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', self::BACK, self::NOW);

        self::assertSame('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', $attempt->challenge());
    }

    /** @return iterable<string, array{\Closure(string): array{browser?: string, provider?: string, state?: string, now?: int}}> */
    public static function strangers(): iterable
    {
        yield 'another browser, by a link somebody sent' => [static fn (string $state): array => ['browser' => 'browser-b']];
        yield 'another state' => [static fn (string $state): array => ['state' => strrev($state)]];
        yield 'no state' => [static fn (string $state): array => ['state' => '']];
        yield 'the address of another provider' => [static fn (string $state): array => ['provider' => 'two']];
        yield 'after ten minutes' => [static fn (string $state): array => ['now' => self::NOW + 601]];
        yield 'before it began' => [static fn (string $state): array => ['now' => self::NOW - 61]];
    }

    /** @param \Closure(string): array{browser?: string, provider?: string, state?: string, now?: int} $of */
    #[Test]
    #[DataProvider('strangers')]
    public function whoever_did_not_begin_it_is_nobody(\Closure $of): void
    {
        [$one, $two] = [self::provider('one'), self::provider('two')];
        $signIn = self::signIn($one, $two);
        $state = $this->begin($signIn, 'browser-a')['state'];
        $back = $of($state) + ['browser' => 'browser-a', 'provider' => 'one', 'state' => $state, 'now' => self::NOW + 1];

        $why = $this->inBrowser($back['browser'], static fn (Session $session): ?ExternalSignInRefusal => self::refusal(
            static fn () => $signIn->finish($session, $back['provider'], $back['state'], 'code-1', now: $back['now']),
        ));

        self::assertSame(ExternalSignInRefusal::Expired, $why);
        self::assertSame([[], []], [$one->asked, $two->asked], 'the code is shown to nobody');
    }

    #[Test]
    public function an_answer_works_once_also_one_that_was_refused(): void
    {
        $signIn = self::signIn(self::provider('one'));
        foreach (['code-1' => null, '' => ExternalSignInRefusal::ProviderFailed] as $first => $why) {
            $state = $this->begin($signIn, 'browser-a')['state'];
            $finish = fn (string $code): ?ExternalSignInRefusal => $this->inBrowser('browser-a', static fn (Session $session): ?ExternalSignInRefusal => self::refusal(
                static fn () => $signIn->finish($session, 'one', $state, $code, now: self::NOW + 1),
            ));

            self::assertSame($why, $finish((string) $first));
            self::assertSame(ExternalSignInRefusal::Expired, $finish('code-1'));
        }
    }

    #[Test]
    public function the_last_one_begun_is_the_one_under_way(): void
    {
        $signIn = self::signIn(self::provider('one'));
        $finish = fn (string $state): ?ExternalSignInRefusal => $this->inBrowser('browser-a', static fn (Session $session): ?ExternalSignInRefusal => self::refusal(
            static fn () => $signIn->finish($session, 'one', $state, 'code-1', now: self::NOW + 1),
        ));
        $first = $this->begin($signIn, 'browser-a')['state'];
        $this->begin($signIn, 'browser-a');
        self::assertSame(ExternalSignInRefusal::Expired, $finish($first));
        $this->begin($signIn, 'browser-a');
        self::assertNull($finish($this->begin($signIn, 'browser-a')['state']));
    }

    /** Two servers of one site, a second apart, and a provider that answers at once. */
    #[Test]
    public function a_clock_that_is_a_little_behind_turns_nobody_away(): void
    {
        $signIn = self::signIn(self::provider('one'));
        $state = $this->begin($signIn, 'browser-a')['state'];

        self::assertSame('42', $this->inBrowser('browser-a', static fn (Session $session): string => $signIn->finish($session, 'one', $state, 'code-1', now: self::NOW - 59)->subject));
    }

    /** Anyone can open the address, as often as they like. */
    #[Test]
    public function an_answer_to_nothing_leaves_no_session_behind(): void
    {
        $session = $this->browser('browser-b');

        self::assertSame(ExternalSignInRefusal::Expired, self::refusal(static fn () => self::signIn(self::provider('one'))->finish($session, 'one', 'state', 'code-1')));
        self::assertFalse($session->isWorthStoring());
    }

    #[Test]
    public function a_provider_that_cannot_say_where_to_go_is_told_as_any_other_failure(): void
    {
        $signIn = self::signIn(self::provider('one', sends: static fn () => throw new HttpTransportException(HttpTransportKind::Connect, 'GET', 'https://one.example/.well-known/openid-configuration', 'refused')));
        $session = $this->browser('browser-a');

        self::assertSame(ExternalSignInRefusal::ProviderFailed, self::refusal(static fn () => $signIn->begin($session, 'one', self::BACK)));
        self::assertStringContainsString('failed (connect)', (string) file_get_contents($this->log));
        self::assertFalse($session->isWorthStoring(), 'nothing was begun');
    }

    /** @return iterable<string, array{?\Closure, string, ExternalSignInRefusal, ?string}> what the adapter does, the error that came back, why, and what the log says */
    public static function endings(): iterable
    {
        $thrown = static fn (\Throwable $e): \Closure => static fn () => throw $e;
        yield 'the person changed their mind' => [null, 'access_denied', ExternalSignInRefusal::Cancelled, null];
        yield 'the provider failed' => [null, "server_error\nforged line", ExternalSignInRefusal::ProviderFailed, "'server_error?forged?line'"];
        yield 'the provider is not there' => [$thrown(new HttpTransportException(HttpTransportKind::Connect, 'POST', 'https://one.example/token?code=secret-code', 'refused')), '', ExternalSignInRefusal::ProviderFailed, 'POST https://one.example/token failed (connect)'];
        yield 'the adapter is broken, and says what it holds' => [$thrown(new \RuntimeException('no answer for secret-code')), '', ExternalSignInRefusal::ProviderFailed, 'RuntimeException at ExternalSignInTest.php:'];
        yield 'the provider gives no token' => [$thrown(new ExternalSignInException(ExternalSignInRefusal::ProviderFailed, 'the token: status 500')), '', ExternalSignInRefusal::ProviderFailed, 'the token: status 500'];
        yield 'the provider verified no address' => [$thrown(new ExternalSignInException(ExternalSignInRefusal::NoVerifiedEmail)), '', ExternalSignInRefusal::NoVerifiedEmail, null];
        yield 'the adapter names somebody of another provider' => [static fn () => new ExternalIdentity('two', 'https://two.example', '42', 'ada@example.com', true), '', ExternalSignInRefusal::ProviderFailed, "somebody of 'two'"];
    }

    #[Test]
    #[DataProvider('endings')]
    public function the_person_is_told_why_and_whoever_runs_the_site_reads_what_failed(?\Closure $answer, string $error, ExternalSignInRefusal $why, ?string $logged): void
    {
        $signIn = self::signIn(self::provider('one', answer: $answer));
        $state = $this->begin($signIn, 'browser-a')['state'];

        $said = $this->inBrowser('browser-a', static function (Session $session) use ($signIn, $state, $error): ?ExternalSignInException {
            try {
                $signIn->finish($session, 'one', $state, 'secret-code', $error, self::NOW + 1);
            } catch (ExternalSignInException $e) {
                return $e;
            }

            return null;
        });

        self::assertSame($why, $said?->why);
        self::assertStringNotContainsString('secret-code', (string) $said, 'with all that it was thrown over');
        $log = (string) file_get_contents($this->log);
        if ($logged === null) {
            self::assertSame('', $log, 'nothing is broken');

            return;
        }
        self::assertNotSame('', $log);
        self::assertStringContainsString($logged, $log);
        self::assertStringNotContainsString('secret-code', $log);
        self::assertStringNotContainsString($state, $log);
    }

    #[Test]
    public function only_a_configured_provider_is_offered_and_begun(): void
    {
        $signIn = self::signIn(self::provider('one', 'Beta'), self::provider('off', configured: false), self::provider('zed', 'alpha'));

        self::assertSame(['alpha', 'Beta'], array_map(static fn (ExternalSignInProviderInterface $of): string => $of->name(), $signIn->offered()));
        $session = $this->browser('browser-a');
        foreach (['off', 'nobody', ''] as $id) {
            self::assertSame(ExternalSignInRefusal::Unavailable, self::refusal(static fn () => $signIn->begin($session, $id, self::BACK)));
        }
    }

    /** A package that is broken takes its own button away, not the page. */
    #[Test]
    public function a_provider_that_cannot_be_used_is_left_out_and_said_in_the_log(): void
    {
        $signIn = self::signIn(
            self::provider('one'),
            self::provider('one', 'The second of a name'),
            self::provider('../one'),
            self::provider('Capital'),
            self::provider("one\n"),
            self::provider('two', configured: null),
            self::provider('three', name: null),
        );

        self::assertSame(['one'], array_map(static fn (ExternalSignInProviderInterface $of): string => $of->name(), $signIn->offered()));
        $log = (string) file_get_contents($this->log);
        self::assertSame(6, substr_count($log, 'A sign-in provider is left out'));
        self::assertStringContainsString("another one is called 'one' too", $log);
        self::assertStringNotContainsString('s3cr3t', $log, 'what an adapter says may quote its settings');
    }

    #[Test]
    public function nobody_is_made_of_an_address_that_is_not_verified(): void
    {
        $of = static fn (string $email, bool $verified, string $subject = '42', string $issuer = 'https://one.example') => static fn () => new ExternalIdentity('one', $issuer, $subject, $email, $verified);

        self::assertNull(self::refusal($of('ada@example.com', true)));
        foreach ([$of('ada@example.com', false), $of('', true), $of('ada', true), $of(str_repeat('a', 250) . '@example.com', true)] as $unverified) {
            self::assertSame(ExternalSignInRefusal::NoVerifiedEmail, self::refusal($unverified));
        }
        foreach ([$of('ada@example.com', true, ''), $of('ada@example.com', true, str_repeat('4', 256)), $of('ada@example.com', true, issuer: '')] as $nobody) {
            self::assertSame(ExternalSignInRefusal::ProviderFailed, self::refusal($nobody));
        }
    }

    /** Whoever runs the other server chooses it, and it is shown here. */
    #[Test]
    public function a_name_is_one_short_line(): void
    {
        $named = static fn (string $name): string => new ExternalIdentity('one', 'https://one.example', '42', 'ada@example.com', true, $name)->name;

        self::assertSame('Ada L.', $named(" Ada\r\n\u{202E}\u{00A0} L.\0"));
        self::assertSame(str_repeat('Ї', 120), $named(str_repeat('Ї', 5000)));
        self::assertSame("\u{0639}\u{0644}\u{06CC}\u{200C}\u{0631}\u{0636}\u{0627}", $named("\u{0639}\u{0644}\u{06CC}\u{200C}\u{0631}\u{0636}\u{0627}"), 'a name written with a joiner');
        self::assertSame(str_repeat('a', 119), $named(str_repeat('a', 119) . ' b'));
        self::assertSame(['', ''], [$named("\t "), $named("\xFF")]);
    }

    /** @return array<string, string> what the provider was told in the address */
    private function begin(ExternalSignIn $signIn, string $browser): array
    {
        $url = $this->inBrowser($browser, static fn (Session $session): string => $signIn->begin($session, 'one', self::BACK, self::NOW));
        parse_str((string) parse_url($url, PHP_URL_QUERY), $sent);

        /** @var array<string, string> $sent */
        return $sent;
    }

    /**
     * @template T
     * @param \Closure(Session): T $do
     * @return T one request of that browser, its session stored afterwards
     */
    private function inBrowser(string $browser, \Closure $do): mixed
    {
        $session = $this->browser($browser);
        $answer = $do($session);
        $session->save();

        return $answer;
    }

    private function browser(string $id): Session
    {
        $stored = &$this->stored;

        return new Session($id, new class ($stored) implements SessionHandlerInterface {
            /** @param array<string, array<string, mixed>> $stored */
            public function __construct(private array &$stored) {}
            public function read(string $sessionId): array { return $this->stored[$sessionId] ?? []; }
            public function write(string $sessionId, array $data, int $lifetimeSeconds = 3600): void { $this->stored[$sessionId] = $data; }
            public function destroy(string $sessionId): void { unset($this->stored[$sessionId]); }
        }, 'session');
    }

    private static function refusal(\Closure $do): ?ExternalSignInRefusal
    {
        try {
            $do();
        } catch (ExternalSignInException $e) {
            return $e->why;
        }

        return null;
    }

    private static function signIn(ExternalSignInProviderInterface ...$providers): ExternalSignIn
    {
        $signIn = new ExternalSignIn();
        $installed = new class extends ExternalSignInProviders {
            /** @var list<ExternalSignInProviderInterface> */
            public array $all = [];
            protected function installed(): array { return array_values($this->all); }
        };
        $installed->all = array_values($providers);
        (new \ReflectionProperty(ExternalSignIn::class, 'providers'))->setValue($signIn, $installed);

        return $signIn;
    }

    /** @param ?string $name as $configured: null where that itself cannot be said */
    private static function provider(string $id, ?string $name = '', ?bool $configured = true, ?\Closure $answer = null, ?\Closure $sends = null): object
    {
        return new class ($id, $name !== '' ? $name : $id, $configured, $answer, $sends) implements ExternalSignInProviderInterface {
            /** @var list<array{string, ExternalSignInAttempt}> */
            public array $asked = [];
            public function __construct(private string $id, private ?string $name, private ?bool $configured, private ?\Closure $answer, private ?\Closure $sends) {}
            public function id(): string { return $this->id; }
            public function name(): string { return $this->name ?? throw new \RuntimeException('no name'); }
            public function isConfigured(): bool { return $this->configured ?? throw new \RuntimeException('client_secret "s3cr3t" is too short'); }
            public function authorizationUrl(ExternalSignInAttempt $attempt): string
            {
                return $this->sends !== null ? ($this->sends)() : 'https://one.example/authorize?' . http_build_query(['state' => $attempt->state, 'nonce' => $attempt->nonce, 'challenge' => $attempt->challenge(), 'redirect_uri' => $attempt->redirectUri]);
            }
            public function identify(#[\SensitiveParameter] string $code, ExternalSignInAttempt $attempt): ExternalIdentity
            {
                $this->asked[] = [$code, $attempt];

                return $this->answer === null ? new ExternalIdentity($this->id, 'https://one.example', '42', 'ada@example.com', true, 'Ada') : ($this->answer)();
            }
        };
    }
}
