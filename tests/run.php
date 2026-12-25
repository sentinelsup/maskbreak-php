<?php

declare(strict_types=1);

/**
 * Dependency-free test runner — `php tests/run.php`.
 *
 * Deliberately no PHPUnit: the SDK itself has no dependencies, and the suite
 * has to run on any box with a PHP binary (including a bare CI container).
 * Network is stubbed by overriding the protected transport, so nothing here
 * touches the live API.
 */

require __DIR__ . '/../src/SentinelException.php';
require __DIR__ . '/../src/EvaluateResult.php';
require __DIR__ . '/../src/Client.php';

use Sentinel\Client;
use Sentinel\EvaluateResult;
use Sentinel\SentinelException;

$passed = 0;
$failed = 0;

function check(string $name, callable $fn): void
{
    global $passed, $failed;
    try {
        $fn();
        $passed++;
        echo "ok   - {$name}\n";
    } catch (\Throwable $e) {
        $failed++;
        echo "FAIL - {$name}\n       {$e->getMessage()}\n";
    }
}

function assertTrue(bool $cond, string $msg = 'expected true'): void
{
    if (!$cond) {
        throw new \RuntimeException($msg);
    }
}

/**
 * @param mixed $expected
 * @param mixed $actual
 */
function assertSameValue($expected, $actual, string $msg = ''): void
{
    if ($expected !== $actual) {
        throw new \RuntimeException(
            ($msg !== '' ? $msg . ': ' : '')
            . 'expected ' . var_export($expected, true)
            . ', got ' . var_export($actual, true)
        );
    }
}

function assertThrows(string $needle, callable $fn): void
{
    try {
        $fn();
    } catch (SentinelException $e) {
        if (strpos($e->getMessage(), $needle) === false) {
            throw new \RuntimeException("expected message containing '{$needle}', got '{$e->getMessage()}'");
        }
        return;
    }
    throw new \RuntimeException("expected SentinelException containing '{$needle}', nothing thrown");
}

/** Records what the SDK would have sent, and replays a canned response. */
final class StubClient extends Client
{
    /** @var array<string,mixed>|null */
    public $lastPayload;
    /** @var string|null */
    public $lastMethod;
    /** @var string|null */
    public $lastPath;
    /** @var list<string> What warn() would have written to the error log. */
    public $warnings = [];
    /** @var array<string,mixed> */
    private $response;
    /** @var int */
    private $status;

    /**
     * @param array<string,mixed> $response
     */
    public function __construct(array $response, int $status = 200, bool $warnMissingBrowserPart = true)
    {
        parent::__construct('sk_live_stub', 'https://maskbreak.com', 5.0, false, $warnMissingBrowserPart);
        $this->response = $response;
        $this->status = $status;
    }

    protected function warn(string $message): void
    {
        $this->warnings[] = $message;
    }

    protected function request(string $method, string $path, ?array $payload): array
    {
        $this->lastMethod = $method;
        $this->lastPath = $path;
        $this->lastPayload = $payload;

        if ($this->status < 200 || $this->status >= 300) {
            $detail = isset($this->response['error']) ? ' — ' . $this->response['error'] : '';
            throw new SentinelException(
                'Sentinel: API returned ' . $this->status . $detail,
                $this->status,
                $this->response
            );
        }

        return $this->response;
    }
}

// ── Construction ────────────────────────────────────────────────────────────

/** Clear every key variable the constructor reads. */
function clearKeyEnv(): void
{
    putenv('MASKBREAK_API_KEY');
    putenv('SENTINEL_KEY');
    putenv('SENTINEL_API_KEY');
}

/** The key a Client resolved, read from its private property. */
function resolvedKey(Client $client): string
{
    $property = new \ReflectionProperty(Client::class, 'apiKey');
    if (PHP_VERSION_ID < 80100) {
        $property->setAccessible(true);   // a no-op from 8.1, deprecated in 8.5
    }
    return $property->getValue($client);
}

check('constructor rejects an empty key', function (): void {
    clearKeyEnv();
    assertThrows('api key is required', function (): void {
        new Client('');
    });
    assertThrows('set MASKBREAK_API_KEY', function (): void {
        new Client();
    });
});

check('constructor reads MASKBREAK_API_KEY from the environment', function (): void {
    clearKeyEnv();
    putenv('MASKBREAK_API_KEY=sk_live_from_env');
    assertSameValue('sk_live_from_env', resolvedKey(new Client()));
    clearKeyEnv();
});

check('constructor still reads the older SENTINEL_KEY', function (): void {
    clearKeyEnv();
    putenv('SENTINEL_KEY=sk_live_old');
    assertSameValue('sk_live_old', resolvedKey(new Client()));
    clearKeyEnv();
});

check('constructor falls back to SENTINEL_API_KEY', function (): void {
    clearKeyEnv();
    putenv('SENTINEL_API_KEY=sk_live_legacy');
    assertSameValue('sk_live_legacy', resolvedKey(new Client()));
    clearKeyEnv();
});

check('MASKBREAK_API_KEY wins over the older names; an explicit key wins over all', function (): void {
    clearKeyEnv();
    putenv('MASKBREAK_API_KEY=sk_live_new');
    putenv('SENTINEL_KEY=sk_live_old');
    putenv('SENTINEL_API_KEY=sk_live_legacy');
    assertSameValue('sk_live_new', resolvedKey(new Client()));
    assertSameValue('sk_live_explicit', resolvedKey(new Client('sk_live_explicit')));
    clearKeyEnv();
});

// ── evaluate() ──────────────────────────────────────────────────────────────

check('evaluate rejects a missing token', function (): void {
    $client = new StubClient(['decision' => 'allow']);
    assertThrows('token (client-side Sentinel token) is required', function () use ($client): void {
        $client->evaluate([]);
    });
});

check('evaluate rejects an empty token', function (): void {
    $client = new StubClient(['decision' => 'allow']);
    assertThrows('token (client-side Sentinel token) is required', function () use ($client): void {
        $client->evaluate(['token' => '']);
    });
});

check('evaluate POSTs to /v1/evaluate with only the supplied fields', function (): void {
    $client = new StubClient(['decision' => 'allow']);
    $client->evaluate(['token' => 'tok_1', 'accountId' => 'u_42', 'email' => '']);

    assertSameValue('POST', $client->lastMethod);
    assertSameValue('/v1/evaluate', $client->lastPath);
    assertSameValue(['token' => 'tok_1', 'accountId' => 'u_42'], $client->lastPayload,
        'empty optional fields must be omitted, not sent as empty strings');
});

check('evaluate forwards fingerprintEventId and email when present', function (): void {
    $client = new StubClient(['decision' => 'allow']);
    $client->evaluate([
        'token' => 'tok_1',
        'fingerprintEventId' => 'evt_9',
        'email' => 'a@b.com',
    ]);
    assertSameValue(
        ['token' => 'tok_1', 'fingerprintEventId' => 'evt_9', 'email' => 'a@b.com'],
        $client->lastPayload
    );
});

// ── EvaluateResult ──────────────────────────────────────────────────────────

check('result maps the documented fields', function (): void {
    $result = new EvaluateResult([
        'decision' => 'review',
        'risk_score' => 62,
        'ip' => '203.0.113.9',
        'country' => 'DE',
        'network' => ['vpn' => true],
        'reasons' => ['vpn_detected', 'disposable_email'],
        'email' => ['disposable' => true],
        'engine_decision' => 'allow',
        'decision_source' => 'rules',
        'account' => ['seen_before' => true, 'device_accounts_24h' => 3],
    ]);

    assertSameValue('review', $result->decision);
    assertSameValue(62, $result->riskScore);
    assertSameValue('DE', $result->country);
    assertSameValue(['vpn_detected', 'disposable_email'], $result->reasons);
    assertSameValue('allow', $result->engineDecision);
    assertSameValue('rules', $result->decisionSource);
    assertSameValue(['seen_before' => true, 'device_accounts_24h' => 3], $result->account);
    assertSameValue(null, (new EvaluateResult(['decision' => 'allow']))->account, 'no account object unless the API sends one');
    assertTrue($result->isDisposableEmail());
});

check('a test, sandbox or sample answer counts as blocked unless the client allows test results', function (): void {
    foreach (['test', 'sample', 'sandbox'] as $marker) {
        $result = new EvaluateResult(['decision' => 'allow', $marker => true]);
        assertSameValue(true, $result->isFixture(), $marker);
        assertSameValue(true, $result->isBlocked(), $marker . ': a public test token never lets a visitor through');
    }
    assertSameValue(false, (new EvaluateResult(['decision' => 'allow', 'test' => true], true))->isBlocked(), 'opted in for its own tests');
    assertSameValue(false, (new EvaluateResult(['decision' => 'allow']))->isFixture());
});

check('the API key is trimmed, and a key with a break or a space inside is refused without echo', function (): void {
    assertSameValue('sk_live_abc', resolvedKey(new Client("  sk_live_abc\n")));
    foreach (["sk_live_a\r\nX-Injected: 1", "sk_live_a b", "sk_live_a\0b"] as $bad) {
        try {
            new Client($bad);
            throw new RuntimeException('expected a refusal');
        } catch (\Sentinel\SentinelException $e) {
            assertTrue(strpos($e->getMessage(), 'sk_live_a') === false, 'the key is not echoed');
        }
    }
});

check('isBlocked is true only for block', function (): void {
    assertSameValue(false, (new EvaluateResult(['decision' => 'allow']))->isBlocked());
    assertSameValue(false, (new EvaluateResult(['decision' => 'review']))->isBlocked());
    assertSameValue(true, (new EvaluateResult(['decision' => 'block']))->isBlocked());
});

check('isSuspicious is true for anything that is not allow', function (): void {
    assertSameValue(false, (new EvaluateResult(['decision' => 'allow']))->isSuspicious());
    assertSameValue(true, (new EvaluateResult(['decision' => 'review']))->isSuspicious());
    assertSameValue(true, (new EvaluateResult(['decision' => 'block']))->isSuspicious());
});

check('a test, sandbox or sample answer counts as suspicious unless the client allows test results (0.3.2)', function (): void {
    // The visitor chooses the token: test_clean answers allow with test: true on
    // a live key, so isSuspicious() on a withdrawal or transfer must not read it
    // as clean. It follows isBlocked() and shouldBlock().
    foreach (['test', 'sample', 'sandbox'] as $marker) {
        foreach (['allow', 'review', 'block'] as $decision) {
            $result = new EvaluateResult(['decision' => $decision, $marker => true]);
            assertSameValue(true, $result->isSuspicious(), $marker . ' ' . $decision . ': a public test token is never clean');
            $own = new EvaluateResult(['decision' => $decision, $marker => true], true);
            assertSameValue($decision !== 'allow', $own->isSuspicious(), $marker . ' ' . $decision . ': opted in, the decision decides');
        }
    }
    // Through evaluate(): the client hands its own setting to the result.
    $forged = ['decision' => 'allow', 'test' => true, 'isSuspicious' => false, 'risk_score' => 0, 'reasons' => []];
    $client = new StubClient($forged);
    $result = $client->evaluate(['token' => 'test_clean']);
    assertSameValue(true, $result->isSuspicious(), 'evaluate() result of test_clean');
    assertSameValue(true, $client->shouldBlock(['token' => 'test_clean'], static function (EvaluateResult $r): bool {
        return $r->isSuspicious();
    }));
    $ownClient = new class ($forged) extends Client {
        /** @var array<string,mixed> */
        private $answer;
        /** @param array<string,mixed> $answer */
        public function __construct(array $answer)
        {
            parent::__construct('sk_live_stub', 'https://maskbreak.com', 5.0, true, false);
            $this->answer = $answer;
        }
        protected function request(string $method, string $path, ?array $payload): array
        {
            return $this->answer;
        }
    };
    assertSameValue(false, $ownClient->evaluate(['token' => 'test_clean'])->isSuspicious(), 'opted in: an allow stays an allow');
    // The fields are the API's, unchanged.
    assertSameValue('allow', $result->decision);
    assertSameValue(true, $result->test);
    assertSameValue(false, $result->raw['isSuspicious']);
});

check('a missing decision is neither blocked nor suspicious', function (): void {
    $result = new EvaluateResult([]);
    assertSameValue(false, $result->isBlocked());
    assertSameValue(false, $result->isSuspicious());
    assertSameValue(false, $result->isDisposableEmail());
});

check('raw keeps unknown fields so additive API changes need no upgrade', function (): void {
    $result = new EvaluateResult(['decision' => 'allow', 'future_field' => 'kept']);
    assertSameValue('kept', $result->raw['future_field']);
});

// ── shouldBlock() ───────────────────────────────────────────────────────────

check('shouldBlock defaults to decision === block', function (): void {
    $blocked = new StubClient(['decision' => 'block']);
    assertSameValue(true, $blocked->shouldBlock(['token' => 't']));

    $review = new StubClient(['decision' => 'review']);
    assertSameValue(false, $review->shouldBlock(['token' => 't']),
        'review must not be treated as block by default');
});

check('shouldBlock honours a custom predicate', function (): void {
    $review = new StubClient(['decision' => 'review']);
    $strict = $review->shouldBlock(['token' => 't'], static function (EvaluateResult $r): bool {
        return $r->isSuspicious();
    });
    assertSameValue(true, $strict);
});

check('retired address method is absent', function (): void {
    assertSameValue(false, method_exists(Client::class, 'lookup'));
});
// ── Error mapping ───────────────────────────────────────────────────────────

check('non-2xx raises SentinelException carrying status and body', function (): void {
    $client = new StubClient(['error' => 'Invalid Key.'], 401);
    try {
        $client->evaluate(['token' => 't']);
    } catch (SentinelException $e) {
        assertSameValue(401, $e->getStatus());
        assertSameValue('Invalid Key.', $e->getBody()['error']);
        assertTrue(strpos($e->getMessage(), 'API returned 401') !== false, $e->getMessage());
        return;
    }
    throw new \RuntimeException('expected SentinelException');
});

// ── 0.3.0: sign-in outcomes and time zones; account events; the warning; setupStatus() ──

/** A process that has not written the missing-browser-part warning yet. */
function resetMissingBrowserPartWarning(): void
{
    $property = new \ReflectionProperty(Client::class, 'missingBrowserPartWarned');
    if (PHP_VERSION_ID < 80100) {
        $property->setAccessible(true);   // a no-op from 8.1, deprecated in 8.5
    }
    $property->setValue(null, false);
}

check('evaluate sends each new field under its API name, only when given', function (): void {
    $full = [
        'token' => 'tok', 'fingerprintEventId' => 'evt', 'accountId' => 'u_42', 'email' => 'a@example.com',
        'tz' => 'Europe/Tallinn', 'userAgent' => 'Mozilla/5.0 (X11)',
        'ip' => '81.20.33.4', 'event' => 'login', 'loginSucceeded' => true, 'succeeded' => false,
        'sessionId' => 'sess_1', 'reason' => 'forgot', 'verificationType' => 'sms', 'verifiedEvent' => 'login',
    ];
    $client = new StubClient(['decision' => 'allow'], 200, false);
    $client->evaluate($full);
    assertSameValue($full, $client->lastPayload, 'every field under the API name');

    $client->evaluate(['token' => 'tok', 'fingerprintEventId' => 'evt', 'tz' => null, 'phone' => '', 'event' => '', 'sessionId' => '',
        'loginSucceeded' => '', 'succeeded' => null]);
    assertSameValue(['token' => 'tok', 'fingerprintEventId' => 'evt'], $client->lastPayload, 'null and empty stay out');

    $client->evaluate(['token' => 'tok', 'fingerprintEventId' => 'evt', 'event' => 'login', 'loginSucceeded' => false, 'sessionId' => 7]);
    assertSameValue(['token' => 'tok', 'fingerprintEventId' => 'evt', 'event' => 'login', 'loginSucceeded' => false, 'sessionId' => 7],
        $client->lastPayload, 'false is an answer, and an int session ID is sent');
});

check('evaluate forwards the loader evidence and reads Mask ID only from the response', function (): void {
    $evidence = ['token' => 'tok', 'fingerprintEventId' => 'evt', 'browserProbe' => 'sealed', 'siteId' => 'site'];
    foreach (['graphics', 'browser'] as $basis) {
        $exact = $basis === 'graphics';
        $device = ['mask_id' => 'mid_0123456789abcdefghij-_', 'mask_id_basis' => $basis, 'mask_id_exact' => $exact, 'mask_id_times_seen' => 2, 'times_seen' => 1];
        if ($exact) {
            $device['mask_id_browsers'] = ['Chrome', 'Safari'];
        }
        $client = new StubClient(['decision' => 'allow', 'device' => $device]);
        $result = $client->evaluate($evidence + ['maskId' => 'forged', 'mask_id' => 'forged', 'mask_id_times_seen' => 9]);
        assertSameValue($evidence, $client->lastPayload);
        assertSameValue($device['mask_id'], $result->maskId());
        assertSameValue($basis, $result->maskIdBasis());
        assertSameValue($exact, $result->maskIdExact());
        assertSameValue($exact ? ['Chrome', 'Safari'] : [], $result->maskIdBrowsers());
        assertSameValue(2, $result->maskIdTimesSeen());
    }
    foreach ([
        [],
        ['mask_id' => 'mid_short', 'mask_id_basis' => 'unknown', 'mask_id_exact' => 'yes'],
        ['mask_id' => 1, 'mask_id_basis' => [], 'mask_id_exact' => 1, 'mask_id_browsers' => 'Chrome'],
    ] as $device) {
        $result = new EvaluateResult(['device' => $device]);
        assertSameValue(null, $result->maskId());
        assertSameValue(null, $result->maskIdBasis());
        assertSameValue(null, $result->maskIdExact());
        assertSameValue([], $result->maskIdBrowsers());
        assertSameValue(null, $result->maskIdTimesSeen());
    }
    foreach ([0, -1, 1.5, true, '2'] as $invalid) {
        $result = new EvaluateResult(['device' => ['mask_id_times_seen' => $invalid]]);
        assertSameValue(null, $result->maskIdTimesSeen());
    }
});

check('evaluate exposes agent evidence and keeps token requirements', function (): void {
    $agent = ['id' => 'gptbot', 'name' => 'GPTBot', 'provider' => 'OpenAI', 'type' => 'ai_crawler',
        'detection_method' => 'self_declared', 'detection_signals' => ['user_agent']];
    $client = new StubClient(['decision' => 'allow', 'agent' => $agent], 200, false);
    assertSameValue($agent, $client->evaluate(['token' => 'tok', 'userAgent' => 'GPTBot/1.0'])->agent);
    assertThrows('token', function () use ($client): void {
        $client->evaluate(['token' => ' ', 'userAgent' => 'GPTBot/1.0', 'recordAgent' => true]);
    });
});

check('the fixed-list fields are read like the API reads them, and sent in its spelling', function (): void {
    $client = new StubClient(['decision' => 'allow'], 200, false);
    foreach (['checkout', 'account_recovery'] as $action) {
        $client->evaluate(['token' => 'tok', 'event' => $action]);
        assertSameValue(['token' => 'tok', 'event' => $action], $client->lastPayload);
    }
    $client->evaluate(['token' => 'tok', 'fingerprintEventId' => 'evt', 'event' => ' Password_Change ', 'reason' => 'FORGOT',
        'verificationType' => 'Security_Key', 'verifiedEvent' => 'SignUp']);
    assertSameValue(['token' => 'tok', 'fingerprintEventId' => 'evt', 'event' => 'password_change', 'reason' => 'forgot',
        'verificationType' => 'security_key', 'verifiedEvent' => 'signup'], $client->lastPayload);
});

check('a value the API would ignore or misread is refused before anything is sent', function (): void {
    $cases = [
        [['event' => 'signin'], 'event must be one of login, signup, password_change, verification, logout, account_change, checkout, account_recovery.'],
        [['event' => 42], 'event must be one of'],
        [['event' => 'login', 'reason' => 'expired'], 'reason must be one of user, forgot, forced.'],
        [['event' => 'verification', 'verificationType' => 'totp'], 'verificationType must be one of email, sms, phone_call, app, push, security_key, captcha'],
        [['event' => 'verification', 'verifiedEvent' => 'checkout'], 'verifiedEvent must be one of login, signup, password_change, account_change'],
        [['event' => 'login', 'loginSucceeded' => 'true'], 'loginSucceeded must be true or false'],
        [['event' => 'password_change', 'succeeded' => 1], 'succeeded must be true or false'],
        [['tz' => 3], 'tz must be a string'],
        [['phone' => 4420794609], 'phone must be a string'],
        [['event' => 'login', 'userAgent' => ['Mozilla']], 'userAgent must be a string'],
        [['recordAgent' => 1], 'recordAgent must be true or false'],
        [['agentRequest' => 'bad'], 'agentRequest must be an array'],
        [['agentRequest' => ['host' => 'shop.example']], 'agentRequest.signatureAgent'],
        [['agentRequest' => ['host' => "a\nb"]], 'agentRequest.host'],
        [['event' => 'login', 'ip' => ['81.20.33.4']], 'ip must be a string'],
        [['event' => 'login', 'sessionId' => str_repeat('x', 257)], 'sessionId must be a string or an int of at most 256 characters'],
        [['event' => 'login', 'sessionId' => 1.5], 'sessionId must be'],
        [['event' => 'login', 'sessionId' => true], 'sessionId must be'],
    ];
    foreach ($cases as [$extra, $message]) {
        $client = new StubClient(['decision' => 'allow'], 200, false);
        assertThrows($message, function () use ($client, $extra): void {
            $client->evaluate(['token' => 'tok', 'fingerprintEventId' => 'evt'] + $extra);
        });
        assertSameValue(null, $client->lastMethod, 'nothing sent for ' . json_encode($extra));
    }
    $client = new StubClient(['decision' => 'allow'], 200, false);
    $client->evaluate(['token' => 'tok', 'fingerprintEventId' => 'evt', 'event' => 'login', 'sessionId' => str_repeat('é', 256)]);
    assertSameValue('POST', $client->lastMethod, '256 characters (not bytes) is still fine');
});

check('the four account events go without a token; a login, a signup and a plain check still need one', function (): void {
    foreach (['password_change', 'verification', 'logout', 'account_change'] as $event) {
        $client = new StubClient(['decision' => 'allow'], 200, false);
        $client->evaluate(['event' => $event, 'accountId' => 'u_42']);
        assertSameValue(['accountId' => 'u_42', 'event' => $event], $client->lastPayload, $event . ': sent without token');
        $client->evaluate(['event' => $event, 'accountId' => 'u_42', 'token' => 'tok']);
        assertSameValue(['token' => 'tok', 'accountId' => 'u_42', 'event' => $event], $client->lastPayload, $event . ': with a token');
        assertThrows('token (client-side Sentinel token) must be a string', function () use ($client, $event): void {
            $client->evaluate(['event' => $event, 'accountId' => 'u_42', 'token' => 12345]);
        });
    }
    foreach ([['event' => 'login', 'accountId' => 'u'], ['event' => 'signup', 'accountId' => 'u'], [], ['accountId' => 'u'], ['event' => 'login', 'token' => '']] as $input) {
        $client = new StubClient(['decision' => 'allow'], 200, false);
        assertThrows('token (client-side Sentinel token) is required (only the account events password_change, verification, logout and account_change can be sent without it)',
            function () use ($client, $input): void {
                $client->evaluate($input);
            });
        assertSameValue(null, $client->lastMethod, 'nothing sent for ' . json_encode($input));
    }
});

// 0.3.2: the API reads a token that is blank after JavaScript's trim() as no
// token and answers a degraded allow; a visitor who sent a space turned the
// refusal of a missing token into that allow.
check('a token that is only whitespace counts as missing; a real token is sent unchanged', function (): void {
    $blanks = [' ', "\t\n", "\u{00A0}", "\u{FEFF}", "\u{2028}", "\u{3000}",
        " \u{00A0}\t\u{FEFF}\r\n\x0B\f\u{1680}\u{2000}\u{200A}\u{202F}\u{205F} "];
    foreach ($blanks as $token) {
        foreach ([['token' => $token, 'fingerprintEventId' => 'evt'], ['token' => $token, 'event' => 'login', 'accountId' => 'u']] as $input) {
            $client = new StubClient(['decision' => 'allow', 'degraded' => true], 200, false);
            assertThrows('token (client-side Sentinel token) is required', function () use ($client, $input): void {
                $client->evaluate($input);
            });
            assertThrows('token (client-side Sentinel token) is required', function () use ($client, $input): void {
                $client->shouldBlock($input);
            });
            assertSameValue(null, $client->lastMethod, 'nothing sent for ' . json_encode($token));
        }
    }
    // An account event may go without the token: a blank one is left out, as none.
    $client = new StubClient(['decision' => 'allow'], 200, false);
    $client->evaluate(['event' => 'logout', 'accountId' => 'u_42', 'token' => " \u{00A0}"]);
    assertSameValue(['accountId' => 'u_42', 'event' => 'logout'], $client->lastPayload);
    // A token the API reads as a token goes as given: padded, or a character
    // JavaScript's trim() keeps (PHP's trim() would drop the NUL).
    foreach ([' tok ', "\u{200B}", "\u{180E}", "\u{0085}", "\x1C", "\0"] as $token) {
        $client->evaluate(['token' => $token, 'fingerprintEventId' => 'evt']);
        assertSameValue($token, $client->lastPayload['token'] ?? null, 'sent as given: ' . json_encode($token));
    }
});

check('a check without fingerprintEventId warns once per process, without the key, and the option turns it off', function (): void {
    resetMissingBrowserPartWarning();
    $client = new StubClient(['decision' => 'allow']);
    $client->evaluate(['token' => 'eyJ.live.token', 'email' => 'visitor@example.com', 'ip' => '81.20.33.4']);
    $client->evaluate(['token' => 'eyJ.live.token']);
    $other = new StubClient(['decision' => 'allow']);
    $other->evaluate(['token' => 'eyJ.live.token', 'fingerprintEventId' => '']);
    assertSameValue(1, count($client->warnings), 'one line');
    assertSameValue([], $other->warnings, 'once per process, not per client');
    $line = $client->warnings[0];
    assertTrue(strpos($line, 'sent without fingerprintEventId') !== false, $line);
    assertTrue(strpos($line, 'keep the script on the page with your form and forward its sentinel_fp field (or the fingerprintEventId from Sentinel.collect()) as fingerprintEventId') !== false, $line);
    assertTrue(strpos($line, 'new \Sentinel\Client(warnMissingBrowserPart: false) or $client->warnMissingBrowserPart(false) turns it off') !== false, $line);
    foreach (['sk_live_stub', 'eyJ.live.token', 'visitor@example.com', '81.20.33.4'] as $secret) {
        assertTrue(strpos($line, $secret) === false, 'the warning never carries ' . $secret);
    }

    resetMissingBrowserPartWarning();
    $off = new StubClient(['decision' => 'allow'], 200, false);
    $off->evaluate(['token' => 'eyJ.live.token']);
    $fluent = (new StubClient(['decision' => 'allow']))->warnMissingBrowserPart(false);
    $fluent->evaluate(['token' => 'eyJ.live.token']);
    assertSameValue([], array_merge($off->warnings, $fluent->warnings), 'the constructor and warnMissingBrowserPart(false)');

    $quiet = new StubClient(['decision' => 'allow']);
    $quiet->evaluate(['token' => 'eyJ.live.token', 'fingerprintEventId' => 'evt']);
    $quiet->evaluate(['token' => 'test_vpn']);
    foreach (['password_change', 'verification', 'logout', 'account_change'] as $event) {
        $quiet->evaluate(['event' => $event, 'accountId' => 'u']);
    }
    assertThrows('token', function () use ($quiet): void {
        $quiet->evaluate(['event' => 'login']);
    });
    assertSameValue([], $quiet->warnings, 'the browser part, a test token, account events, a refused call');

    $later = new StubClient(['decision' => 'allow']);
    $later->evaluate(['token' => 'eyJ.live.token', 'event' => 'login', 'accountId' => 'u']);
    assertSameValue(1, count($later->warnings), 'turned off elsewhere, still not used up');
});

check('the warning goes to PHP\'s error log, nowhere else', function (): void {
    resetMissingBrowserPartWarning();
    $log = tempnam(sys_get_temp_dir(), 'sntl');
    $previous = ini_set('error_log', $log);
    $client = new class (['decision' => 'allow']) extends Client {
        /** @var array<string,mixed> */
        private $answer;
        /** @param array<string,mixed> $answer */
        public function __construct(array $answer)
        {
            parent::__construct('sk_live_error_log_key');
            $this->answer = $answer;
        }
        protected function request(string $method, string $path, ?array $payload): array
        {
            return $this->answer;
        }
    };
    ob_start();
    $client->evaluate(['token' => 'eyJ.live.token']);
    $printed = ob_get_clean();
    ini_set('error_log', $previous === false ? '' : $previous);
    $written = (string) file_get_contents($log);
    unlink($log);
    assertSameValue('', $printed, 'nothing printed into the page');
    assertSameValue(1, substr_count($written, 'Sentinel: a check was sent without fingerprintEventId'), $written);
    assertTrue(strpos($written, 'sk_live_error_log_key') === false, 'no key in the log');
});

check('setupStatus GETs /v1/setup with no body and returns the answer as is', function (): void {
    $answer = [
        'status' => 'missing_device', 'complete' => true, 'message' => 'A check arrived, but the browser part is missing.',
        'next_step' => 'Send sentinel_fp as fingerprintEventId.', 'last_check_at' => '2026-10-27T10:00:00.000Z',
        'complete_checks' => 1, 'last_complete_at' => '2026-10-27T09:51:00.000Z',
        'website' => ['confirmed' => true, 'origin' => 'https://shop.example'],
        'script_seen' => ['origin' => 'https://shop.example', 'at' => '2026-10-27T09:59:00.000Z', 'verified' => false],
        'site_id' => 'site_0123456789abcdef', 'key_type' => 'live', 'docs' => 'https://maskbreak.com/integrate.md', 'future_field' => 1,
    ];
    $client = new StubClient($answer);
    assertSameValue($answer, $client->setupStatus());
    assertSameValue('GET', $client->lastMethod);
    assertSameValue('/v1/setup', $client->lastPath);
    assertSameValue(null, $client->lastPayload);
    $refused = new StubClient(['error' => 'Invalid API Key.'], 401);
    assertThrows('API returned 401', function () use ($refused): void {
        $refused->setupStatus();
    });
});

check('legacy phone numbers stay out of requests while email and phone_call verification work', function (): void {
    $client = new StubClient(['decision' => 'allow'], 200, false);
    $expected = ['email' => 'a@example.com', 'event' => 'verification', 'verificationType' => 'phone_call'];
    $client->evaluate($expected + ['phone' => '+44 20 7946 0958']);
    assertSameValue($expected, $client->lastPayload);
});

check('a current login reports the disposable-domain result without provider scores', function (): void {
    $email = ['disposable' => true, 'checked' => false, 'why' => 'not_available'];
    $client = new StubClient(['decision' => 'review', 'reasons' => ['disposable_email'], 'email' => $email], 200, false);
    $result = $client->evaluate(['token' => 'tok', 'event' => 'login', 'loginSucceeded' => false,
        'accountId' => 'u', 'email' => 'a@example.com']);
    assertSameValue($email, $result->email);
    assertSameValue(true, $result->isDisposableEmail());
    assertSameValue([null, null, null], [$result->accountTakeover, $result->accountEvent, $result->phone]);
});

check('historical answer fields land on the result', function (): void {
    $result = new EvaluateResult([
        'decision' => 'review', 'reasons' => ['account_takeover_risk', 'phone_high_risk'], 'degraded' => true,
        'account_takeover' => ['checked' => true, 'score' => 91, 'risk' => 'high', 'signals' => ['new_location']],
        'email' => ['disposable' => false, 'checked' => false, 'why' => 'quota'],
        'phone' => ['checked' => true, 'score' => 89, 'risk' => 'high', 'signals' => ['invalid']],
        'timezone' => ['reported' => 'Europe/Tallinn', 'country' => 'EE', 'matches_ip' => true, 'checked' => true],
        'device_evidence' => 'not_sent', 'evidence' => ['network_age_s' => 3], 'rule_matched' => ['vpn'], 'evaluated_in_ms' => 28,
    ]);
    assertSameValue(['checked' => true, 'score' => 91, 'risk' => 'high', 'signals' => ['new_location']], $result->accountTakeover);
    assertSameValue(['disposable' => false, 'checked' => false, 'why' => 'quota'], $result->email);
    assertSameValue(89, $result->phone['score']);
    assertSameValue('EE', $result->timezone['country']);
    assertSameValue(true, $result->degraded);
    assertSameValue('not_sent', $result->deviceEvidence);
    assertSameValue(['network_age_s' => 3], $result->evidence);
    assertSameValue(['vpn'], $result->ruleMatched);
    assertSameValue(null, $result->exceptionMatched);
    assertSameValue(28, $result->evaluatedInMs);
    assertSameValue(null, $result->accountEvent);
    $logout = new EvaluateResult(['decision' => 'allow', 'account_event' => ['event' => 'logout', 'recorded' => true]]);
    assertSameValue(['event' => 'logout', 'recorded' => true], $logout->accountEvent);
    assertSameValue([null, null, null, false, false, false], [$logout->accountTakeover, $logout->phone, $logout->timezone,
        $logout->degraded, $logout->sandbox, $logout->sample]);
    $sandbox = new EvaluateResult(['decision' => 'allow', 'sandbox' => true]);
    assertSameValue(true, $sandbox->sandbox);
    assertSameValue(true, $sandbox->isBlocked(), 'a sandbox answer still counts as blocked');
});

check('the client says 0.4.1', function (): void {
    assertSameValue('0.4.1', Client::VERSION);
});

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
