<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * Sentinel PHP SDK — thin, dependency-free wrapper around the Sentinel fraud
 * detection API at https://maskbreak.com/v1/evaluate.
 *
 * Usage:
 *
 *     $sentinel = new \Sentinel\Client();   // reads MASKBREAK_API_KEY from the env
 *     try {
 *         $result = $sentinel->evaluate([
 *             'token'              => $_POST['monocle'] ?? '',
 *             'fingerprintEventId' => $_POST['sentinel_fp'] ?? '',
 *         ]);
 *     } catch (\Sentinel\SentinelException $e) {
 *         $result = null;   // no token, or the call failed: your fallback here
 *     }
 *     if ($result !== null && $result->isBlocked()) {
 *         http_response_code(403);
 *         exit;
 *     }
 *
 * Transport is cURL when the extension is present and a stream context
 * otherwise, so the package installs cleanly on shared hosting with no
 * dependencies of its own.
 */
class Client
{
    public const VERSION = '0.5.0';

    private const DEFAULT_ENDPOINT = 'https://maskbreak.com';
    private const DEFAULT_TIMEOUT = 5.0;

    /** Action labels recorded with a check. Reject unknown names before sending. */
    private const EVENTS = ['login', 'signup', 'password_change', 'verification', 'logout', 'account_change', 'checkout', 'account_recovery'];

    /**
     * Account events a server reports on its own, often with no page in front
     * of it: the API records them without the visit's network token. A login
     * and a signup are visits and still need the token.
     */
    private const TOKENLESS_EVENTS = ['password_change', 'verification', 'logout', 'account_change'];

    private const CHOICES = [
        'event' => self::EVENTS,
        'reason' => ['user', 'forgot', 'forced'],
        'verificationType' => ['email', 'sms', 'phone_call', 'app', 'push', 'security_key', 'captcha'],
        'verifiedEvent' => ['login', 'signup', 'password_change', 'account_change'],
    ];

    /** Only JSON booleans are accepted here. */
    private const BOOLEANS = ['loginSucceeded', 'succeeded', 'recordAgent'];

    /** The API reads these only when they are strings. */
    private const STRINGS = ['tz', 'userAgent', 'ip', 'browserProbe', 'siteId'];

    private const MAX_SESSION_ID = 256;
    private const ATTEMPT = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D';
    private const SIGNUP_BROWSERS = [
        'iphone_safari', 'ios_safari', 'ios_chrome', 'ios_other', 'android_chrome',
        'android_other', 'chrome', 'safari', 'firefox', 'other',
    ];

    /**
     * Visitors control the token. Match JavaScript's trim() when checking for
     * a blank value. PHP's trim() misses U+00A0 and U+FEFF and strips NUL,
     * which the API accepts as a token.
     */
    private const BLANK_TOKEN = '/\A[\x{0009}-\x{000D}\x{0020}\x{00A0}\x{1680}\x{2000}-\x{200A}'
        . '\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]*\z/u';

    /**
     * Checks that arrive without the browser part (the dashboard's
     * missing_device) are a broken integration that is easy to miss. Never
     * carries the key or anything about the visitor.
     */
    private const MISSING_BROWSER_PART = 'Sentinel: a check was sent without fingerprintEventId, so Maskbreak checks it '
        . 'without the browser part (device checks for automation, fake browsers and emulators are skipped): keep the script on the page '
        . 'with your form and forward its sentinel_fp field (or the fingerprintEventId from Sentinel.collect()) as '
        . 'fingerprintEventId. Shown once per process; new \Sentinel\Client(warnMissingBrowserPart: false) or '
        . '$client->warnMissingBrowserPart(false) turns it off.';

    /** @var bool Whether this process has written the missing-browser-part warning. */
    private static $missingBrowserPartWarned = false;

    /** @var string */
    private $apiKey;

    /** @var string */
    private $endpoint;

    /** @var float Per-request timeout in seconds. */
    private $timeout;

    /** @var bool Let shouldBlock(), isBlocked() and isSuspicious() pass test, sandbox and sample answers. */
    private $allowTestResults;

    /** @var bool Write the one-time missing-browser-part warning (0.3.0). */
    private $warnMissingBrowserPart;

    /**
     * @param string|null $apiKey  Your API key (starts with sk_live_). Falls back to
     *                             the MASKBREAK_API_KEY env var, then the older
     *                             SENTINEL_KEY, then SENTINEL_API_KEY.
     * @param string      $endpoint Override the API base URL (for tests).
     * @param float       $timeout  Per-request timeout, seconds.
     * @param bool        $allowTestResults Only for your own test runs: since 0.2.0
     *                             a test, sandbox or sample answer counts as blocked
     *                             (since 0.3.2 also as suspicious; the fixed test
     *                             tokens are public, so a visitor can send one);
     *                             true lets it through.
     * @param bool        $warnMissingBrowserPart False turns off the one-time line in
     *                             PHP's error log for a check sent without
     *                             fingerprintEventId (since 0.3.0). On PHP 7.4, which
     *                             has no named arguments, warnMissingBrowserPart(false)
     *                             does the same.
     *
     * @throws SentinelException when no key can be resolved, or it holds a space or
     *                           a control character (the key is never echoed).
     */
    public function __construct(
        ?string $apiKey = null,
        string $endpoint = self::DEFAULT_ENDPOINT,
        float $timeout = self::DEFAULT_TIMEOUT,
        bool $allowTestResults = false,
        bool $warnMissingBrowserPart = true
    ) {
        if ($apiKey === null || $apiKey === '') {
            // MASKBREAK_API_KEY is the name every doc surface uses. SENTINEL_KEY
            // and SENTINEL_API_KEY are older names, still read so existing
            // installs keep working; the first non-empty one wins.
            $apiKey = '';
            foreach (['MASKBREAK_API_KEY', 'SENTINEL_KEY', 'SENTINEL_API_KEY'] as $name) {
                $fromEnv = getenv($name);
                if ($fromEnv !== false && $fromEnv !== '') {
                    $apiKey = $fromEnv;
                    break;
                }
            }
        }

        // Trimmed: a key read from a file or a secret often ends in a line break.
        $apiKey = trim($apiKey);
        if ($apiKey === '') {
            throw new SentinelException(
                'Sentinel: api key is required. Pass it explicitly or set MASKBREAK_API_KEY '
                . '(the older SENTINEL_KEY still works). '
                . 'Get one free at https://maskbreak.com/signup'
            );
        }
        // A line break inside would start a header of its own in the stream
        // fallback; never echo the value.
        if (preg_match('/[\s\x00-\x1f\x7f]/', $apiKey)) {
            throw new SentinelException(
                'Sentinel: the API key contains a space, a line break or another control character. '
                . 'Copy it again from the dashboard (Settings, API keys).'
            );
        }

        $this->apiKey = $apiKey;
        $this->endpoint = rtrim($endpoint, '/');
        $this->timeout = $timeout;
        $this->allowTestResults = $allowTestResults;
        $this->warnMissingBrowserPart = $warnMissingBrowserPart;
    }

    /**
     * Turn the one-time missing-browser-part warning on or off (since 0.3.0):
     * the constructor's $warnMissingBrowserPart, for code that does not pass
     * every argument before it (PHP 7.4 has no named arguments).
     *
     *     $sentinel = (new \Sentinel\Client())->warnMissingBrowserPart(false);
     */
    public function warnMissingBrowserPart(bool $on): self
    {
        $this->warnMissingBrowserPart = $on;
        return $this;
    }

    /**
     * Evaluate a visitor session for fraud signals.
     *
     * Every key but `token` is optional and sent only when given (not null or
     * ''), under the same name. A value the API would ignore or misread (an
     * unknown `event`, a `loginSucceeded` that is not a bool, ...) throws a
     * SentinelException before anything is sent.
     *
     * @param array<string,mixed> $input {
     *     @var string      $token              Client-side token from the frontend SDK. Required, except
     *                                          for the account events password_change, verification,
     *                                          logout and account_change (0.3.0). A token that is only
     *                                          whitespace counts as missing, as the API reads it (0.3.2).
     *     @var string      $fingerprintEventId Result of the device check (sentinel_fp in a form). Without it
     *                                          the check has no browser part, and the SDK writes one
     *                                          line to PHP's error log (see warnMissingBrowserPart).
     *     @var string|int  $accountId          Optional account id, from your server-side session — enables
     *                                          multi-accounting detection and, with a live key, the
     *                                          `account` object (account network).
     *     @var string      $email              Optional signup email for the disposable-domain check.
     *     @var string      $tz                 The visitor's IANA time zone (`tz` from Sentinel.collect(),
     *                                          or the form's sentinel_tz field). Adds `timezone` (0.3.0).
     *     @var string      $phone              Deprecated. Accepted for compatibility and never sent.
     *     @var string      $event              Action label (login, signup, password_change,
     *                                          verification, logout, account_change, checkout or account_recovery).
     *     @var string      $attemptId          Registered UUID v4 for this signup, login or checkout.
     *     @var array{browser:string,waitMs:int} $signupTiming Optional signup form timing.
     *     @var bool        $loginSucceeded     With event login: whether the credential was right.
     *     @var bool        $succeeded          Outcome of a login, password change or verification.
     *                                          Takes precedence over loginSucceeded.
     *     @var string|int  $sessionId          Session identifier forwarded for compatibility (at most 256 characters).
     *     @var string      $userAgent          The visitor's original User-Agent header.
     *     @var array       $agentRequest       Original host, signatureAgent, signatureInput and signature,
     *                                          optionally method and path, all strings.
     *     @var bool        $recordAgent        Count and record an otherwise silent tokenless agent match.
     *     @var string      $ip                 Visitor IP forwarded for compatibility. Does not determine the network verdict.
     *     @var string      $reason             Password-change reason forwarded for compatibility (user, forgot or forced).
     *     @var string      $verificationType   Verification method forwarded for compatibility
     *                                          (email, sms, phone_call, app, push, security_key or captcha).
     *     @var string      $verifiedEvent      Verified action forwarded for compatibility
     *                                          (login, signup, password_change or account_change).
     * }
     *
     * @throws SentinelException on a missing, empty or whitespace-only token (outside the four
     *                           account events), a value the API would ignore or misread, network
     *                           failure, timeout, or non-2xx.
     */
    public function evaluate(array $input): EvaluateResult
    {
        // Fixed lists first: the event decides whether the token may be left out.
        $picked = [];
        foreach (self::CHOICES as $name => $allowed) {
            if (!self::given($input[$name] ?? null)) {
                continue;
            }
            $value = is_string($input[$name]) ? strtolower(trim($input[$name])) : null;
            if ($value === null || !in_array($value, $allowed, true)) {
                throw new SentinelException(
                    'Sentinel::evaluate: ' . $name . ' must be one of ' . implode(', ', $allowed) . '.'
                );
            }
            $picked[$name] = $value;
        }

        $accountEvent = isset($picked['event']) && in_array($picked['event'], self::TOKENLESS_EVENTS, true);
        $token = $input['token'] ?? null;
        if (is_string($token) && preg_match(self::BLANK_TOKEN, $token) === 1) {
            $token = null;   // the API reads it as no token; a real token is sent unchanged
        }
        if (!self::given($token) && !$accountEvent) {
            throw new SentinelException(
                'Sentinel::evaluate: token (client-side Sentinel token) is required (only the account events '
                . 'password_change, verification, logout and account_change can be sent without it)'
            );
        }
        if (self::given($token) && !is_string($token)) {
            throw new SentinelException('Sentinel::evaluate: token (client-side Sentinel token) must be a string');
        }

        $payload = [];
        if (self::given($token)) {
            $payload['token'] = $token;
        }
        foreach (['fingerprintEventId', 'accountId', 'email'] as $key) {
            if (isset($input[$key]) && $input[$key] !== '') {
                $payload[$key] = $input[$key];
            }
        }
        // Retain legacy validation without sending phone numbers.
        if (self::given($input['phone'] ?? null) && !is_string($input['phone'])) {
            throw new SentinelException('Sentinel::evaluate: phone must be a string.');
        }
        foreach (self::STRINGS as $key) {
            if (!self::given($input[$key] ?? null)) {
                continue;
            }
            if (!is_string($input[$key])) {
                throw new SentinelException('Sentinel::evaluate: ' . $key . ' must be a string.');
            }
            $payload[$key] = $input[$key];
        }
        if (self::given($input['agentRequest'] ?? null)) {
            $request = $input['agentRequest'];
            if (!is_array($request)) {
                throw new SentinelException('Sentinel::evaluate: agentRequest must be an array.');
            }
            // Copy only Web Bot Auth components, never cookies or authorization headers.
            foreach (['host', 'signatureAgent', 'signatureInput', 'signature', 'method', 'path'] as $name) {
                $value = $request[$name] ?? null;
                if (($name === 'method' || $name === 'path') && !self::given($value)) {
                    continue;
                }
                if (!is_string($value) || trim($value) === '' || strpbrk($value, "\r\n") !== false) {
                    throw new SentinelException('Sentinel::evaluate: agentRequest.' . $name . ' must be a non-empty, single-line string.');
                }
                $payload['agentRequest'][$name] = $value;
            }
        }
        if (isset($picked['event'])) {
            $payload['event'] = $picked['event'];
        }
        foreach (self::BOOLEANS as $key) {
            if (!self::given($input[$key] ?? null)) {
                continue;
            }
            if (!is_bool($input[$key])) {
                throw new SentinelException('Sentinel::evaluate: ' . $key . ' must be true or false.');
            }
            $payload[$key] = $input[$key];
        }
        if (self::given($input['sessionId'] ?? null)) {
            $id = $input['sessionId'];
            if (!(is_string($id) || is_int($id)) || self::charCount(trim((string) $id)) > self::MAX_SESSION_ID) {
                throw new SentinelException(
                    'Sentinel::evaluate: sessionId must be a string or an int of at most ' . self::MAX_SESSION_ID
                    . ' characters; for a longer session value, send a shorter ID for the session (a hash of it, for example).'
                );
            }
            $payload['sessionId'] = $id;
        }
        if (self::given($input['projectId'] ?? null)) {
            $pid = $input['projectId'];
            if (!is_int($pid) || $pid < 1) {
                throw new SentinelException('Sentinel::evaluate: projectId must be a positive integer.');
            }
            $payload['projectId'] = $pid;
        }
        if (self::given($input['attemptId'] ?? null)) {
            $attempt = $input['attemptId'];
            if (!is_string($attempt) || !preg_match(self::ATTEMPT, $attempt) ||
                !in_array($picked['event'] ?? null, ['signup', 'login', 'checkout'], true)) {
                throw new SentinelException('Sentinel::evaluate: attemptId requires a registered UUID v4 and its signup, login or checkout event.');
            }
            $payload['attemptId'] = $attempt;
        }
        if (self::given($input['signupTiming'] ?? null)) {
            $timing = $input['signupTiming'];
            if (($picked['event'] ?? null) !== 'signup' || !is_array($timing) ||
                !in_array($timing['browser'] ?? null, self::SIGNUP_BROWSERS, true) ||
                !is_int($timing['waitMs'] ?? null) || $timing['waitMs'] < 0 || $timing['waitMs'] > 9007199254740991) {
                throw new SentinelException('Sentinel::evaluate: signupTiming requires a signup event, browser family and nonnegative integer waitMs.');
            }
            $payload['signupTiming'] = ['browser' => $timing['browser'], 'waitMs' => $timing['waitMs']];
        }
        $payload += $picked;

        // Account events may come from server code with no page in front of
        // them, and the fixed test_* tokens never carry a browser part;
        // anything else without it is a broken integration, said once.
        if ($this->warnMissingBrowserPart && !$accountEvent && !self::given($input['fingerprintEventId'] ?? null)
            && !(is_string($token) && strncmp($token, 'test_', 5) === 0)) {
            $this->warnMissingBrowserPartOnce();
        }

        $data = $this->request('POST', '/v1/evaluate', $payload);
        if (!isset($data['decision']) || !in_array($data['decision'], ['allow', 'review', 'block'], true)) {
            throw new SentinelException('Sentinel: invalid or missing evaluation decision', null, $data);
        }
        return new EvaluateResult($data, $this->allowTestResults);
    }

    /**
     * Whether your integration's checks arrive complete, and what to fix next
     * (GET /v1/setup, since 0.3.0).
     *
     * A project key checks the latest matching live visit within seven days.
     * For workspace history, complete means any live check was ever complete.
     * The answer is returned as the API sends it.
     *
     * `status` describes the latest check. See “Check your setup” in README.md
     * for the full list of statuses.
     *
     * @return array{status: string, complete: bool, message: string, next_step: string|null,
     *               verification?: array{scope: 'workspace', state: 'unscoped'|'stale'}|array{
     *                   scope: 'form', state: 'pending'|'stale'|'incomplete'|'verified',
     *                   project_id: int|null, event: 'signup'|'login'|'checkout'|null, origin: string|null},
     *               last_check_at: string|null, complete_checks: int, last_complete_at: string|null,
     *               website: array{confirmed: bool, origin: string|null},
     *               script_seen: array{origin: string, at: string, verified?: false}|null, site_id: string|null,
     *               key_type: string, docs: string}
     *
     * @throws SentinelException on network failure, timeout, or non-2xx.
     */
    public function setupStatus(): array
    {
        return $this->request('GET', '/v1/setup', null);
    }

    /**
     * Convenience helper: true when the session should be refused.
     *
     * Defaults to the API's own `decision === 'block'`, which honors dashboard
     * rules and allow-pins. Pass a predicate to apply your own policy, e.g.
     * `fn($r) => $r->isSuspicious()` on a withdrawal route.
     *
     * @param array<string,mixed>              $input     Same shape as evaluate().
     * @param callable(EvaluateResult):bool|null $predicate
     *
     * @throws SentinelException
     */
    public function shouldBlock(array $input, ?callable $predicate = null): bool
    {
        $result = $this->evaluate($input);
        // A test, sandbox or sample answer is never a real visitor's verdict.
        if (!$this->allowTestResults && $result->isFixture()) {
            return true;
        }

        return $predicate === null ? $result->isBlocked() : (bool) $predicate($result);
    }

    /**
     * Where the SDK's one warning goes: PHP's error log, through error_log().
     *
     * Not trigger_error(): an E_USER_NOTICE runs through the application's
     * error handler, which Laravel and Symfony (in debug) turn into an
     * exception and WordPress with WP_DEBUG_DISPLAY prints into the page, so a
     * warning could break the very request it is about. error_log() only
     * writes the line to the configured log (stderr from the command line).
     *
     * Protected so tests can capture it.
     */
    protected function warn(string $message): void
    {
        error_log($message);
    }

    /**
     * The missing-browser-part warning, the first time in this process only
     * (PHP-FPM and mod_php start every request afresh, so there it is once per
     * request).
     */
    private function warnMissingBrowserPartOnce(): void
    {
        if (self::$missingBrowserPartWarned) {
            return;
        }
        self::$missingBrowserPartWarned = true;
        $this->warn(self::MISSING_BROWSER_PART);
    }

    /**
     * A key counts as given unless it is missing, null or ''.
     *
     * @param mixed $value
     */
    private static function given($value): bool
    {
        return $value !== null && $value !== '';
    }

    /** Characters (code points) of a UTF-8 string, bytes when it is not valid UTF-8. */
    private static function charCount(string $value): int
    {
        $count = @preg_match_all('/./su', $value);
        return is_int($count) ? $count : strlen($value);
    }

    /**
     * Shared transport: auth header, timeout, JSON handling, error mapping.
     *
     * Protected so tests can stub the network without a live endpoint.
     *
     * @param array<string,mixed>|null $payload Null sends a GET.
     *
     * @return array<string,mixed>
     *
     * @throws SentinelException
     */
    protected function request(string $method, string $path, ?array $payload): array
    {
        $url = $this->endpoint . $path;
        $body = null;

        if ($payload !== null) {
            // A visitor's User-Agent (or a typed email) can hold bytes
            // that are not UTF-8, and plain json_encode() refuses the whole
            // payload then: such a request would answer an exception instead
            // of a check (0.3.0). Those bytes become U+FFFD instead.
            $body = json_encode($payload, JSON_INVALID_UTF8_SUBSTITUTE);
            if ($body === false) {
                throw new SentinelException('Sentinel: could not encode request payload as JSON');
            }
        }

        $headers = [
            'Authorization: Bearer ' . $this->apiKey,
            'Accept: application/json',
            'User-Agent: sentinel-php/' . self::VERSION,
        ];
        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
        }

        if (function_exists('curl_init')) {
            [$status, $raw] = $this->sendWithCurl($method, $url, $headers, $body);
        } else {
            [$status, $raw] = $this->sendWithStream($method, $url, $headers, $body);
        }

        $isObject = is_object(json_decode($raw));
        if (!$isObject) {
            if ($status < 200 || $status >= 300) {
                throw new SentinelException('Sentinel: API returned ' . $status . ' with an unreadable error response', $status);
            }
            throw new SentinelException('Sentinel: expected a valid JSON object', $status);
        }
        $decoded = json_decode($raw, true);

        if ($status < 200 || $status >= 300) {
            $detail = isset($decoded['error']) && is_string($decoded['error'])
                ? ' — ' . $decoded['error']
                : '';
            throw new SentinelException(
                'Sentinel: API returned ' . $status . $detail,
                $status,
                $decoded
            );
        }

        return $decoded;
    }

    /**
     * @param list<string> $headers
     *
     * @return array{0:int,1:string}
     *
     * @throws SentinelException
     */
    private function sendWithCurl(string $method, string $url, array $headers, ?string $body): array
    {
        $ch = curl_init();
        if ($ch === false) {
            throw new SentinelException('Sentinel: could not initialise cURL');
        }

        curl_setopt($ch, CURLOPT_URL, $url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        // Connecting can use the entire request timeout.
        curl_setopt($ch, CURLOPT_TIMEOUT_MS, (int) round($this->timeout * 1000));
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT_MS, (int) round($this->timeout * 1000));
        // Never negotiate these down. An API key travels in the header.
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }

        $raw = curl_exec($ch);
        if ($raw === false) {
            $error = curl_error($ch);
            $errno = curl_errno($ch);
            $this->closeCurl($ch);
            if ($errno === CURLE_OPERATION_TIMEOUTED) {
                throw new SentinelException(
                    'Sentinel: request timed out after ' . $this->timeout . 's'
                );
            }
            throw new SentinelException('Sentinel: network error — ' . $error);
        }

        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $this->closeCurl($ch);

        return [$status, (string) $raw];
    }

    /**
     * Release a cURL handle without tripping a deprecation on modern PHP.
     *
     * curl_close() has been a no-op since 8.0 (the handle is freed when the
     * object goes out of scope) and emits a deprecation notice from 8.5. On 7.4
     * the handle is a resource and the call still matters, so it stays there —
     * without this guard the SDK writes a notice to the host's error log on
     * every single request.
     *
     * @param mixed $ch
     */
    private function closeCurl($ch): void
    {
        if (PHP_VERSION_ID < 80000) {
            curl_close($ch);
        }
    }

    /**
     * cURL-free fallback for hosts that ship without the extension.
     *
     * @param list<string> $headers
     *
     * @return array{0:int,1:string}
     *
     * @throws SentinelException
     */
    private function sendWithStream(string $method, string $url, array $headers, ?string $body): array
    {
        $context = stream_context_create([
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headers),
                'content' => $body ?? '',
                'timeout' => $this->timeout,
                // PHP puts a chunked answer together itself, and its wait for the next chunk
                // starts again each time. HTTP/1.0 has no chunks, so the limit below holds.
                'protocol_version' => 1.0,
                'ignore_errors' => true,   // read the body on 4xx/5xx instead of failing
                'follow_location' => 0,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);

        $ends = hrtime(true) / 1e9 + $this->timeout;
        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            throw new SentinelException('Sentinel: network error — request to ' . $url . ' failed');
        }

        try {
            $raw = '';
            do {
                // PHP starts its limit again with every packet. Each one only gets the time that is left.
                $left = max(0.001, $ends - hrtime(true) / 1e9);
                stream_set_timeout($stream, (int) $left, (int) (fmod($left, 1) * 1e6));
                $part = @fread($stream, 65536);
                $metadata = stream_get_meta_data($stream);
                if (!empty($metadata['timed_out']) || ($part !== '' && hrtime(true) / 1e9 > $ends)) {
                    throw new SentinelException('Sentinel: request timed out after ' . $this->timeout . 's');
                }
                if ($part === false) {
                    throw new SentinelException('Sentinel: could not read HTTP response body');
                }
                $raw .= $part;
            } while (!feof($stream));
            // Per-stream headers work on PHP 7.4 through 8.5 without the
            // deprecated, scope-sensitive $http_response_header variable.
            $responseHeaders = $metadata['wrapper_data'] ?? null;
        } finally {
            fclose($stream);
        }

        $status = 0;
        if (is_array($responseHeaders)) {
            foreach ($responseHeaders as $line) {
                if (preg_match('#^HTTP/\S+\s+(\d{3})#', (string) $line, $m) === 1) {
                    $status = (int) $m[1];   // last wins, so redirects report the final hop
                }
            }
        }
        if ($status === 0) {
            throw new SentinelException('Sentinel: could not read HTTP status from response');
        }

        return [$status, (string) $raw];
    }
}
