# Maskbreak PHP SDK

Check a form submission or a WooCommerce checkout from PHP. The client uses cURL when available and supports PHP streams on shared hosting.

**PHP 7.4+ · Composer** · [Packagist package](https://packagist.org/packages/sentinelsup/sdk) · [API reference](https://maskbreak.com/api)

## Install

**Upgrading from v0.1.0?** This version sends requests to the former
`sntlhq.com` domain by default. Upgrade to 0.4.2 or newer before using a
live key. Check your endpoint settings and replace any `lookup()` call with
the [visitor check](#quick-start).

```sh
composer require "sentinelsup/sdk:^0.5.0"
```

[First visitor check](#quick-start) · [WooCommerce checkout](examples/woocommerce-checkout.php) · [Test your integration](#testing) · [Integration guide](https://maskbreak.com/integrate.md)

## Quick start

Three steps give you the first complete check, one that carries both the
network token and the browser check. The Maskbreak dashboard's setup uses the
same names.

**1. Add the script to the page with your form.** For a new website, open
[Settings → Projects & sites](https://maskbreak.com/settings?open=projects#api-keys)
and create a project with the exact hostname of the HTTPS page, such as
`signup.yourdomain.com`. Replace `YOUR_SITE_ID` below with the public
`data-site` value from the project's script tag. An already confirmed site
can keep its current tag.

Use an API key from the same workspace on your server only. If you use a
project key, it must belong to that project. Add `class="monocle-enriched"`
to the `<form>` itself. Obtain any required consent before running the script.

```html
<script async src="https://maskbreak.com/assets/sentinel.js" data-site="YOUR_SITE_ID"></script>

<form class="monocle-enriched" method="post" action="/signup.php">
  <!-- your fields; the script adds monocle, sentinel_fp, sentinel_probe and sentinel_tz -->
</form>
```

Your site sends a Content-Security-Policy header? A policy that does not list
Maskbreak's hosts blocks the script: helmet's default policy in Express does,
and so does any `default-src 'self'` policy. Add
[the list](https://maskbreak.com/integrate.md#content-security-policy) to it.
The hidden fields fill in a second or two after the page loads.

**2. Send the check from your server.** One field mapping, whichever way the
browser part sends it:

| Form field | `Sentinel.collect()` returns | Send to the API as |
| --- | --- | --- |
| `monocle` (network token) | `token` | `token` |
| `sentinel_fp` (browser check) | `fingerprintEventId` | `fingerprintEventId` |
| `sentinel_probe` (browser evidence for Mask ID) | `browserProbe` | `browserProbe` |
| `sentinel_tz` (time zone) | `tz` | `tz` (optional; `evaluate()` sends it since 0.3.0) |

Set `event` to `signup` in the server handler. Project setup matches this label
to the form and requires both network and browser evidence on a live check.

Start in watch mode: every submission is checked and logged, a submission with
a missing field included (the dashboard then says which half did not arrive),
and nobody is blocked. `evaluate()` will not send a request without the network
token, so the quick start reports those submissions over plain HTTP:

```php
<?php
require 'vendor/autoload.php';

$sentinel = new \Sentinel\Client();   // reads MASKBREAK_API_KEY from the environment

// Start in watch mode: log Maskbreak's answer and let everyone through.
// When the Visit log looks right, set MASKBREAK_MODE=enforce and redeploy.
$mode = getenv('MASKBREAK_MODE') ?: 'watch';

// evaluate() refuses to send without the network token. In watch mode a
// submission without it is reported anyway, so the dashboard can say so.
function maskbreak_report_without_token(array $fields): ?array
{
    $context = stream_context_create(['http' => [
        'method' => 'POST',
        'timeout' => 5,
        'ignore_errors' => true,
        'header' => 'Authorization: Bearer ' . getenv('MASKBREAK_API_KEY') . "\r\n"
            . "Content-Type: application/json\r\n",
        'content' => json_encode((object) array_filter($fields)),
    ]]);
    $body = @file_get_contents('https://maskbreak.com/v1/evaluate', false, $context);
    $data = is_string($body) ? json_decode($body, true) : null;
    return is_array($data) ? $data : null;
}

// Form fields -> API names. Sentinel.collect() sends JSON with the API names.
$in = json_decode(file_get_contents('php://input') ?: '', true);
$in = is_array($in) ? $in : $_POST;
$token = $in['token'] ?? $in['monocle'] ?? '';
$eventId = $in['fingerprintEventId'] ?? $in['sentinel_fp'] ?? '';
$probe = $in['browserProbe'] ?? $in['sentinel_probe'] ?? '';
$tz = $in['tz'] ?? $in['sentinel_tz'] ?? '';

$decision = null;
try {
    if ($token !== '') {
        $result = $sentinel->evaluate(['event' => 'signup', 'token' => $token, 'fingerprintEventId' => $eventId, 'browserProbe' => $probe, 'tz' => $tz]);
        // A test or sample answer is never a real visitor's verdict: anyone can send a test token.
        // A degraded answer is one the network check could not run for: no verdict either.
        $decision = ($result->isFixture() || $result->degraded) ? null : $result->decision;
    } elseif ($mode !== 'enforce') {
        $decision = maskbreak_report_without_token(['event' => 'signup', 'fingerprintEventId' => $eventId, 'browserProbe' => $probe, 'tz' => $tz])['decision'] ?? null;
    }
} catch (\Sentinel\SentinelException $e) {
    error_log('[maskbreak] check unavailable: ' . $e->getMessage());
    if ($e->getStatus() === 429 && ($e->getBody()['code'] ?? null) === 'monthly_quota_exceeded') {
        $verify = array_map('trim', explode(',', (string) getenv('MASKBREAK_QUOTA_VERIFY_ACTIONS')));
        $decision = in_array('signup', $verify, true) ? 'review' : 'unchecked';
    }
}
error_log('[maskbreak] ' . $mode . ' ' . ($decision ?? 'no answer'));
if ($mode === 'enforce' && $decision !== 'allow' && $decision !== 'unchecked') {
    http_response_code($decision === 'block' ? 403 : 409);
    exit;
}
// Watch mode, or an allow: continue with your existing handler.
```

**3. Submit your form once.** Run your app where you can open the page, on
your computer or on your site, and submit the form once. The first check then
appears in the dashboard (Get started page and Visit log), and
[`$sentinel->setupStatus()`](#check-your-setup) shows setup details for your key.

This is a handler fragment. Route `review` to an explicit verification/review
flow; only `allow` is approval. Keep the API key server-only. Missing device
evidence is not a clean browser result, and `raw['degraded']` describes network
degradation only. The full enforce policy (review, missing evidence, test and
degraded answers) is in [integrate.md](https://maskbreak.com/integrate.md).

Get a key free at [maskbreak.com/signup](https://maskbreak.com/signup) — the Free
plan includes 10,000 visitor checks a month, no card. Keys start with `sk_live_`.

Since v0.1.3, `new \Sentinel\Client()` without a key reads `MASKBREAK_API_KEY`;
the older `SENTINEL_KEY` and `SENTINEL_API_KEY` names are still read as fallbacks.

## What's new

### 0.5.0

- `evaluate()` accepts a registered `attemptId` and optional `signupTiming`.

### 0.4.3

The return type and [setup guide](#check-your-setup) explain when `complete`
describes the latest matching live check and when it covers workspace history.

### 0.4.2

- Without cURL, a slow, chunked response could keep a request open past
  its timeout. The client now requests an unchunked response.
- The WooCommerce example starts a fresh check when a shopper retries
  after a checkout error.

### 0.4.1

- Without the cURL extension, the time limit now holds for the whole answer.
  Before, it started again with every piece of it.
- `maskIdExact()` and `maskIdBrowsers()` read the two newer fields of a
  [Mask ID](#mask-id).

### 0.4.0

- Pass `browserProbe` alongside `token` and `fingerprintEventId` for Mask ID.
  The client also forwards `siteId`, `projectId`, `agentRequest` and `recordAgent`.
- **Breaking change** — remove calls to `lookup()` before upgrading. The standalone
  IP lookup has been retired. For a live visit, call `evaluate()` with the
  browser evidence from that visit.
- The client no longer sends the legacy `phone` field.

### 0.3.3

Use `checkout` or `account_recovery` as the event on a browser-backed check. The Visit log and its CSV export can filter checks by these actions. Set the event from the handler processing the request.

### 0.3.2

- A `token` that is only whitespace (a space, a tab, a line break, U+00A0,
  U+FEFF) counts as missing: `evaluate()` and `shouldBlock()` throw a
  `SentinelException`, as for no token, and nothing is sent. The API reads such
  a token as no token and answers a degraded allow, so a visitor who typed a
  space into the token field turned the refusal of a missing token into an
  allow. A real token is sent unchanged.
- The quick start and the login example hold a degraded answer
  (`$result->degraded`) in enforce mode, as
  [integrate.md](https://maskbreak.com/integrate.md) does: it had no network
  check.
- `$result->isSuspicious()` is `true` for a test, sandbox or sample answer, as
  `isBlocked()` and `shouldBlock()` have been since 0.2.0. A visitor could type
  a public test token such as `test_clean` into your form field and get an
  allow, and `isSuspicious()`, called on the result of `evaluate()`, read that
  answer as clean. A client made with `$allowTestResults = true` lets the
  decision decide, for your own test runs.

### 0.3.0 (2026-10-27)

- Added time zone and sign-in outcomes for account linking.
- A value the API would ignore or misread (an `event` such as `'signin'`, a
  `loginSucceeded` that is not `true` or `false`) throws a
  `SentinelException` before anything is sent, instead of a check that quietly
  runs without it.
- A check sent without `fingerprintEventId` writes one line to PHP's error
  log: such checks have no browser part.
  `new \Sentinel\Client(warnMissingBrowserPart: false)` or
  `$sentinel->warnMissingBrowserPart(false)` turns it off.
- New `$sentinel->setupStatus()` (`GET /v1/setup`) says whether your checks
  arrive complete and what to fix.
- `EvaluateResult` gains `timezone`, `degraded`, `sandbox`, `sample`, `deviceEvidence`, `evidence`,
  `ruleMatched`, `exceptionMatched` and `evaluatedInMs`.

## What you get back

`evaluate()` returns an `EvaluateResult`:

```php
$result->decision;            // 'allow' | 'review' (challenge) | 'block' — route on this
$result->reasons;             // ['vpn_detected', 'disposable_email', ...]
$result->network;             // ['vpn' => true, 'proxy' => false, ...]
$result->device;              // populated when fingerprintEventId was sent
$result->country;             // 'DE'
$result->account;             // the account network (since 0.2.1), when accountId was sent with a live key
$result->raw;                 // the untouched response body

// Since 0.3.0:
$result->timezone;            // tz sent: ['reported' => 'Europe/Tallinn', 'country' => 'EE', 'matches_ip' => true, 'checked' => true]
$result->degraded;            // true when the network part was unavailable (no or an unreadable token)
$result->sandbox;             // true when the public sk_test_sandbox key answered
$result->sample;              // true on GET /v1/evaluate/sample answers
$result->deviceEvidence;      // 'ok' | 'unavailable' | 'not_sent'
$result->evidence;            // ['network_age_s' => ..., 'device_age_s' => ..., 'device_replayed' => ...]
$result->ruleMatched;         // signals your rules matched, or null
$result->exceptionMatched;    // pins that matched, or null
$result->evaluatedInMs;

$result->isBlocked();           // decision === 'block', or (since 0.2.0) a test/sandbox/sample answer
$result->isFixture();           // true for a test-token, test-key, sandbox or sample answer
$result->isSuspicious();        // decision !== 'allow', or (since 0.3.2) a test/sandbox/sample answer
$result->isDisposableEmail();   // burner domain, when an email was supplied
$result->antidetectProduct();   // matched antidetect browser name (e.g. 'AdsPower'), or null
$result->antidetectConfidence(); // 'confirmed' | 'likely' | null
$result->antidetectLabel();     // e.g. 'Antidetect browser "AdsPower" detected', or null
```

`$result->riskScore` and the API fields `risk_score`, `policy_score` and
`device.tampering_score` are deprecated. The fields leave API answers on
31 March 2027. Use `decision` and `reasons`.

The API contract is additive, so `raw` always holds the full payload — new
server-side fields are reachable without upgrading the package.

## Mask ID

The standard loader includes Mask ID on every eligible live check.
Pass `token`, `fingerprintEventId` and the unchanged `browserProbe` from
`Sentinel.collect()` to `evaluate()`. Read
`$result->maskId()` and `$result->maskIdBasis()`. Both return `null` if device
evidence is unavailable. An ID from `graphics` can match across browsers. The
`browser` fallback is browser-specific. Compare IDs only within one workspace,
project and HTTPS origin.

`$result->maskIdExact()` is `true` when the ID stands for one computer or
phone, whichever browser it uses. `$result->maskIdBrowsers()` then lists the
browsers seen on it, such as `['Chrome', 'Safari']`. When it is `false`,
similar devices can share the ID. Several people can use one device, so never
use Mask ID to authorize a visitor.

`$result->maskIdTimesSeen()` counts verified visits with this Mask ID in
the past 90 days, including this visit. Each event counts once, even on
retries. The method returns `null` when the count is unavailable.

## Agent identification

Pass the visitor's original `userAgent` to `evaluate()`. For Web Bot Auth,
add an `agentRequest` array with the original `host`, `signatureAgent`,
`signatureInput` and `signature` strings. Include `method` and `path` when
signed. Never send the entire header collection, cookies or authorization
credentials.

A match returns `$result->agent`. A self-declared User-Agent can be copied.
For crawlers without a browser token, use [POST /v1/evaluate](https://maskbreak.com/api#evaluate)
directly. Set `recordAgent` to `true` to count and record an otherwise silent
tokenless match. The SDK's token requirements still apply.

## Routing on the decision

`block` and `review` are different answers and should go to different places.
Collapsing them into one refusal is the most common integration mistake:

```php
switch ($result->decision) {
    case 'block':
        return $this->refuse();
    case 'review':
        return $this->stepUp();     // OTP, card check, manual queue
    case 'allow':
        return $this->proceed();
    default:
        return $this->holdForReview(); // defensive fallback, not approval
}
```

## Examples

### Guard a signup, with the burner-email signal

```php
// $token, $eventId and $probe come from the quick start's field mapping.
try {
    $result = $sentinel->evaluate([
        'event' => 'signup',
        'token' => $token,
        'fingerprintEventId' => $eventId,
        'browserProbe'       => $probe ?? null,
        'email' => $in['email'] ?? '',   // Check the domain against Maskbreak’s disposable email list.
    ]);
} catch (\Sentinel\SentinelException $e) {
    error_log('Maskbreak check unavailable');
    $result = null;   // no token, or the call failed: see "Failing open"
}

if ($result !== null && $result->isBlocked()) {
    return $this->reject('Signup unavailable.');
}

// A burner domain escalates allow to review on its own. Step up, don't refuse:
// masked-email relays (iCloud Hide My Email, Firefox Relay) look identical.
if ($result !== null && $result->decision === 'review') {
    $this->requireEmailVerification($user);
}
```

### Multi-accounting detection

Pass the account id once the user is known (from your server-side session, never
a form field) and device-to-account linking turns on when browser device evidence
is also supplied. Account linking is per-customer and stored as keyed hashes
(`linked_accounts`), and since 24 December 2026 device `first_seen`/`times_seen`
history is per customer too. With a live key the response also carries `$result->account`
(the account network, since 18 October 2026): devices per account, your accounts
per device in 24 hours, `new_device`, and the accounts it shares
a device with; `device_many_accounts` (3+ of your accounts on one
device within 24 hours) raises an allow to review. Maskbreak also keeps the
account id encrypted so your console can show which accounts are linked. At
sign-in, send it once the credential was accepted, or with `'event' => 'login'`
and `loginSucceeded`: since 5 November 2026 a check with `event` `login`,
`verification` or `password_change` whose `loginSucceeded` (or `succeeded`) is
not `true` counts as a sign-in attempt, which adds nothing to the account's own
devices or connected accounts.

```php
$result = $sentinel->evaluate([
    'token'              => $token,     // the quick start's field mapping
    'fingerprintEventId' => $eventId,
    'browserProbe'       => $probe,
    'accountId'          => (string) $user->id,
]);
```

### Custom policy with `shouldBlock`

Defaults to `decision === 'block'`. Pass a predicate for stricter routes —
withdrawals and transfers usually want to refuse anything that is not clean:

```php
$refuse = $sentinel->shouldBlock(
    ['token' => $token, 'fingerprintEventId' => $eventId, 'browserProbe' => $probe],
    static fn(\Sentinel\EvaluateResult $r): bool => $r->isSuspicious()
);
```

## Check a sign-in

Use the account ID from your server and the credential result from your existing sign-in handler. The visitor check can prompt a second factor when your policy calls for review. A failed credential check never establishes a device link.

```php
$user = find_user_by_email($in['email'] ?? '');                       // your database
$passwordOk = $user !== null && password_verify($in['password'] ?? '', $user->password_hash);

$result = null;
$monthUsedUp = false;
try {
    $result = $sentinel->evaluate([
        'token'              => $token,                                 // the quick start's field mapping
        'fingerprintEventId' => $eventId,
        'browserProbe'       => $probe ?? null,
        'tz'                 => $tz,
        'event'              => 'login',
        'accountId'          => $user !== null ? (string) $user->id : null, // your own id for the account
        'loginSucceeded'     => $passwordOk,                            // send failed attempts too
    ]);
} catch (\Sentinel\SentinelException $e) {
    error_log('[maskbreak] check unavailable: ' . $e->getMessage());   // also: no token from the browser
    $monthUsedUp = $e->getStatus() === 429 && ($e->getBody()['code'] ?? null) === 'monthly_quota_exceeded';
}
error_log('[maskbreak] ' . $mode . ' ' . ($result !== null ? $result->decision : 'no answer'));

if (!$passwordOk) {
    http_response_code(401);
    exit;
}
$verify = array_map('trim', explode(',', (string) getenv('MASKBREAK_QUOTA_VERIFY_ACTIONS')));
if ($mode === 'enforce' && (!$monthUsedUp || in_array('login', $verify, true))) {
    if ($result !== null && $result->decision === 'block') {
        http_response_code(403);
        exit;
    }
    // Review, no answer, a degraded or a test answer: a second factor, not a refusal.
    if ($result === null || $result->decision !== 'allow' || $result->degraded || $result->isFixture()) {
        send_second_factor($user);
        exit;
    }
}
sign_in($user);   // your existing session code
```

## Check your setup

Submit your form once, then call `setupStatus()` (`GET /v1/setup`).
A project key automatically checks that project. To confirm your submission,
look for `verification.scope` of `form` and `verification.state` of `verified`.
Match the project, event, origin and `last_check_at` to your submission.
A workspace key returns history that can include an older check or another
project. To select a specific form, use the [setup API](https://docs.maskbreak.com/api/setup).

```php
$setup = $sentinel->setupStatus();
echo $setup['status'], ' - ', $setup['message'], PHP_EOL;
if ($setup['next_step'] !== null) {
    echo 'Next: ', $setup['next_step'], PHP_EOL;
}
```

| Key | What it says |
| --- | --- |
| `status` | What the latest check showed: `waiting` (no matching visit in seven days, or no recent workspace activity and no past success), `complete` (both parts, live key), `missing_network` (no network token), `network_unavailable` (a token that could not be read), `missing_device` (no device check result), `device_unavailable` (a result that could not be read), `test_mode` (a test token, or the test key without both parts), `test_complete` (the test key with both parts: swap in the live key), `ip_restricted`, `rate_limited` (an hourly limit; no account has one since 29 October 2026), `monthly_quota_exceeded` (this month's checks are used up: `next_step` links to the plan that raises the allowance) or `request_failed` |
| `verification` | Form states are `pending` (no match), `stale` (too old), `incomplete` and `verified`. Workspace history is `unscoped` or `stale`. |
| `complete` | For a form, the latest matching live check was complete and less than seven days old. For workspace history, at least one live check was ever complete. |
| `message` / `next_step` | What the latest check showed, and what to do next (`null` when nothing is left) |
| `last_check_at`, `complete_checks`, `last_complete_at` | Times of the latest check and latest complete check. The count covers the last 48 matching live checks in seven days for forms, or the lifetime total for workspace history. |
| `website` | `['confirmed', 'origin']`: the public website confirmed by a complete check in this scope |
| `script_seen` | Unverified page report (`['origin', 'at', 'verified' => false]`) matching an independently confirmed website, or `null`. Use a live check to verify installation. |
| `site_id`, `key_type`, `docs` | Your site ID, which key made the call (`live` or `test`), and a link to the guide |

It works with the live key and the test key, and returns the answer as the API
sends it, an associative array.

## Client options

`new \Sentinel\Client($apiKey, $endpoint, $timeout, $allowTestResults, $warnMissingBrowserPart)`,
every argument optional (on PHP 8, by name):

| Argument | Default | Description |
| --- | --- | --- |
| `$apiKey` | `MASKBREAK_API_KEY` (then `SENTINEL_KEY`, `SENTINEL_API_KEY`) | Your key starting with `sk_live_` |
| `$endpoint` | `https://maskbreak.com` | Override the base URL (for tests) |
| `$timeout` | `5.0` | Per-request timeout in seconds |
| `$allowTestResults` | `false` | Only for your own test runs: `isBlocked()`, `isSuspicious()` and `shouldBlock()` treat test, sandbox and sample answers as a normal decision |
| `$warnMissingBrowserPart` | `true` | `false` turns off the one-time error-log line for a check sent without `fingerprintEventId` (since 0.3.0); `$sentinel->warnMissingBrowserPart(false)` does the same on any PHP version |

## Failing open

Choose fallback behavior per endpoint. The fragment below explicitly opts to
fail open; it is not a recommendation for withdrawals, transfers, or other
sensitive mutations. On those routes, pause/step up/queue the action instead.
Do not treat a timeout as an allow decision or blindly replay a mutation.

```php
use Sentinel\SentinelException;

try {
    $result = $sentinel->evaluate(['token' => $token, 'fingerprintEventId' => $eventId, 'browserProbe' => $probe]);
} catch (SentinelException $e) {
    error_log('sentinel unavailable: ' . $e->getMessage());
    $result = null;              // fail open; rate limits and review still apply
}

if ($result !== null && $result->isBlocked()) {
    return $this->refuse();
}
```

`SentinelException::getStatus()` returns the HTTP status (null on transport
failures) and `getBody()` the decoded error payload. A `503` whose body has
`"code": "storage_unavailable"` means the key could not be checked at that
moment; it is not an invalid key (that is `401`), so retry later and apply your
outage policy meanwhile.

## Frontend setup

See the [quick start](#quick-start) for the script, CSP settings, POST form
and field mappings. Only marked forms get hidden fields. Put
`class="monocle-enriched"` on the `<form>` itself, never on an input.

The device layer degrades to null rather than failing, so a blocked
device check evaluates network-only instead of erroring. A form your
JavaScript submits (fetch, React, Next.js, Vue) sends `Sentinel.collect()`'s
result with its own data instead; the quick start reads that JSON too. Check
that the script is there, and never hold the form because of it:

```js
const evidence = window.Sentinel ? await window.Sentinel.collect() : {};
await fetch('/signup.php', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  // evidence = { token, fingerprintEventId, browserProbe, tz }, already the API's names
  body: JSON.stringify({ email: form.email.value, ...evidence })
});
```

The integration guide has the same flow as a
[Next.js App Router example](https://maskbreak.com/integrate.md) (client
component and Route Handler), and the
[Content-Security-Policy sources](https://maskbreak.com/integrate.md#content-security-policy)
the script needs.

For a signup, login or checkout, pass the `attemptId` (UUID v4) your server
registered with a full-scope live key. Use the matching `event`. A retry must
reuse the same ID and inputs. On signup you can also pass
`'signupTiming' => ['browser' => 'ios_safari', 'waitMs' => 380]` to record
whole milliseconds from submit to sending the request.

This synchronous client forwards `token`, `fingerprintEventId`, `browserProbe`, `accountId`,
`email` and, since 0.3.0, `tz` and sign-in outcome fields. It does not expose
every REST operation and does not provide automatic retries or a circuit
breaker. Full additive response fields remain in `raw`. An empty or missing
`token` (outside the four account events), an input the API would ignore or
misread, invalid JSON, missing/invalid evaluation decisions, transport failures
and non-2xx responses raise `SentinelException`; redirects are not followed.

## Testing

Deterministic fixture tokens exercise response handling, not detection quality.
SDK fixture calls use authentication and quota but do not increment usage or
fire webhooks. Console-originated live-key fixtures can be stored as test events.
Responses carry `"test": true`; rules and exception pins can override decisions:

```php
$sentinel->evaluate(['token' => 'test_vpn']);     // → review under default policy
$sentinel->evaluate(['token' => 'test_clean']);   // → allow path
// also: test_proxy, test_datacenter
```

- **No account yet?** The public sandbox key `sk_test_sandbox` answers the same
  supported `test_*` tokens only — no signup or stored events. It has a separate
  rate limit, never runs live detection, and is not a production allowance.
- **CI / staging with real traffic:** every account also has a personal
  `sk_test_…` key (Settings → API keys) that runs the live detection (the account network does not run
  for it, and it adds nothing to `times_seen` or `linked_accounts`, which its
  answers leave out). Its events are stored flagged as test, kept out of your stats and never fire
  webhooks; its checks count toward the monthly allowance (the fixed `test_*`
  tokens do not). Test keys still have rate limits.

The package's own suite has no library dependencies. Unit tests stub requests;
transport tests use a loopback fixture server and never call the live API:

```bash
php tests/run.php
php tests/transport.php
php -d disable_functions=curl_init tests/transport.php
composer validate --strict
composer install --no-interaction --no-scripts --no-plugins
composer lint
```

The CI matrix targets PHP 7.4–8.5 without raising the 7.4 minimum. A configured
matrix is not a claim that every interpreter was tested locally; inspect its run.

## Rate limits

Visitor checks (`evaluate()`) are counted per calendar month in UTC, with no hourly cap: **Free — 10,000 a month, no credit card**; paid plans from €29 a month ([pricing](https://maskbreak.com/pricing)). A used-up month answers `429` with `code: "monthly_quota_exceeded"` and `Retry-After` until the 1st; there are no overage charges. At this limit, the examples log the refusal. Set `MASKBREAK_QUOTA_VERIFY_ACTIONS=checkout,account_recovery` on your server to require verification for those actions in enforce mode. Other actions continue unchecked.

## Related

- [API reference](https://maskbreak.com/api) — reason codes, response fields, stability policy
- [Node SDK](https://github.com/sentinelsup/maskbreak-node) · [Python SDK](https://pypi.org/project/maskbreak/)
- [Disposable email detection: flag it, don't block on it](https://maskbreak.com/blog/disposable-email-detection)

## License

MIT
