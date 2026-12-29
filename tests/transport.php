<?php
declare(strict_types=1);

// Exercise the actual transport/parser against a loopback-only PHP server.
// Run `php tests/transport.php` and
// `php -d disable_functions=curl_init tests/transport.php` for cURL
// (when installed) and the stream fallback respectively.
require __DIR__ . '/../src/SentinelException.php';
require __DIR__ . '/../src/EvaluateResult.php';
require __DIR__ . '/../src/Client.php';

$socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
if ($socket === false) {
    throw new RuntimeException($error);
}
$address = stream_socket_get_name($socket, false);
fclose($socket);
$process = proc_open([PHP_BINARY, '-S', $address, __DIR__ . '/fixture-router.php'],
    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
if (!is_resource($process)) {
    throw new RuntimeException('Could not start loopback fixture server');
}

// Allow a slow runner to start either fixture without changing the client deadlines.
$startupSeconds = 5;
try {
    $ready = false;
    $startBy = microtime(true) + $startupSeconds;
    while (microtime(true) < $startBy) {
        $probe = @stream_socket_client('tcp://' . $address, $errno, $error, 0.1);
        if ($probe !== false) {
            fclose($probe);
            $ready = true;
            break;
        }
        usleep(10000);
    }
    if (!$ready) {
        throw new RuntimeException('Loopback fixture server did not start');
    }
    $client = static function (string $case) use ($address): Sentinel\Client {
        // The missing-browser-part warning is tests/run.php's subject, not this file's.
        return new Sentinel\Client('sk_test_fixture', 'http://' . $address . '/' . $case, 2.0, false, false);
    };
    $result = $client('valid')->evaluate(['token' => 'fixture']);
    if ($result->decision !== 'review' || $result->isBlocked() || !$result->raw['future_field']) {
        throw new RuntimeException('Valid/additive response mapping regressed');
    }
    $passed = 1;
    $httpErrors = ['unauthorized' => [401, 'Invalid Key.'], 'error' => [429, 'Try later']];
    foreach (['empty', 'html', 'null', 'list', 'scalar', 'missing', 'unknown', 'redirect', ...array_keys($httpErrors)] as $case) {
        try {
            $client($case)->evaluate(['token' => 'fixture']);
            throw new RuntimeException($case . ': expected SentinelException, got a successful result');
        } catch (Sentinel\SentinelException $e) {
            if (isset($httpErrors[$case])) {
                [$status, $message] = $httpErrors[$case];
                if ($e->getStatus() !== $status || $e->getBody() !== ['error' => $message]
                    || $e->getMessage() !== "Sentinel: API returned $status — $message") {
                    throw new RuntimeException($case . ': HTTP error status, body or message lost', 0, $e);
                }
            }
            if ($case === 'redirect' && $e->getStatus() !== 302) {
                throw new RuntimeException('Redirect must not be followed');
            }
            $passed++;
        }
    }
    // The limit covers the whole answer, also one that arrives in small pieces.
    if ($client('steady')->evaluate(['token' => 'fixture'])->decision !== 'allow') {
        throw new RuntimeException('An answer in pieces must be put together');
    }
    $started = microtime(true);
    try {
        $client('slow')->evaluate(['token' => 'fixture']);
        throw new RuntimeException('slow: expected SentinelException, got a successful result');
    } catch (Sentinel\SentinelException $e) {
        if (strpos($e->getMessage(), 'timed out after 2s') === false || microtime(true) - $started > 3) {
            throw new RuntimeException('The limit of two seconds must hold: ' . $e->getMessage() . ' after ' . (microtime(true) - $started) . ' s');
        }
    }
    $passed += 2;
    // A server that speaks HTTP/1.1 sends such an answer in chunks, which PHP's own test server never does.
    // Let the child keep the port it binds. Wait for its address before timing the client.
    $slow = proc_open([PHP_BINARY, '-r', '
        $server = stream_socket_server("tcp://127.0.0.1:0");
        if ($server === false) exit(1);
        fwrite(STDOUT, stream_socket_get_name($server, false) . "\n");
        while ($c = @stream_socket_accept($server, 10)) {
            $request = (string) fgets($c);
            if ($request === "") { fclose($c); continue; }
            $chunks = strpos($request, "HTTP/1.1") !== false;
            fwrite($c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n" . ($chunks ? "Transfer-Encoding: chunked\r\n" : "") . "\r\n");
            foreach (str_split(str_pad("{\"decision\":\"allow\"", 40) . "}", 2) as $part) {
                if (@fwrite($c, $chunks ? dechex(strlen($part)) . "\r\n" . $part . "\r\n" : $part) === false) break;
                usleep(250000);
            }
            if ($chunks) @fwrite($c, "0\r\n\r\n");
            fclose($c);
        }'], [1 => ['pipe', 'w']], $readyPipes);
    if (!is_resource($slow)) {
        throw new RuntimeException('Could not start chunked response fixture');
    }
    try {
        $read = [$readyPipes[1]];
        $write = $except = null;
        if (stream_select($read, $write, $except, $startupSeconds) !== 1) {
            throw new RuntimeException('Timed out waiting for chunked response fixture');
        }
        $port = trim((string) fgets($readyPipes[1]));
        if (!preg_match('/^127\.0\.0\.1:[0-9]+$/', $port)) {
            throw new RuntimeException('Chunked response fixture exited without a loopback address');
        }
        $started = microtime(true);
        try {
            (new Sentinel\Client('sk_test_fixture', 'http://' . $port, 1.0, false, false))->evaluate(['token' => 'fixture']);
            throw new RuntimeException('chunks: expected SentinelException, got a successful result');
        } catch (Sentinel\SentinelException $e) {
            if (strpos($e->getMessage(), 'timed out after 1') === false || microtime(true) - $started > 2) {
                throw new RuntimeException('The limit of one second must hold for chunks: ' . $e->getMessage() . ' after ' . (microtime(true) - $started) . ' s');
            }
        }
    } finally {
        fclose($readyPipes[1]);
        proc_terminate($slow);
        proc_close($slow);
    }
    $passed++;
    // A User-Agent with bytes that are not UTF-8 (bots send them) still gets a check.
    $echo = $client('echo')->evaluate(['token' => 'fixture', 'fingerprintEventId' => 'evt', 'event' => 'login',
        'accountId' => 'u', 'loginSucceeded' => false, 'userAgent' => "Bot\xff\xfe/1.0"]);
    $received = $echo->raw['received'] ?? null;
    if (!is_array($received) || $received['userAgent'] !== "Bot\u{FFFD}\u{FFFD}/1.0" || $received['loginSucceeded'] !== false
        || $received['event'] !== 'login') {
        throw new RuntimeException('the payload must survive bytes that are not UTF-8: ' . json_encode($received));
    }
    $passed++;
    $request = ['host' => 'shop.example', 'signatureAgent' => '"https://agent.example"',
        'signatureInput' => 'sig=("@authority")', 'signature' => 'sig=:YWJjZA==:', 'method' => 'GET', 'path' => '/products'];
    $echo = $client('echo')->evaluate(['token' => 'fixture', 'userAgent' => 'GPTBot/1.0', 'recordAgent' => true,
        'agentRequest' => $request + ['authorization' => 'omit', 'cookie' => 'omit']]);
    $received = $echo->raw['received'] ?? [];
    if (($received['agentRequest'] ?? null) !== $request || ($received['recordAgent'] ?? null) !== true) {
        throw new RuntimeException('Only Web Bot Auth components should be forwarded');
    }
    $passed++;
    $setup = $client('setup')->setupStatus();
    if ($setup['status'] !== 'waiting' || $setup['method'] !== 'GET' || $setup['path'] !== '/setup/v1/setup'
        || $setup['auth'] !== 'Bearer sk_test_fixture' || $setup['body'] !== '') {
        throw new RuntimeException('setupStatus must GET /v1/setup with the key and no body: ' . json_encode($setup));
    }
    $passed++;
    echo $passed . ' transport checks passed (' . (function_exists('curl_init') ? 'cURL' : 'stream') . ")\n";
} finally {
    proc_terminate($process);
    foreach ($pipes as $pipe) {
        fclose($pipe);
    }
    proc_close($process);
}
