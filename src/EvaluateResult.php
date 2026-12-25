<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * Structured response from POST /v1/evaluate.
 *
 * Field names mirror the JSON exactly so the raw payload stays readable, and
 * `$raw` always holds the untouched response — the API contract is additive,
 * so anything added server-side is reachable without an SDK upgrade.
 */
final class EvaluateResult
{
    /** @var string|null 'allow' | 'review' (challenge: ask for one more step) | 'block' — route on this. */
    public $decision;

    /**
     * @var int|null 0-100.
     * @deprecated risk_score leaves the API on 31 March 2027. Use $decision and $reasons.
     */
    public $riskScore;

    /** @var string|null */
    public $ip;

    /** @var string|null 2-letter country code. */
    public $country;

    /** @var array<string,mixed> vpn, proxy, privacy_relay, datacenter, anonymous, residential, service. */
    public $network;

    /** @var array<string,mixed> Device signals, populated when fingerprintEventId was sent (antidetect, antidetect_product, antidetect_confidence, antidetect_label, automation, automation_tool, emulator, virtual_machine, incognito, visitor_id, probe_signals). */
    public $device;

    /** @var array<string,mixed>|null Matched agent and the evidence behind the match. */
    public $agent;

    /** @var list<string> Machine-readable reason codes (vpn_detected, disposable_email, ...). */
    public $reasons;

    /**
     * @var array<string,mixed>|null {disposable: bool} when an email was sent.
     *      Historical responses may contain additional fields.
     */
    public $email;

    /** @var array<string,mixed>|null The account network (since 0.2.1): present when accountId was sent with a live key. */
    public $account;

    /** @var string|null 'rules' | 'exception' when something other than the engine authored the decision. */
    public $decisionSource;

    /** @var string|null The engine's own answer, when custom rules or pins overrode `decision`. */
    public $engineDecision;

    /** @var bool True on test-token / test-key responses. Test-key checks count toward the monthly allowance; the fixed test_* tokens never count. */
    public $test;

    /** @var array<string,mixed> The untouched response body. */
    public $raw;

    /**
     * @var array<string,mixed>|null Historical login score.
     * @deprecated Retained for compatibility.
     */
    public $accountTakeover;

    /**
     * @var array<string,mixed>|null Historical account-event provider response.
     * @deprecated Retained for compatibility.
     */
    public $accountEvent;

    /**
     * @var array<string,mixed>|null Historical response field.
     * @deprecated Retained for compatibility.
     */
    public $phone;

    /** @var array<string,mixed>|null {reported, country, matches_ip, checked} when a recognised tz was sent (0.3.0). */
    public $timezone;

    /** @var bool True when the network part was unavailable (no or an unreadable token): the decision then says nothing about the visitor's network (0.3.0). */
    public $degraded;

    /** @var bool True when the public sk_test_sandbox key answered (0.3.0). */
    public $sandbox;

    /** @var bool True on GET /v1/evaluate/sample answers (0.3.0). */
    public $sample;

    /** @var string|null 'ok' | 'unavailable' | 'not_sent': whether the browser part was usable (0.3.0). */
    public $deviceEvidence;

    /** @var array<string,mixed>|null How old the evidence was: network_age_s, device_age_s, device_replayed (0.3.0). */
    public $evidence;

    /** @var list<string>|null Signals your rules matched, when they did (0.3.0). */
    public $ruleMatched;

    /** @var list<string>|null Pins that matched, when one did (0.3.0). */
    public $exceptionMatched;

    /** @var int|null Server-side processing time of the base verdict (0.3.0). */
    public $evaluatedInMs;

    /** @var bool */
    private $allowTestResults;

    /**
     * @param array<string,mixed> $data
     */
    public function __construct(array $data, bool $allowTestResults = false)
    {
        $this->allowTestResults = $allowTestResults;
        $this->decision = isset($data['decision']) ? (string) $data['decision'] : null;
        $this->riskScore = isset($data['risk_score']) ? (int) $data['risk_score'] : null;
        $this->ip = isset($data['ip']) ? (string) $data['ip'] : null;
        $this->country = isset($data['country']) ? (string) $data['country'] : null;
        $this->network = isset($data['network']) && is_array($data['network']) ? $data['network'] : [];
        $this->device = isset($data['device']) && is_array($data['device']) ? $data['device'] : [];
        $this->agent = isset($data['agent']) && is_array($data['agent']) ? $data['agent'] : null;
        $this->reasons = isset($data['reasons']) && is_array($data['reasons']) ? array_values($data['reasons']) : [];
        $this->email = isset($data['email']) && is_array($data['email']) ? $data['email'] : null;
        $this->account = isset($data['account']) && is_array($data['account']) ? $data['account'] : null;
        $this->decisionSource = isset($data['decision_source']) ? (string) $data['decision_source'] : null;
        $this->engineDecision = isset($data['engine_decision']) ? (string) $data['engine_decision'] : null;
        $this->test = !empty($data['test']);
        $this->raw = $data;
        $this->accountTakeover = isset($data['account_takeover']) && is_array($data['account_takeover']) ? $data['account_takeover'] : null;
        $this->accountEvent = isset($data['account_event']) && is_array($data['account_event']) ? $data['account_event'] : null;
        $this->phone = isset($data['phone']) && is_array($data['phone']) ? $data['phone'] : null;
        $this->timezone = isset($data['timezone']) && is_array($data['timezone']) ? $data['timezone'] : null;
        $this->degraded = !empty($data['degraded']);
        $this->sandbox = !empty($data['sandbox']);
        $this->sample = !empty($data['sample']);
        $this->deviceEvidence = isset($data['device_evidence']) && is_string($data['device_evidence']) ? $data['device_evidence'] : null;
        $this->evidence = isset($data['evidence']) && is_array($data['evidence']) ? $data['evidence'] : null;
        $this->ruleMatched = isset($data['rule_matched']) && is_array($data['rule_matched']) ? array_values($data['rule_matched']) : null;
        $this->exceptionMatched = isset($data['exception_matched']) && is_array($data['exception_matched']) ? array_values($data['exception_matched']) : null;
        $this->evaluatedInMs = isset($data['evaluated_in_ms']) && is_numeric($data['evaluated_in_ms']) ? (int) $data['evaluated_in_ms'] : null;
    }

    /**
     * True only for the worst band. This is what you want on signup: it honors
     * your dashboard rules and allow-pins, and leaves 'review' free to route to
     * a step-up rather than a refusal.
     */
    public function isBlocked(): bool
    {
        // Since 0.2.0 a test, sandbox or sample answer counts as blocked: the
        // fixed test tokens are public, so a visitor can type one into your
        // form field. A client made with $allowTestResults = true lets it pass.
        if ($this->isFixture() && !$this->allowTestResults) {
            return true;
        }
        return $this->decision === 'block';
    }

    /**
     * True for a test-token, test-key, sandbox or sample answer: a pretend
     * visitor, never this one. Never let it authorize a real action.
     */
    public function isFixture(): bool
    {
        return $this->test || $this->sample || $this->sandbox;
    }

    /**
     * Matched antidetect browser product name (e.g. "AdsPower", "GoLogin",
     * "Dolphin Anty") when identified on the device layer, or null.
     */
    public function antidetectProduct(): ?string
    {
        $val = $this->device['antidetect_product'] ?? null;
        return is_string($val) && $val !== '' ? $val : null;
    }

    /**
     * Confidence level for antidetectProduct() ("confirmed" or "likely"), or null.
     */
    public function antidetectConfidence(): ?string
    {
        $val = $this->device['antidetect_confidence'] ?? null;
        return is_string($val) && $val !== '' ? $val : null;
    }

    /**
     * Human-readable detection summary when an antidetect browser was named
     * (e.g. 'Antidetect browser "AdsPower" detected'), or null.
     */
    public function antidetectLabel(): ?string
    {
        $val = $this->device['antidetect_label'] ?? null;
        return is_string($val) && $val !== '' ? $val : null;
    }

    /**
     * Matched automation framework (e.g. "Playwright / Patchright", "Nodriver")
     * when identified on the device layer, or null.
     */
    public function automationTool(): ?string
    {
        $val = $this->device['automation_tool'] ?? null;
        return is_string($val) && $val !== '' ? $val : null;
    }

    /**
     * Advisory browser comparison with a temporary reference when available.
     * @return array<string, mixed>|null
     */
    public function crossBrowser(): ?array
    {
        $val = $this->device['cross_browser'] ?? null;
        return is_array($val) ? $val : null;
    }

    /** Advisory Mask ID scoped to one workspace, project and HTTPS origin. */
    public function maskId(): ?string
    {
        $val = $this->device['mask_id'] ?? null;
        return is_string($val) && preg_match('/\Amid_[A-Za-z0-9_-]{22}\z/', $val) ? $val : null;
    }

    /** An ID from graphics can match across browsers. The fallback is browser-specific. */
    public function maskIdBasis(): ?string
    {
        $val = $this->device['mask_id_basis'] ?? null;
        return in_array($val, ['graphics', 'browser'], true) ? $val : null;
    }

    /** True when the ID stands for one computer or phone, whichever browser it uses. False when similar devices can share it. */
    public function maskIdExact(): ?bool
    {
        $val = $this->device['mask_id_exact'] ?? null;
        return is_bool($val) ? $val : null;
    }

    /**
     * Browsers and antidetect browsers seen on this device in the past 90 days, with an exact ID only.
     *
     * @return list<string>
     */
    public function maskIdBrowsers(): array
    {
        $val = $this->device['mask_id_browsers'] ?? null;
        return is_array($val) ? array_values(array_filter($val, 'is_string')) : [];
    }

    /** Distinct verified visits with this Mask ID in the past 90 days, including this visit. */
    public function maskIdTimesSeen(): ?int
    {
        $val = $this->device['mask_id_times_seen'] ?? null;
        return is_int($val) && $val > 0 ? $val : null;
    }

    /**
     * Triggered antidetect/stealth probe signal codes, if any.
     *
     * @return list<string>
     */
    public function probeSignals(): array
    {
        $val = $this->device['probe_signals'] ?? null;
        if (!is_array($val)) {
            return [];
        }
        return array_values(array_filter($val, static fn ($s): bool => is_string($s) && $s !== ''));
    }

    /**
     * True for anything that is not a clean allow. Appropriate on irreversible,
     * high-value actions (withdrawal, transfer, promotion redemption) — not on
     * ordinary signup, where it refuses everything you meant to step up.
     *
     * Since 0.3.2 a test, sandbox or sample answer counts as suspicious too, as
     * in isBlocked(): a visitor can type a public test token such as test_clean
     * into your form field and get an allow back. A client made with
     * $allowTestResults = true lets the decision decide.
     */
    public function isSuspicious(): bool
    {
        if ($this->isFixture() && !$this->allowTestResults) {
            return true;
        }
        return $this->decision !== null && $this->decision !== 'allow';
    }

    /**
     * True when the optional email input landed on a known burner domain.
     *
     * This escalates allow to review on its own and nothing more — see
     * https://maskbreak.com/blog/disposable-email-detection for why blocking on it
     * refuses masked-email relays (iCloud Hide My Email, Firefox Relay).
     */
    public function isDisposableEmail(): bool
    {
        return is_array($this->email) && !empty($this->email['disposable']);
    }
}
