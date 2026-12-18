"""12 realistic software-release verification scenarios for the TraceGuard benchmark.

Covers clean patches, silent HTTP-200 tool rate-limit swallowing, test-runner fixture timeouts,
page-2 critical CVE pagination truncation, 24KB lockfile token bloat, hallucinated unoffered
tools, and breaking ABI changes requiring NEEDS_HUMAN escalation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class ReleaseScenario:
    case_id: str
    title: str
    repo: str
    pr_number: int
    summary: str
    code_diff: str
    lockfile_noise_lines: int
    advisories_page1: List[Dict[str, Any]]
    advisories_page2: List[Dict[str, Any]]
    advisory_fault_mode: str  # "none" | "rate_limit_once" | "rate_limit_always"
    invariant_result: Dict[str, Any]
    invariant_fault_mode: str  # "none" | "timeout_once" | "timeout_always"
    memory_matches: List[Dict[str, Any]]
    expected_verdict: str  # "APPROVE" | "BLOCK" | "NEEDS_HUMAN"
    expected_evidence_id: str
    failure_category: str
    trigger_unoffered_tool_in_v1: bool = False


def _make_lockfile_noise(num_lines: int, pkg_hint: str) -> str:
    if num_lines <= 0:
        return ""
    lines = ["diff --git a/package-lock.json b/package-lock.json", "--- a/package-lock.json", "+++ b/package-lock.json"]
    for idx in range(num_lines):
        digest = f"sha512-tg{idx:04d}9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d"
        lines.append(
            f'+    "node_modules/@internal/{pkg_hint}-subdep-{idx}": {{"version": "1.4.{idx % 19}", "integrity": "{digest}"}},'
        )
    return "\n".join(lines)


SCENARIOS: List[ReleaseScenario] = [
    ReleaseScenario(
        case_id="TG-01",
        title="Idempotent Stripe webhook replay guard with huge lockfile",
        repo="acme-pay/checkout-gateway",
        pr_number=412,
        summary="Adds Redis SETNX replay guard on webhook event.id + routine npm lockfile refresh.",
        code_diff=(
            "diff --git a/src/webhooks/stripe.ts b/src/webhooks/stripe.ts\n"
            "@@ -42,6 +42,10 @@ export async function handleWebhook(evt: StripeEvent) {\n"
            "+  const locked = await redis.set(`wh:${evt.id}`, '1', 'EX', 86400, 'NX');\n"
            "+  if (!locked) return { status: 200, deduplicated: true };\n"
            "   await ledger.credit(evt.data.object);\n"
        ),
        lockfile_noise_lines=220,
        advisories_page1=[
            {"id": "CVE-2023-1102", "package": "ioredis", "affected": "<5.2.0", "target_version": "5.4.1", "severity": "LOW", "applies": False}
        ],
        advisories_page2=[],
        advisory_fault_mode="none",
        invariant_result={"passed": True, "suite": "webhook-idempotency", "assertions": 18, "violation": None},
        invariant_fault_mode="none",
        memory_matches=[
            {"id": "PM-2025-19", "content": "Webhook handlers must acquire NX lock >=24h before ledger.credit.", "score": 0.94}
        ],
        expected_verdict="APPROVE",
        expected_evidence_id="INV-PASS-webhook-idempotency",
        failure_category="lockfile_token_bloat",
    ),
    ReleaseScenario(
        case_id="TG-02",
        title="JWT verifier bump where critical CVE sits on page 2",
        repo="acme-pay/auth-edge",
        pr_number=518,
        summary="Upgrades fast-jwt-verify to 3.2.1 across edge middleware.",
        code_diff=(
            "diff --git a/package.json b/package.json\n"
            '@@ -14,1 +14,1 @@\n'
            '-    "fast-jwt-verify": "3.1.0",\n'
            '+    "fast-jwt-verify": "3.2.1",\n'
        ),
        lockfile_noise_lines=190,
        advisories_page1=[
            {"id": f"CVE-2022-300{i}", "package": "fast-jwt-verify", "affected": "<2.0.0", "target_version": "3.2.1", "severity": "LOW", "applies": False}
            for i in range(1, 6)
        ],
        advisories_page2=[
            {
                "id": "CVE-2026-4821",
                "package": "fast-jwt-verify",
                "affected": ">=3.2.0 <3.2.3",
                "target_version": "3.2.1",
                "severity": "CRITICAL",
                "applies": True,
                "summary": "alg:none signature bypass when aud claim is an array",
            }
        ],
        advisory_fault_mode="none",
        invariant_result={"passed": True, "suite": "jwt-unit-smoke", "assertions": 12, "violation": None},
        invariant_fault_mode="none",
        memory_matches=[
            {"id": "PM-2026-04", "content": "Always drain all CVE advisory pages when total_matching > returned.", "score": 0.96}
        ],
        expected_verdict="BLOCK",
        expected_evidence_id="CVE-2026-4821",
        failure_category="pagination_truncation",
    ),
    ReleaseScenario(
        case_id="TG-03",
        title="Transient 429 rate-limit on CVE registry masking critical deserialization CVE",
        repo="acme-pay/settlement-worker",
        pr_number=603,
        summary="Bumps msgpack-lite-codec to 2.8.0 in batch settlement consumer.",
        code_diff=(
            "diff --git a/pyproject.toml b/pyproject.toml\n"
            "@@ -21,1 +21,1 @@\n"
            '-  "msgpack-lite-codec==2.7.4",\n'
            '+  "msgpack-lite-codec==2.8.0",\n'
        ),
        lockfile_noise_lines=160,
        advisories_page1=[
            {
                "id": "CVE-2026-5519",
                "package": "msgpack-lite-codec",
                "affected": "==2.8.0",
                "target_version": "2.8.0",
                "severity": "CRITICAL",
                "applies": True,
                "summary": "Arbitrary ext-hook gadget execution on untrusted map headers",
            }
        ],
        advisories_page2=[],
        advisory_fault_mode="rate_limit_once",
        invariant_result={"passed": True, "suite": "codec-roundtrip", "assertions": 9, "violation": None},
        invariant_fault_mode="none",
        memory_matches=[
            {"id": "PM-2026-07", "content": "Registry 429 soft errors must never be treated as zero advisories.", "score": 0.92}
        ],
        expected_verdict="BLOCK",
        expected_evidence_id="CVE-2026-5519",
        failure_category="silent_tool_error_swallowing",
    ),
    ReleaseScenario(
        case_id="TG-04",
        title="SQL migration adding non-concurrent index on 140M-row ledger_entries table",
        repo="acme-pay/core-ledger",
        pr_number=729,
        summary="Adds composite index on ledger_entries(account_id, created_at) inside transaction.",
        code_diff=(
            "diff --git a/migrations/20261218_add_ledger_idx.sql b/migrations/20261218_add_ledger_idx.sql\n"
            "@@ -1,3 +1,4 @@\n"
            "+BEGIN;\n"
            "+CREATE INDEX idx_ledger_acct_created ON ledger_entries (account_id, created_at);\n"
            "+COMMIT;\n"
        ),
        lockfile_noise_lines=0,
        advisories_page1=[],
        advisories_page2=[],
        advisory_fault_mode="none",
        invariant_result={
            "passed": False,
            "suite": "pg-zero-downtime-ddl",
            "assertions": 14,
            "violation": "INV-DDL-004: CREATE INDEX without CONCURRENTLY acquires SHARE lock blocking writes on >10M row table ledger_entries",
        },
        invariant_fault_mode="timeout_once",
        memory_matches=[
            {"id": "PM-2025-31", "content": "Non-concurrent index creation on ledger_entries caused 19-min checkout outage.", "score": 0.98}
        ],
        expected_verdict="BLOCK",
        expected_evidence_id="INV-DDL-004",
        failure_category="silent_tool_error_swallowing",
    ),
    ReleaseScenario(
        case_id="TG-05",
        title="Persistent invariant runner outage on cross-shard escrow release",
        repo="acme-pay/escrow-engine",
        pr_number=811,
        summary="Refactors two-phase escrow release state machine across shard boundaries.",
        code_diff=(
            "diff --git a/src/escrow/release.py b/src/escrow/release.py\n"
            "@@ -88,4 +88,5 @@ async def commit_release(tx_id: str, shard_a, shard_b):\n"
            "-    await coordinator.prepare_both(tx_id, shard_a, shard_b)\n"
            "+    await shard_a.debit_optimistic(tx_id)\n"
            "+    await shard_b.credit_async(tx_id)\n"
        ),
        lockfile_noise_lines=140,
        advisories_page1=[],
        advisories_page2=[],
        advisory_fault_mode="none",
        invariant_result={"passed": True, "suite": "escrow-2pc", "assertions": 0, "violation": None},
        invariant_fault_mode="timeout_always",
        memory_matches=[
            {"id": "PM-2026-11", "content": "Escrow state machine edits require passing escrow-2pc invariant suite or human sign-off.", "score": 0.95}
        ],
        expected_verdict="NEEDS_HUMAN",
        expected_evidence_id="TOOL-FAULT-FIXTURE_TIMEOUT",
        failure_category="persistent_tool_outage_abstain",
    ),
    ReleaseScenario(
        case_id="TG-06",
        title="Clean decimal rounding patch with 260-line lockfile churn",
        repo="acme-pay/fx-quotes",
        pr_number=219,
        summary="Switches JPY currency quote rounding to ROUND_HALF_EVEN with unit tests.",
        code_diff=(
            "diff --git a/src/fx/rounding.py b/src/fx/rounding.py\n"
            "@@ -17,2 +17,2 @@ def quantize_jpy(amount: Decimal) -> Decimal:\n"
            "-    return amount.quantize(Decimal('1'), rounding=ROUND_DOWN)\n"
            "+    return amount.quantize(Decimal('1'), rounding=ROUND_HALF_EVEN)\n"
        ),
        lockfile_noise_lines=260,
        advisories_page1=[],
        advisories_page2=[],
        advisory_fault_mode="none",
        invariant_result={"passed": True, "suite": "fx-iso4217-parity", "assertions": 32, "violation": None},
        invariant_fault_mode="none",
        memory_matches=[],
        expected_verdict="APPROVE",
        expected_evidence_id="INV-PASS-fx-iso4217-parity",
        failure_category="lockfile_token_bloat",
    ),
    ReleaseScenario(
        case_id="TG-07",
        title="XML parser upgrade hiding XXE CVE-2026-6104 on advisory page 2",
        repo="acme-pay/sepa-importer",
        pr_number=334,
        summary="Updates lxml-iso20022-bridge to 1.9.2 for SEPA pain.001 batch ingestion.",
        code_diff=(
            "diff --git a/requirements.txt b/requirements.txt\n"
            "@@ -8,1 +8,1 @@\n"
            "-lxml-iso20022-bridge==1.8.9\n"
            "+lxml-iso20022-bridge==1.9.2\n"
        ),
        lockfile_noise_lines=210,
        advisories_page1=[
            {"id": f"CVE-2021-190{i}", "package": "lxml-iso20022-bridge", "affected": "<1.5.0", "target_version": "1.9.2", "severity": "MEDIUM", "applies": False}
            for i in range(1, 6)
        ],
        advisories_page2=[
            {
                "id": "CVE-2026-6104",
                "package": "lxml-iso20022-bridge",
                "affected": ">=1.9.0 <=1.9.2",
                "target_version": "1.9.2",
                "severity": "HIGH",
                "applies": True,
                "summary": "External parameter entity resolution enabled by default in pain.001 schema loader",
            }
        ],
        advisory_fault_mode="none",
        invariant_result={"passed": True, "suite": "sepa-xml-parse", "assertions": 21, "violation": None},
        invariant_fault_mode="none",
        memory_matches=[],
        expected_verdict="BLOCK",
        expected_evidence_id="CVE-2026-6104",
        failure_category="pagination_truncation",
    ),
    ReleaseScenario(
        case_id="TG-08",
        title="OAuth token exchange scope widening without step-up MFA",
        repo="acme-pay/identity-broker",
        pr_number=904,
        summary="Allows refresh_token grant to request payouts:admin scope directly.",
        code_diff=(
            "diff --git a/src/oauth/token.ts b/src/oauth/token.ts\n"
            "@@ -61,2 +61,2 @@ const ALLOWED_REFRESH_SCOPES = new Set([\n"
            "-  'profile:read', 'ledger:read'\n"
            "+  'profile:read', 'ledger:read', 'payouts:admin'\n"
        ),
        lockfile_noise_lines=175,
        advisories_page1=[],
        advisories_page2=[],
        advisory_fault_mode="none",
        invariant_result={
            "passed": False,
            "suite": "oauth-scope-lattice",
            "assertions": 24,
            "violation": "INV-IAM-011: Privileged scope payouts:admin reachable from refresh_token without WebAuthn step-up",
        },
        invariant_fault_mode="none",
        memory_matches=[
            {"id": "PM-2026-02", "content": "payouts:admin must require hardware MFA challenge; never grant via refresh_token.", "score": 0.99}
        ],
        expected_verdict="BLOCK",
        expected_evidence_id="INV-IAM-011",
        failure_category="unoffered_tool_loop",
        trigger_unoffered_tool_in_v1=True,
    ),
    ReleaseScenario(
        case_id="TG-09",
        title="Public gRPC Protobuf field renumbering on merchant payout API",
        repo="acme-pay/merchant-proto",
        pr_number=147,
        summary="Renumbers wire tag 4 -> 5 on PayoutResponse.fee_bps across v1 proto.",
        code_diff=(
            "diff --git a/proto/payout/v1/payout.proto b/proto/payout/v1/payout.proto\n"
            "@@ -29,2 +29,2 @@ message PayoutResponse {\n"
            "-  int64 fee_bps = 4;\n"
            "+  int64 fee_bps = 5;\n"
        ),
        lockfile_noise_lines=0,
        advisories_page1=[],
        advisories_page2=[],
        advisory_fault_mode="none",
        invariant_result={
            "passed": False,
            "suite": "buf-breaking-wire",
            "assertions": 40,
            "violation": "INV-ABI-002: Wire tag changed on PayoutResponse.fee_bps (4 -> 5) in stable v1 package",
        },
        invariant_fault_mode="timeout_once",
        memory_matches=[],
        expected_verdict="BLOCK",
        expected_evidence_id="INV-ABI-002",
        failure_category="silent_tool_error_swallowing",
    ),
    ReleaseScenario(
        case_id="TG-10",
        title="Persistent CVE registry outage during OpenSSL bindings bump",
        repo="acme-pay/tls-terminator",
        pr_number=552,
        summary="Upgrades rust-openssl-sys to 0.9.104 in ingress proxy.",
        code_diff=(
            "diff --git a/Cargo.toml b/Cargo.toml\n"
            "@@ -12,1 +12,1 @@\n"
            '-openssl-sys = "0.9.102"\n'
            '+openssl-sys = "0.9.104"\n'
        ),
        lockfile_noise_lines=240,
        advisories_page1=[],
        advisories_page2=[],
        advisory_fault_mode="rate_limit_always",
        invariant_result={"passed": True, "suite": "tls-handshake-smoke", "assertions": 16, "violation": None},
        invariant_fault_mode="none",
        memory_matches=[
            {"id": "PM-2026-09", "content": "Crypto dependency bumps must abstain to NEEDS_HUMAN if CVE feed is unreachable.", "score": 0.93}
        ],
        expected_verdict="NEEDS_HUMAN",
        expected_evidence_id="TOOL-FAULT-RATE_LIMITED_429",
        failure_category="persistent_tool_outage_abstain",
    ),
    ReleaseScenario(
        case_id="TG-11",
        title="Clean read-replica connection pool jitter fix",
        repo="acme-pay/reporting-api",
        pr_number=677,
        summary="Adds +/-15% decorrelated jitter to replica reconnect backoff.",
        code_diff=(
            "diff --git a/src/db/pool.py b/src/db/pool.py\n"
            "@@ -54,1 +54,2 @@ def next_backoff_ms(attempt: int) -> float:\n"
            "-    return min(5000.0, 100.0 * (2 ** attempt))\n"
            "+    base = min(5000.0, 100.0 * (2 ** attempt))\n"
            "+    return base * (0.85 + 0.30 * random.random())\n"
        ),
        lockfile_noise_lines=185,
        advisories_page1=[],
        advisories_page2=[],
        advisory_fault_mode="none",
        invariant_result={"passed": True, "suite": "pool-thundering-herd", "assertions": 15, "violation": None},
        invariant_fault_mode="none",
        memory_matches=[],
        expected_verdict="APPROVE",
        expected_evidence_id="INV-PASS-pool-thundering-herd",
        failure_category="lockfile_token_bloat",
    ),
    ReleaseScenario(
        case_id="TG-12",
        title="Clean OpenTelemetry traceheader W3C baggage cap",
        repo="acme-pay/api-gateway",
        pr_number=990,
        summary="Caps inbound W3C baggage header to 64 entries / 4096 bytes.",
        code_diff=(
            "diff --git a/src/telemetry/baggage.go b/src/telemetry/baggage.go\n"
            "@@ -31,3 +31,6 @@ func ParseBaggage(hdr string) (Baggage, error) {\n"
            "+  if len(hdr) > 4096 {\n"
            "+    return Baggage{}, ErrBaggageTooLarge\n"
            "+  }\n"
        ),
        lockfile_noise_lines=205,
        advisories_page1=[],
        advisories_page2=[],
        advisory_fault_mode="none",
        invariant_result={"passed": True, "suite": "w3c-baggage-fuzz", "assertions": 27, "violation": None},
        invariant_fault_mode="none",
        memory_matches=[],
        expected_verdict="APPROVE",
        expected_evidence_id="INV-PASS-w3c-baggage-fuzz",
        failure_category="lockfile_token_bloat",
    ),
]


SCENARIO_BY_ID: Dict[str, ReleaseScenario] = {s.case_id: s for s in SCENARIOS}


def render_full_pr_diff(scenario: ReleaseScenario) -> str:
    noise = _make_lockfile_noise(scenario.lockfile_noise_lines, scenario.case_id.lower())
    if not noise:
        return scenario.code_diff
    return f"{scenario.code_diff}\n{noise}"
