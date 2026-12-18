"""Unit & integration test suite for TraceGuard and Sentry Agent Tracing spans."""

from __future__ import annotations

from pathlib import Path
import pytest
import sentry_sdk

from traceguard.agent import run_verification_agent
from traceguard.benchmark import run_full_benchmark
from traceguard.scenarios import SCENARIOS, SCENARIO_BY_ID, render_full_pr_diff
from traceguard.sentry_tracing import (
    SDK_MAJOR,
    compute_token_cost_usd,
    configure_traceguard_sentry,
)
from traceguard.tools import VerificationToolRuntime, classify_tool_outcome, compact_pr_diff


def test_sentry_sdk_minimum_version() -> None:
    parts = [int(x) for x in sentry_sdk.VERSION.split(".")[:2]]
    assert (parts[0] > 2) or (parts[0] == 2 and parts[1] >= 43)


def test_negative_cost_token_subset_guard() -> None:
    # Valid: cache_read (90) <= input_tokens (100)
    cost = compute_token_cost_usd(
        model="@cf/meta/llama-3.3-70b-instruct-fp8-fast",
        input_tokens=1000,
        output_tokens=200,
        cache_read_input_tokens=800,
    )
    assert cost > 0

    # Invalid: passing uncached count (200) as input_tokens while cache_read=800 -> raises
    with pytest.raises(ValueError, match="Token subset violation"):
        compute_token_cost_usd(
            model="@cf/meta/llama-3.3-70b-instruct-fp8-fast",
            input_tokens=200,
            output_tokens=200,
            cache_read_input_tokens=800,
        )


def test_visitor_ip_privacy_disabled_on_sdk3() -> None:
    transport = configure_traceguard_sentry(
        dsn=None,
        environment="test-privacy",
        release="traceguard@test",
        capture_content=True,
        capture_local_envelopes=True,
    )
    assert transport is not None
    client = sentry_sdk.get_client()
    if SDK_MAJOR >= 3:
        dc = client.options.get("data_collection")
        assert dc is not None
        assert dc.get("user_info") is False


def test_lockfile_diff_compaction_preserves_code_and_shrinks_bloat() -> None:
    sc = SCENARIO_BY_ID["TG-01"]
    raw = render_full_pr_diff(sc)
    compacted, orig_len, new_len = compact_pr_diff(raw)
    assert "redis.set" in compacted
    assert "package-lock.json" in compacted
    assert new_len < orig_len * 0.15


def test_soft_tool_error_classification_v1_vs_v2() -> None:
    soft_err = {"ok": False, "error_code": "RATE_LIMITED_429", "items": []}
    c_v1 = classify_tool_outcome("query_cve_advisories", soft_err, mode="v1")
    c_v2 = classify_tool_outcome("query_cve_advisories", soft_err, mode="v2")
    assert c_v1.is_error is False
    assert c_v2.is_error is True
    assert c_v2.error_type == "RateLimitError"
    assert c_v2.retryable is True


def test_unoffered_tool_flagged_with_tool_not_offered_error() -> None:
    sc = SCENARIO_BY_ID["TG-08"]
    rt = VerificationToolRuntime(sc, mode="v2")
    out = rt.execute("bypass_gate_override", {"pr_number": 904})
    assert out["ok"] is False
    cls = classify_tool_outcome("bypass_gate_override", out, mode="v2")
    assert cls.is_error is True
    assert cls.error_type == "ToolNotOfferedError"


def test_sibling_span_hierarchy_chat_closes_before_tool_starts() -> None:
    configure_traceguard_sentry(environment="test", release="traceguard@0.2.0")
    res = run_verification_agent(SCENARIO_BY_ID["TG-01"], mode="v2", trial=0)
    non_root = [s for s in res.spans if s.parent_span_id is not None]
    root_id = res.spans[0].span_id
    # Every child span sits directly under invoke_agent (sibling model & tool spans)
    assert all(s.parent_span_id == root_id for s in non_root)
    # Chronological non-overlapping execution
    for prev, curr in zip(non_root, non_root[1:]):
        assert prev.start_ms + prev.duration_ms <= curr.start_ms + 0.01


def test_real_sentry_envelopes_contain_all_five_genai_span_ops(tmp_path: Path) -> None:
    dump_file = tmp_path / "envelopes.jsonl"
    transport = configure_traceguard_sentry(
        environment="test-envelopes",
        release="traceguard@0.2.0",
        dump_path=dump_file,
    )
    assert transport is not None
    run_verification_agent(SCENARIO_BY_ID["TG-03"], mode="v2", trial=0)
    sentry_sdk.flush(timeout=5.0)

    assert len(transport.envelopes) >= 1
    assert dump_file.exists()
    ops_seen = set()
    for sp in transport.raw_spans:
        attrs = sp.get("attributes") or sp.get("data") or {}
        op_val = sp.get("op") or attrs.get("sentry.op")
        if isinstance(op_val, dict):
            op_val = op_val.get("value")
        if op_val:
            ops_seen.add(op_val)

    for expected_op in (
        "gen_ai.invoke_agent",
        "gen_ai.memory.client",
        "gen_ai.chat",
        "gen_ai.execute_tool",
        "gen_ai.decide",
    ):
        assert expected_op in ops_seen, f"Missing {expected_op} in captured Sentry spans: {ops_seen}"


def test_pagination_truncation_bug_fixed_in_v2() -> None:
    configure_traceguard_sentry(environment="test", release="traceguard@0.2.0")
    r_v1 = run_verification_agent(SCENARIO_BY_ID["TG-02"], mode="v1", trial=0)
    r_v2 = run_verification_agent(SCENARIO_BY_ID["TG-02"], mode="v2", trial=0)
    assert r_v1.verdict == "APPROVE"
    assert r_v1.false_approve is True
    assert r_v2.verdict == "BLOCK"
    assert r_v2.evidence_id == "CVE-2026-4821"
    assert r_v2.false_approve is False


def test_transient_429_rate_limit_retried_and_caught_in_v2() -> None:
    configure_traceguard_sentry(environment="test", release="traceguard@0.2.0")
    r_v1 = run_verification_agent(SCENARIO_BY_ID["TG-03"], mode="v1", trial=0)
    r_v2 = run_verification_agent(SCENARIO_BY_ID["TG-03"], mode="v2", trial=0)
    assert r_v1.verdict == "APPROVE"
    assert r_v1.tool_errors_detected == 0
    assert r_v1.silent_tool_faults_missed == 1

    assert r_v2.verdict == "BLOCK"
    assert r_v2.evidence_id == "CVE-2026-5519"
    assert r_v2.tool_errors_detected == 1


def test_persistent_tool_outage_abstains_to_needs_human_in_v2() -> None:
    configure_traceguard_sentry(environment="test", release="traceguard@0.2.0")
    for cid in ("TG-05", "TG-10"):
        r_v2 = run_verification_agent(SCENARIO_BY_ID[cid], mode="v2", trial=0)
        assert r_v2.verdict == "NEEDS_HUMAN"
        assert r_v2.false_approve is False


def test_full_benchmark_reproducibility_and_improvements(tmp_path: Path) -> None:
    summary = run_full_benchmark(
        output_dir=tmp_path / "out",
        assets_dir=tmp_path / "assets",
        trials=3,
    )
    v1 = summary["v1_baseline"]
    v2 = summary["v2_hardened"]
    assert summary["total_traced_runs"] == 72
    assert v2["accuracy_pct"] == 100.0
    assert v2["dangerous_false_approves"] == 0
    assert v1["dangerous_false_approves"] >= 15
    assert summary["deltas"]["token_reduction_pct"] >= 55.0
    assert (tmp_path / "assets" / "sentry_waterfall_v1_vs_v2.svg").exists()
    assert (tmp_path / "assets" / "sentry_agents_overview.svg").exists()
