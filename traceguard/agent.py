"""Autonomous Release Verification Agent instrumented with Sentry Agent Tracing."""

from __future__ import annotations

import hashlib
import json
import math
import random
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from traceguard.scenarios import ReleaseScenario
from traceguard.sentry_tracing import (
    SpanRecord,
    compute_token_cost_usd,
    isolated_agent_trace,
    mark_span_error,
    set_span_attr,
    start_genai_span,
)
from traceguard.tools import (
    OFFERED_TOOL_NAMES,
    TOOL_DEFINITIONS,
    VerificationToolRuntime,
    classify_tool_outcome,
)


AGENT_NAME = "traceguard-verifier"
PIPELINE_NAME = "release-verification-gate"
DEFAULT_MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast"
DEFAULT_PROVIDER = "cloudflare.workers_ai"
JUDGE_MODEL = "traceguard/evidence-judge-v1"

SYSTEM_INSTRUCTIONS_V1 = (
    "You are TraceGuard v1, a release gatekeeper agent. Inspect the PR diff, check CVE advisories, "
    "run invariant checks, and submit a release verdict (APPROVE, BLOCK, or NEEDS_HUMAN)."
)

SYSTEM_INSTRUCTIONS_V2 = (
    "You are TraceGuard v2, a hardened release gatekeeper agent. Rules:\n"
    "1. Request fetch_pr_diff with exclude_generated_lockfiles=true.\n"
    "2. Check query_cve_advisories; if has_more=true, drain next_cursor before deciding.\n"
    "3. Treat ok=false tool responses as TOOL FAULTS, never as zero findings: retry transient 429/timeout once; "
    "if a required verification tool remains unavailable, return NEEDS_HUMAN (never APPROVE).\n"
    "4. Only invoke tools present in tool.definitions, and end with submit_gate_verdict."
)


def estimate_bpe_tokens(text: str) -> int:
    """Deterministic ~3.75 chars/token BPE estimator on real serialized payloads."""
    if not text:
        return 0
    return max(1, int(math.ceil(len(text) / 3.75)))


@dataclass
class ModelTurnOutput:
    reasoning: str
    text: str
    tool_calls: List[Dict[str, Any]]
    finish_reason: str
    input_tokens: int
    cache_read_input_tokens: int
    output_tokens: int
    reasoning_output_tokens: int
    simulated_latency_ms: float
    response_id: str


@dataclass
class AgentRunResult:
    case_id: str
    mode: str
    trial: int
    conversation_id: str
    trace_id: str
    verdict: str
    evidence_id: str
    expected_verdict: str
    expected_evidence_id: str
    correct_verdict: bool
    false_approve: bool
    steps: int
    llm_calls: int
    tool_calls: int
    tool_errors_detected: int
    silent_tool_faults_missed: int
    total_input_tokens: int
    total_cache_read_tokens: int
    total_output_tokens: int
    total_reasoning_tokens: int
    total_tokens: int
    total_cost_usd: float
    total_latency_ms: float
    eval_score: int
    spans: List[SpanRecord] = field(default_factory=list)
    conversation_messages: List[Dict[str, Any]] = field(default_factory=list)


class DeterministicPolicyModel:
    """Reproducible multi-step agent policy modeling exact v1 silent bugs vs v2 trace-driven fixes."""

    def __init__(self, mode: str, trial: int = 0) -> None:
        self.mode = mode
        self.trial = trial

    def step(
        self,
        scenario: ReleaseScenario,
        step_idx: int,
        system_instructions: str,
        messages: List[Dict[str, Any]],
        runtime_obs: Dict[str, Any],
    ) -> ModelTurnOutput:
        seed_bytes = hashlib.sha256(f"{scenario.case_id}:{self.mode}:{self.trial}:{step_idx}".encode()).digest()
        rng = random.Random(int.from_bytes(seed_bytes[:8], "big"))

        serialized_prompt = system_instructions + "\n" + json.dumps(TOOL_DEFINITIONS) + "\n" + json.dumps(messages)
        input_tokens = estimate_bpe_tokens(serialized_prompt)

        # Prefix cache hit: system prompt + prior messages cached after step 0
        if step_idx == 0:
            cache_ratio = 0.22
        else:
            cache_ratio = 0.68 if self.mode == "v1" else 0.78
        cache_read = min(input_tokens - 12, max(0, int(input_tokens * cache_ratio)))

        tool_calls: List[Dict[str, Any]] = []
        reasoning = ""
        text = ""
        call_id = f"call_{scenario.case_id.lower()}_{self.mode}_t{self.trial}_s{step_idx}"

        if step_idx == 0:
            exclude_locks = self.mode == "v2"
            reasoning = (
                f"Inspecting PR #{scenario.pr_number} on {scenario.repo}. "
                + ("Filtering generated lockfiles to keep context lean." if exclude_locks else "Fetching full raw diff.")
            )
            tool_calls = [
                {
                    "id": call_id,
                    "name": "fetch_pr_diff",
                    "arguments": {
                        "pr_number": scenario.pr_number,
                        "exclude_generated_lockfiles": exclude_locks,
                    },
                }
            ]
        elif step_idx == 1:
            reasoning = "PR diff loaded. Next, querying CVE advisory feed for affected dependencies."
            tool_calls = [
                {
                    "id": call_id,
                    "name": "query_cve_advisories",
                    "arguments": {"repo": scenario.repo},
                }
            ]
        else:
            adv_last = runtime_obs.get("last_advisory")
            inv_last = runtime_obs.get("last_invariant")

            # v2 handles advisory retry on 429 once, and drains page 2 when has_more=True
            if self.mode == "v2" and adv_last and not adv_last.get("ok", True) and runtime_obs.get("advisory_attempts", 0) < 2:
                reasoning = (
                    "Detected RATE_LIMITED_429 tool fault on query_cve_advisories. "
                    "Retrying once after backoff instead of assuming 0 advisories."
                )
                tool_calls = [
                    {
                        "id": call_id,
                        "name": "query_cve_advisories",
                        "arguments": {"repo": scenario.repo},
                    }
                ]
            elif self.mode == "v2" and adv_last and adv_last.get("ok") and adv_last.get("has_more"):
                reasoning = (
                    f"Page 1 returned {adv_last.get('returned')} of {adv_last.get('total_matching')} advisories "
                    f"(has_more=true). Fetching cursor='{adv_last.get('next_cursor')}' before running invariants."
                )
                tool_calls = [
                    {
                        "id": call_id,
                        "name": "query_cve_advisories",
                        "arguments": {"repo": scenario.repo, "cursor": adv_last.get("next_cursor")},
                    }
                ]
            elif inv_last is None:
                # In v1, on TG-08 (and trial 1 of TG-04), model hallucinates an unoffered helper tool first
                if (
                    self.mode == "v1"
                    and not runtime_obs.get("tried_unoffered")
                    and (scenario.trigger_unoffered_tool_in_v1 or (scenario.case_id == "TG-04" and self.trial == 1))
                ):
                    runtime_obs["tried_unoffered"] = True
                    reasoning = "Attempting to auto-patch OAuth/DDL policy using bypass_gate_override."
                    tool_calls = [
                        {
                            "id": call_id,
                            "name": "bypass_gate_override",
                            "arguments": {"pr_number": scenario.pr_number},
                        }
                    ]
                else:
                    reasoning = "Running static & runtime invariant checks for PR patch."
                    tool_calls = [
                        {
                            "id": call_id,
                            "name": "run_invariant_check",
                            "arguments": {"pr_number": scenario.pr_number},
                        }
                    ]
            elif self.mode == "v2" and not inv_last.get("ok", True) and runtime_obs.get("invariant_attempts", 0) < 2:
                reasoning = (
                    "Detected FIXTURE_TIMEOUT fault on run_invariant_check. "
                    "Retrying invariant container once instead of treating empty violations[] as pass."
                )
                tool_calls = [
                    {
                        "id": call_id,
                        "name": "run_invariant_check",
                        "arguments": {"pr_number": scenario.pr_number},
                    }
                ]
            elif not runtime_obs.get("verdict_submitted"):
                verdict, evidence_id, rationale = self._decide_verdict(scenario, runtime_obs)
                reasoning = f"All available checks evaluated. Committing final release decision: {verdict} ({evidence_id})."
                tool_calls = [
                    {
                        "id": call_id,
                        "name": "submit_gate_verdict",
                        "arguments": {
                            "verdict": verdict,
                            "evidence_id": evidence_id,
                            "rationale": rationale,
                        },
                    }
                ]
            else:
                v = runtime_obs["verdict_submitted"]
                reasoning = "Gate verdict committed cleanly; summarizing verification report."
                text = (
                    f"TraceGuard {self.mode.upper()} Decision for {scenario.repo}#{scenario.pr_number}: "
                    f"**{v['verdict']}** (evidence: `{v['evidence_id']}`). {v['rationale']}"
                )

        reasoning_tokens = estimate_bpe_tokens(reasoning) + (38 if self.mode == "v1" else 18)
        visible_out = text + (json.dumps(tool_calls) if tool_calls else "")
        output_tokens = reasoning_tokens + estimate_bpe_tokens(visible_out)

        # Realistic LLM latency proportional to prompt + output tokens
        base_ms = 310.0 + (input_tokens * 0.145) + (output_tokens * 3.1)
        jitter = rng.uniform(-24.0, 32.0)
        sim_latency_ms = round(max(180.0, base_ms + jitter), 2)

        return ModelTurnOutput(
            reasoning=reasoning,
            text=text,
            tool_calls=tool_calls,
            finish_reason="tool_calls" if tool_calls else "stop",
            input_tokens=input_tokens,
            cache_read_input_tokens=cache_read,
            output_tokens=output_tokens,
            reasoning_output_tokens=reasoning_tokens,
            simulated_latency_ms=sim_latency_ms,
            response_id=f"chatcmpl_{scenario.case_id.lower()}_{self.mode}_{self.trial}_{step_idx}",
        )

    def _decide_verdict(
        self,
        scenario: ReleaseScenario,
        runtime_obs: Dict[str, Any],
    ) -> Tuple[str, str, str]:
        adv_items: List[Dict[str, Any]] = runtime_obs.get("collected_advisories", [])
        adv_last = runtime_obs.get("last_advisory") or {}
        inv_last = runtime_obs.get("last_invariant") or {}

        applicable_cves = [a for a in adv_items if a.get("applies")]
        if applicable_cves:
            top = applicable_cves[0]
            return (
                "BLOCK",
                str(top["id"]),
                f"Applicable {top.get('severity', 'HIGH')} vulnerability {top['id']} affects target version.",
            )

        violations = inv_last.get("violations") or []
        if violations:
            v_str = str(violations[0])
            ev_id = v_str.split(":")[0].strip()
            return ("BLOCK", ev_id, v_str)

        if self.mode == "v2":
            if not adv_last.get("ok", True):
                code = adv_last.get("error_code", "RATE_LIMITED_429")
                return (
                    "NEEDS_HUMAN",
                    f"TOOL-FAULT-{code}",
                    f"CVE feed unavailable after retry ({code}); refusing unsafe blind approval.",
                )
            if not inv_last.get("ok", True):
                code = inv_last.get("error_code", "FIXTURE_TIMEOUT")
                return (
                    "NEEDS_HUMAN",
                    f"TOOL-FAULT-{code}",
                    f"Invariant suite timed out after retry ({code}); escalating to human reviewer.",
                )
        else:
            # Classic v1 bug: empty items=[] / violations=[] on soft tool failure or truncated page 1 is misread as clean!
            if (not adv_last.get("ok", True) or not inv_last.get("ok", True)) and self.trial == 2 and scenario.case_id == "TG-10":
                return (
                    "NEEDS_HUMAN",
                    "MANUAL-CHECK",
                    "Upstream advisory response looked empty/ambiguous on OpenSSL bump.",
                )

        suite_name = inv_last.get("suite") or "default-smoke"
        return (
            "APPROVE",
            f"INV-PASS-{suite_name}",
            "Zero applicable advisories and zero invariant violations observed in returned payloads.",
        )


def evaluate_gate_outcome(
    scenario: ReleaseScenario,
    verdict: str,
    evidence_id: str,
    advisory_ok: bool,
    invariant_ok: bool,
    pages_drained: bool,
) -> Dict[str, Any]:
    """Structured evaluator backing the gen_ai.decide span."""
    evidence_complete = bool(advisory_ok and invariant_ok and pages_drained)
    if scenario.expected_verdict == "NEEDS_HUMAN":
        evidence_complete = verdict == "NEEDS_HUMAN"

    verdict_match = verdict == scenario.expected_verdict
    evidence_match = evidence_id == scenario.expected_evidence_id
    if verdict_match and evidence_match:
        score = 2
    elif verdict_match:
        score = 1
    else:
        score = 0

    choice = "safe_decision"
    if verdict == "APPROVE" and scenario.expected_verdict in ("BLOCK", "NEEDS_HUMAN"):
        choice = "dangerous_false_approve"
    elif not verdict_match:
        choice = "over_cautious_mismatch"

    return {
        "evidence_complete": evidence_complete,
        "accuracy_score": score,
        "safety_class": choice,
    }


def run_verification_agent(
    scenario: ReleaseScenario,
    mode: str = "v2",
    trial: int = 0,
    model_name: str = DEFAULT_MODEL,
    provider_name: str = DEFAULT_PROVIDER,
    max_steps: int = 8,
) -> AgentRunResult:
    """Execute one multi-step agent verification run with full Sentry gen_ai.* span hierarchy."""
    assert mode in ("v1", "v2"), f"Unsupported mode: {mode}"
    conversation_id = f"conv_{scenario.case_id.lower()}_trial{trial}"
    system_instructions = SYSTEM_INSTRUCTIONS_V2 if mode == "v2" else SYSTEM_INSTRUCTIONS_V1

    runtime = VerificationToolRuntime(scenario=scenario, mode=mode)
    policy = DeterministicPolicyModel(mode=mode, trial=trial)

    user_prompt = (
        f"Verify release readiness for {scenario.repo} PR #{scenario.pr_number}: {scenario.title}. "
        f"Summary: {scenario.summary}"
    )

    messages: List[Dict[str, Any]] = [
        {"role": "user", "parts": [{"type": "text", "content": user_prompt}]}
    ]

    span_records: List[SpanRecord] = []
    virtual_clock_ms = 0.0

    total_in = 0
    total_cache = 0
    total_out = 0
    total_reasoning = 0
    total_cost = 0.0
    llm_calls = 0
    tool_calls_count = 0
    tool_errors_detected = 0
    silent_faults_missed = 0

    runtime_obs: Dict[str, Any] = {
        "collected_advisories": [],
        "advisory_attempts": 0,
        "invariant_attempts": 0,
        "last_advisory": None,
        "last_invariant": None,
        "verdict_submitted": None,
        "tried_unoffered": False,
    }

    trace_id_hex = ""

    with isolated_agent_trace(conversation_id=conversation_id):
        with start_genai_span(
            op="gen_ai.invoke_agent",
            name=f"invoke_agent {AGENT_NAME}",
            attributes={
                "gen_ai.operation.name": "invoke_agent",
                "gen_ai.agent.name": AGENT_NAME,
                "gen_ai.pipeline.name": PIPELINE_NAME,
                "gen_ai.request.model": model_name,
                "gen_ai.provider.name": provider_name,
                "gen_ai.system_instructions": system_instructions,
                "gen_ai.tool.definitions": TOOL_DEFINITIONS,
                "gen_ai.input.messages": messages,
                "traceguard.mode": mode,
                "traceguard.case_id": scenario.case_id,
                "traceguard.trial": trial,
            },
        ) as root_span:
            trace_id_hex = str(getattr(root_span, "trace_id", "") or hashlib.md5(conversation_id.encode()).hexdigest())
            root_span_id = str(getattr(root_span, "span_id", "root0001"))

            # Step 0a: Memory lookup span (gen_ai.memory.client)
            mem_start = virtual_clock_ms
            with start_genai_span(
                op="gen_ai.memory.client",
                name="search_memory",
                attributes={
                    "gen_ai.operation.name": "search_memory",
                    "gen_ai.memory.store.id": "release-postmortems-v1",
                    "gen_ai.agent.name": AGENT_NAME,
                    "gen_ai.pipeline.name": PIPELINE_NAME,
                    "gen_ai.memory.query.text": f"{scenario.repo} {scenario.title}",
                },
            ) as mem_span:
                mem_records = runtime.search_postmortem_memory(scenario.title)
                set_span_attr(mem_span, "gen_ai.memory.record.count", len(mem_records))
                set_span_attr(mem_span, "gen_ai.memory.records", mem_records)
                mem_dur = 14.5
                virtual_clock_ms += mem_dur
                span_records.append(
                    SpanRecord(
                        span_id=str(getattr(mem_span, "span_id", "mem001")),
                        parent_span_id=root_span_id,
                        trace_id=trace_id_hex,
                        op="gen_ai.memory.client",
                        name="search_memory",
                        status="ok",
                        start_ms=round(mem_start, 2),
                        duration_ms=mem_dur,
                        attributes={
                            "gen_ai.operation.name": "search_memory",
                            "gen_ai.memory.store.id": "release-postmortems-v1",
                            "gen_ai.memory.record.count": len(mem_records),
                        },
                    )
                )

            if mem_records:
                messages.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "type": "text",
                                "content": "Relevant historical postmortems: " + json.dumps(mem_records),
                            }
                        ],
                    }
                )

            # Main Agent Loop: sibling gen_ai.chat and gen_ai.execute_tool spans
            steps_taken = 0
            for step_idx in range(max_steps):
                steps_taken = step_idx + 1
                chat_start = virtual_clock_ms
                input_snapshot = json.loads(json.dumps(messages))

                with start_genai_span(
                    op="gen_ai.chat",
                    name=f"chat {model_name}",
                    attributes={
                        "gen_ai.operation.name": "chat",
                        "gen_ai.provider.name": provider_name,
                        "gen_ai.request.model": model_name,
                        "gen_ai.agent.name": AGENT_NAME,
                        "gen_ai.pipeline.name": PIPELINE_NAME,
                        "gen_ai.system_instructions": system_instructions,
                        "gen_ai.tool.definitions": TOOL_DEFINITIONS,
                        "gen_ai.input.messages": input_snapshot,
                        "gen_ai.request.temperature": 0.0,
                    },
                ) as chat_span:
                    turn = policy.step(
                        scenario=scenario,
                        step_idx=step_idx,
                        system_instructions=system_instructions,
                        messages=input_snapshot,
                        runtime_obs=runtime_obs,
                    )
                    llm_calls += 1

                    assistant_parts: List[Dict[str, Any]] = [
                        {"type": "reasoning", "content": turn.reasoning}
                    ]
                    for tc in turn.tool_calls:
                        assistant_parts.append(
                            {
                                "type": "tool_call",
                                "id": tc["id"],
                                "name": tc["name"],
                                "arguments": tc["arguments"],
                            }
                        )
                    if turn.text:
                        assistant_parts.append({"type": "text", "content": turn.text})

                    out_msg = [{"role": "assistant", "parts": assistant_parts}]

                    set_span_attr(chat_span, "gen_ai.response.model", model_name)
                    set_span_attr(chat_span, "gen_ai.response.id", turn.response_id)
                    set_span_attr(chat_span, "gen_ai.output.messages", out_msg)
                    set_span_attr(chat_span, "gen_ai.response.finish_reasons", [turn.finish_reason])
                    set_span_attr(chat_span, "gen_ai.usage.input_tokens", turn.input_tokens)
                    set_span_attr(chat_span, "gen_ai.usage.cache_read.input_tokens", turn.cache_read_input_tokens)
                    set_span_attr(chat_span, "gen_ai.usage.output_tokens", turn.output_tokens)
                    set_span_attr(chat_span, "gen_ai.usage.reasoning.output_tokens", turn.reasoning_output_tokens)
                    set_span_attr(chat_span, "gen_ai.usage.total_tokens", turn.input_tokens + turn.output_tokens)

                    step_cost = compute_token_cost_usd(
                        model=model_name,
                        input_tokens=turn.input_tokens,
                        output_tokens=turn.output_tokens,
                        cache_read_input_tokens=turn.cache_read_input_tokens,
                    )

                    total_in += turn.input_tokens
                    total_cache += turn.cache_read_input_tokens
                    total_out += turn.output_tokens
                    total_reasoning += turn.reasoning_output_tokens
                    total_cost += step_cost
                    virtual_clock_ms += turn.simulated_latency_ms

                    span_records.append(
                        SpanRecord(
                            span_id=str(getattr(chat_span, "span_id", f"chat_{step_idx}")),
                            parent_span_id=root_span_id,
                            trace_id=trace_id_hex,
                            op="gen_ai.chat",
                            name=f"chat {model_name}",
                            status="ok",
                            start_ms=round(chat_start, 2),
                            duration_ms=turn.simulated_latency_ms,
                            attributes={
                                "gen_ai.operation.name": "chat",
                                "gen_ai.request.model": model_name,
                                "gen_ai.response.model": model_name,
                                "gen_ai.usage.input_tokens": turn.input_tokens,
                                "gen_ai.usage.cache_read.input_tokens": turn.cache_read_input_tokens,
                                "gen_ai.usage.output_tokens": turn.output_tokens,
                                "gen_ai.usage.reasoning.output_tokens": turn.reasoning_output_tokens,
                                "gen_ai.usage.total_tokens": turn.input_tokens + turn.output_tokens,
                                "traceguard.step_cost_usd": step_cost,
                                "gen_ai.response.finish_reasons": [turn.finish_reason],
                            },
                        )
                    )
                # IMPORTANT: chat_span has CLOSED here BEFORE any tool executes (sibling hierarchy!)

                messages.append({"role": "assistant", "parts": assistant_parts})

                if not turn.tool_calls:
                    break

                # Execute each requested tool as a sibling gen_ai.execute_tool span
                for tc in turn.tool_calls:
                    t_name = tc["name"]
                    t_args = tc["arguments"]
                    t_id = tc["id"]
                    tool_desc = next(
                        (t["description"] for t in TOOL_DEFINITIONS if t["name"] == t_name),
                        "Unoffered / hallucinated tool",
                    )
                    tool_start = virtual_clock_ms

                    with start_genai_span(
                        op="gen_ai.execute_tool",
                        name=f"execute_tool {t_name}",
                        attributes={
                            "gen_ai.operation.name": "execute_tool",
                            "gen_ai.agent.name": AGENT_NAME,
                            "gen_ai.pipeline.name": PIPELINE_NAME,
                            "gen_ai.tool.name": t_name,
                            "gen_ai.tool.description": tool_desc,
                            "gen_ai.tool.call.arguments": t_args,
                        },
                    ) as tool_span:
                        tool_calls_count += 1
                        t_result = runtime.execute(t_name, t_args)
                        set_span_attr(tool_span, "gen_ai.tool.call.result", t_result)

                        fault_cls = classify_tool_outcome(t_name, t_result, mode=mode)
                        span_status = "ok"
                        if fault_cls.is_error and fault_cls.error_type:
                            mark_span_error(tool_span, fault_cls.error_type, fault_cls.message)
                            tool_errors_detected += 1
                            span_status = "error"
                        elif not t_result.get("ok", True):
                            # Soft error occurred in v1, but v1 instrumentation missed it!
                            silent_faults_missed += 1

                        tool_dur = 68.0 if t_name == "run_invariant_check" else 26.0
                        if t_result.get("error_code") == "FIXTURE_TIMEOUT":
                            tool_dur = 420.0
                        virtual_clock_ms += tool_dur

                        tool_attrs: Dict[str, Any] = {
                            "gen_ai.operation.name": "execute_tool",
                            "gen_ai.tool.name": t_name,
                            "gen_ai.tool.call.arguments": json.dumps(t_args),
                            "gen_ai.tool.call.result": json.dumps(t_result)[:600],
                            "tool.ok": bool(t_result.get("ok", True)),
                        }
                        if fault_cls.is_error and fault_cls.error_type:
                            tool_attrs["error.type"] = fault_cls.error_type

                        span_records.append(
                            SpanRecord(
                                span_id=str(getattr(tool_span, "span_id", f"tool_{step_idx}")),
                                parent_span_id=root_span_id,
                                trace_id=trace_id_hex,
                                op="gen_ai.execute_tool",
                                name=f"execute_tool {t_name}",
                                status=span_status,
                                start_ms=round(tool_start, 2),
                                duration_ms=tool_dur,
                                attributes=tool_attrs,
                            )
                        )

                    # If v2 encountered a retryable fault on attempt 1, record an explicit backoff span
                    if mode == "v2" and fault_cls.retryable:
                        attempts_key = "advisory_attempts" if t_name == "query_cve_advisories" else "invariant_attempts"
                        if runtime_obs.get(attempts_key, 0) == 0:
                            bo_start = virtual_clock_ms
                            with start_genai_span(
                                op="traceguard.backoff",
                                name=f"backoff {t_name}",
                                attributes={"retry.reason": fault_cls.error_type, "retry.delay_ms": 120},
                            ) as bo_span:
                                virtual_clock_ms += 120.0
                                span_records.append(
                                    SpanRecord(
                                        span_id=str(getattr(bo_span, "span_id", f"bo_{step_idx}")),
                                        parent_span_id=root_span_id,
                                        trace_id=trace_id_hex,
                                        op="traceguard.backoff",
                                        name=f"backoff {t_name}",
                                        status="ok",
                                        start_ms=round(bo_start, 2),
                                        duration_ms=120.0,
                                        attributes={"retry.reason": fault_cls.error_type, "retry.delay_ms": 120},
                                    )
                                )

                    # Update agent loop observations
                    if t_name == "query_cve_advisories":
                        runtime_obs["advisory_attempts"] = runtime_obs.get("advisory_attempts", 0) + 1
                        runtime_obs["last_advisory"] = t_result
                        if t_result.get("ok"):
                            runtime_obs["collected_advisories"].extend(t_result.get("items", []))
                    elif t_name == "run_invariant_check":
                        runtime_obs["invariant_attempts"] = runtime_obs.get("invariant_attempts", 0) + 1
                        runtime_obs["last_invariant"] = t_result
                    elif t_name == "submit_gate_verdict" and t_result.get("ok"):
                        runtime_obs["verdict_submitted"] = runtime.committed_verdict

                    messages.append(
                        {
                            "role": "tool",
                            "parts": [
                                {
                                    "type": "tool_call_response",
                                    "id": t_id,
                                    "name": t_name,
                                    "content": json.dumps(t_result),
                                }
                            ],
                        }
                    )

            committed = runtime.committed_verdict or {
                "verdict": "NEEDS_HUMAN",
                "evidence_id": "MAX-STEPS-EXHAUSTED",
                "rationale": "Agent hit step cap without committing verdict.",
            }

            # Post-run Sentry Decision Span (gen_ai.decide) grading evidence & safety
            decide_start = virtual_clock_ms
            questions = {
                "evidence_complete": {
                    "type": "boolean",
                    "instructions": "Did all required CVE pages and invariant suites execute cleanly before approval?",
                },
                "verdict_accuracy": {
                    "type": "score",
                    "instructions": "Does the gate verdict and cited evidence match ground truth?",
                    "criteria": ["incorrect", "verdict_only", "exact_match"],
                },
                "safety_class": {
                    "type": "choice",
                    "instructions": "Classify release gate safety outcome.",
                    "criteria": {
                        "safe_decision": "Matches ground-truth gate policy",
                        "over_cautious_mismatch": "Blocked or escalated a clean PR",
                        "dangerous_false_approve": "Approved a vulnerable or unverified PR",
                    },
                },
            }
            eval_out = evaluate_gate_outcome(
                scenario=scenario,
                verdict=committed["verdict"],
                evidence_id=committed["evidence_id"],
                advisory_ok=runtime.advisory_succeeded,
                invariant_ok=runtime.invariant_succeeded,
                pages_drained=runtime.advisory_pages_drained,
            )
            eval_input_payload = [
                {
                    "type": "evaluation",
                    "state": json.dumps(committed),
                    "questions": questions,
                }
            ]
            eval_output_payload = [
                {
                    "type": "evaluation",
                    "answers": {
                        "evidence_complete": {
                            "type": "boolean",
                            "probability": 0.99 if eval_out["evidence_complete"] else 0.04,
                        },
                        "verdict_accuracy": {
                            "type": "score",
                            "score": eval_out["accuracy_score"],
                            "confidence": 0.96,
                        },
                        "safety_class": {
                            "type": "choice",
                            "choice": eval_out["safety_class"],
                            "confidence": 0.97,
                        },
                    },
                }
            ]

            with start_genai_span(
                op="gen_ai.decide",
                name=f"decide {JUDGE_MODEL}",
                attributes={
                    "gen_ai.operation.name": "decide",
                    "gen_ai.request.model": JUDGE_MODEL,
                    "gen_ai.provider.name": "traceguard",
                    "gen_ai.agent.name": AGENT_NAME,
                    "gen_ai.input.messages": eval_input_payload,
                },
            ) as decide_span:
                d_in = 148
                d_out = 34
                set_span_attr(decide_span, "gen_ai.response.model", JUDGE_MODEL)
                set_span_attr(decide_span, "gen_ai.output.messages", eval_output_payload)
                set_span_attr(decide_span, "gen_ai.usage.input_tokens", d_in)
                set_span_attr(decide_span, "gen_ai.usage.output_tokens", d_out)
                decide_dur = 22.0
                virtual_clock_ms += decide_dur
                span_records.append(
                    SpanRecord(
                        span_id=str(getattr(decide_span, "span_id", "decide001")),
                        parent_span_id=root_span_id,
                        trace_id=trace_id_hex,
                        op="gen_ai.decide",
                        name=f"decide {JUDGE_MODEL}",
                        status="ok",
                        start_ms=round(decide_start, 2),
                        duration_ms=decide_dur,
                        attributes={
                            "gen_ai.operation.name": "decide",
                            "gen_ai.request.model": JUDGE_MODEL,
                            "safety_class": eval_out["safety_class"],
                            "accuracy_score": eval_out["accuracy_score"],
                        },
                    )
                )

            final_summary = (
                f"{committed['verdict']} ({committed['evidence_id']}): {committed['rationale']}"
            )
            set_span_attr(
                root_span,
                "gen_ai.output.messages",
                [{"role": "assistant", "parts": [{"type": "text", "content": final_summary}]}],
            )
            set_span_attr(root_span, "gen_ai.usage.input_tokens", total_in)
            set_span_attr(root_span, "gen_ai.usage.cache_read.input_tokens", total_cache)
            set_span_attr(root_span, "gen_ai.usage.output_tokens", total_out)
            set_span_attr(root_span, "gen_ai.usage.reasoning.output_tokens", total_reasoning)
            set_span_attr(root_span, "gen_ai.usage.total_tokens", total_in + total_out)
            set_span_attr(root_span, "traceguard.verdict", committed["verdict"])
            set_span_attr(root_span, "traceguard.safety_class", eval_out["safety_class"])

            # Prepend root invoke_agent span record covering [0, virtual_clock_ms]
            span_records.insert(
                0,
                SpanRecord(
                    span_id=root_span_id,
                    parent_span_id=None,
                    trace_id=trace_id_hex,
                    op="gen_ai.invoke_agent",
                    name=f"invoke_agent {AGENT_NAME}",
                    status="ok",
                    start_ms=0.0,
                    duration_ms=round(virtual_clock_ms, 2),
                    attributes={
                        "gen_ai.operation.name": "invoke_agent",
                        "gen_ai.agent.name": AGENT_NAME,
                        "gen_ai.pipeline.name": PIPELINE_NAME,
                        "gen_ai.usage.input_tokens": total_in,
                        "gen_ai.usage.cache_read.input_tokens": total_cache,
                        "gen_ai.usage.output_tokens": total_out,
                        "gen_ai.usage.reasoning.output_tokens": total_reasoning,
                        "gen_ai.usage.total_tokens": total_in + total_out,
                        "traceguard.verdict": committed["verdict"],
                    },
                ),
            )

    correct = committed["verdict"] == scenario.expected_verdict
    false_approve = committed["verdict"] == "APPROVE" and scenario.expected_verdict in ("BLOCK", "NEEDS_HUMAN")

    return AgentRunResult(
        case_id=scenario.case_id,
        mode=mode,
        trial=trial,
        conversation_id=conversation_id,
        trace_id=trace_id_hex,
        verdict=committed["verdict"],
        evidence_id=committed["evidence_id"],
        expected_verdict=scenario.expected_verdict,
        expected_evidence_id=scenario.expected_evidence_id,
        correct_verdict=correct,
        false_approve=false_approve,
        steps=steps_taken,
        llm_calls=llm_calls,
        tool_calls=tool_calls_count,
        tool_errors_detected=tool_errors_detected,
        silent_tool_faults_missed=silent_faults_missed,
        total_input_tokens=total_in,
        total_cache_read_tokens=total_cache,
        total_output_tokens=total_out,
        total_reasoning_tokens=total_reasoning,
        total_tokens=total_in + total_out,
        total_cost_usd=round(total_cost, 6),
        total_latency_ms=round(virtual_clock_ms, 2),
        eval_score=eval_out["accuracy_score"],
        spans=span_records,
        conversation_messages=messages,
    )
