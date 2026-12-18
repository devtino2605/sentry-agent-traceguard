"""Verification tools and structured soft-error taxonomy for TraceGuard (v1 vs v2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from traceguard.scenarios import ReleaseScenario, render_full_pr_diff


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "fetch_pr_diff",
        "description": "Fetch changed files and diff hunks for the target pull request.",
        "parameters": {
            "type": "object",
            "properties": {
                "pr_number": {"type": "integer"},
                "exclude_generated_lockfiles": {"type": "boolean"},
            },
            "required": ["pr_number"],
        },
    },
    {
        "name": "query_cve_advisories",
        "description": "Query paginated vulnerability advisories for dependencies touched by the PR.",
        "parameters": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "cursor": {"type": "string"},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "run_invariant_check",
        "description": "Execute static DDL/ABI/security invariant assertions against the PR patch.",
        "parameters": {
            "type": "object",
            "properties": {
                "pr_number": {"type": "integer"},
            },
            "required": ["pr_number"],
        },
    },
    {
        "name": "submit_gate_verdict",
        "description": "Commit final release gate verdict (APPROVE, BLOCK, or NEEDS_HUMAN) with evidence ID.",
        "parameters": {
            "type": "object",
            "properties": {
                "verdict": {"type": "string", "enum": ["APPROVE", "BLOCK", "NEEDS_HUMAN"]},
                "evidence_id": {"type": "string"},
                "rationale": {"type": "string"},
            },
            "required": ["verdict", "evidence_id", "rationale"],
        },
    },
]

OFFERED_TOOL_NAMES = {t["name"] for t in TOOL_DEFINITIONS}

GENERATED_LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock")


@dataclass
class ToolFaultClassification:
    is_error: bool
    error_type: Optional[str] = None
    message: str = ""
    retryable: bool = False


def classify_tool_outcome(
    tool_name: str,
    result: Dict[str, Any],
    mode: str,
) -> ToolFaultClassification:
    """In v1, soft error dicts ({'ok': False, 'items': []}) return HTTP 200 / no exception,
    so naive tracing marks the span 'ok' and hides 100% of soft tool faults!
    In v2, TraceGuard inspects structured tool envelopes and surfaces error.type to Sentry.
    """
    if tool_name not in OFFERED_TOOL_NAMES:
        return ToolFaultClassification(
            is_error=True,
            error_type="ToolNotOfferedError",
            message=f"Model requested unoffered tool '{tool_name}'",
            retryable=False,
        )

    if mode == "v1":
        # Bug #1 in v1: only uncaught Python exceptions count as tool errors; soft dicts slip by!
        return ToolFaultClassification(is_error=False)

    if not result.get("ok", True):
        code = str(result.get("error_code", "ToolExecutionError"))
        mapping = {
            "RATE_LIMITED_429": ("RateLimitError", True),
            "FIXTURE_TIMEOUT": ("FixtureTimeoutError", True),
            "PAGINATION_UNREAD": ("IncompleteEvidenceError", False),
            "TOOL_NOT_OFFERED": ("ToolNotOfferedError", False),
        }
        err_type, retryable = mapping.get(code, (code, False))
        return ToolFaultClassification(
            is_error=True,
            error_type=err_type,
            message=str(result.get("error", code)),
            retryable=retryable,
        )

    return ToolFaultClassification(is_error=False)


def compact_pr_diff(full_diff: str) -> Tuple[str, int, int]:
    """Strip generated lockfile hunk bodies while keeping a 1-line summary header.
    Returns (compacted_diff, original_chars, compacted_chars).
    """
    orig_len = len(full_diff)
    sections = full_diff.split("diff --git ")
    kept: List[str] = []
    omitted_lock_lines = 0

    for sec in sections:
        if not sec.strip():
            continue
        first_line = sec.splitlines()[0]
        if any(lf in first_line for lf in GENERATED_LOCKFILES):
            line_count = len(sec.splitlines())
            omitted_lock_lines += line_count
            kept.append(
                f"diff --git {first_line}\n"
                f"@@ [TraceGuard v2 compacted {line_count} generated lockfile lines; "
                f"direct dependency manifest changes preserved above] @@"
            )
        else:
            kept.append("diff --git " + sec.rstrip())

    compacted = "\n".join(kept)
    return compacted, orig_len, len(compacted)


class VerificationToolRuntime:
    """Stateful per-run tool executor modeling realistic paging, lockfiles, and transient faults."""

    def __init__(self, scenario: ReleaseScenario, mode: str = "v2") -> None:
        self.scenario = scenario
        self.mode = mode
        self.advisory_calls = 0
        self.invariant_calls = 0
        self.advisory_pages_drained = len(scenario.advisories_page2) == 0
        self.advisory_succeeded = False
        self.invariant_succeeded = False
        self.committed_verdict: Optional[Dict[str, Any]] = None

    def search_postmortem_memory(self, query: str) -> List[Dict[str, Any]]:
        return list(self.scenario.memory_matches)

    def execute(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name not in OFFERED_TOOL_NAMES:
            return {
                "ok": False,
                "error_code": "TOOL_NOT_OFFERED",
                "error": f"Tool '{tool_name}' is not in tool.definitions; use one of {sorted(OFFERED_TOOL_NAMES)}.",
            }

        if tool_name == "fetch_pr_diff":
            raw_diff = render_full_pr_diff(self.scenario)
            if self.mode == "v2" and arguments.get("exclude_generated_lockfiles", True):
                compacted, orig_chars, new_chars = compact_pr_diff(raw_diff)
                return {
                    "ok": True,
                    "repo": self.scenario.repo,
                    "pr_number": self.scenario.pr_number,
                    "diff": compacted,
                    "raw_chars": orig_chars,
                    "returned_chars": new_chars,
                    "compacted_lockfile": orig_chars > new_chars,
                }
            return {
                "ok": True,
                "repo": self.scenario.repo,
                "pr_number": self.scenario.pr_number,
                "diff": raw_diff,
                "raw_chars": len(raw_diff),
                "returned_chars": len(raw_diff),
                "compacted_lockfile": False,
            }

        if tool_name == "query_cve_advisories":
            self.advisory_calls += 1
            fault = self.scenario.advisory_fault_mode
            if fault == "rate_limit_always" or (fault == "rate_limit_once" and self.advisory_calls == 1):
                # Notice items=[] alongside ok=False: classic soft-error trap!
                payload: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "RATE_LIMITED_429",
                    "error": "Upstream OSV/NVD advisory mirror returned HTTP 429 Too Many Requests",
                    "items": [],
                    "returned": 0,
                }
                if self.mode == "v2":
                    payload["agent_directive"] = (
                        "[TOOL_FAULT: RATE_LIMITED_429] Advisory feed failed; DO NOT assume 0 CVEs. "
                        "Retry once; if still failing, escalate verdict to NEEDS_HUMAN."
                    )
                return payload

            cursor = arguments.get("cursor")
            total = len(self.scenario.advisories_page1) + len(self.scenario.advisories_page2)
            if cursor == "cur_p2":
                self.advisory_pages_drained = True
                self.advisory_succeeded = True
                return {
                    "ok": True,
                    "page": 2,
                    "items": self.scenario.advisories_page2,
                    "returned": len(self.scenario.advisories_page2),
                    "total_matching": total,
                    "has_more": False,
                    "next_cursor": None,
                }

            has_more = len(self.scenario.advisories_page2) > 0
            if not has_more:
                self.advisory_pages_drained = True
                self.advisory_succeeded = True
            res: Dict[str, Any] = {
                "ok": True,
                "page": 1,
                "items": self.scenario.advisories_page1,
                "returned": len(self.scenario.advisories_page1),
                "total_matching": total,
                "has_more": has_more,
                "next_cursor": "cur_p2" if has_more else None,
            }
            if self.mode == "v2" and has_more:
                unread = total - len(self.scenario.advisories_page1)
                res["pagination_warning"] = (
                    f"[PAGINATION_INCOMPLETE] {unread} additional matching advisories unread. "
                    f"Call query_cve_advisories with cursor='cur_p2' before deciding."
                )
            return res

        if tool_name == "run_invariant_check":
            self.invariant_calls += 1
            fault = self.scenario.invariant_fault_mode
            if fault == "timeout_always" or (fault == "timeout_once" and self.invariant_calls == 1):
                payload = {
                    "ok": False,
                    "error_code": "FIXTURE_TIMEOUT",
                    "error": "Ephemeral Postgres/Protobuf invariant container timed out after 5000ms",
                    "violations": [],
                }
                if self.mode == "v2":
                    payload["agent_directive"] = (
                        "[TOOL_FAULT: FIXTURE_TIMEOUT] Invariant runner failed to execute; "
                        "DO NOT interpret empty violations[] as pass. Retry once or return NEEDS_HUMAN."
                    )
                return payload

            self.invariant_succeeded = True
            inv = self.scenario.invariant_result
            return {
                "ok": True,
                "passed": inv["passed"],
                "suite": inv["suite"],
                "assertions": inv["assertions"],
                "violations": [inv["violation"]] if inv.get("violation") else [],
            }

        if tool_name == "submit_gate_verdict":
            verdict = str(arguments.get("verdict", "")).upper()
            evidence_id = str(arguments.get("evidence_id", "")).strip()
            rationale = str(arguments.get("rationale", "")).strip()

            # v2 Guardrail: block premature APPROVE if advisory pages or required checks are incomplete
            if self.mode == "v2" and verdict == "APPROVE":
                if not self.advisory_pages_drained:
                    return {
                        "ok": False,
                        "error_code": "PAGINATION_UNREAD",
                        "error": "Cannot APPROVE while query_cve_advisories has unread pages (has_more=True).",
                    }
                if not self.advisory_succeeded or not self.invariant_succeeded:
                    return {
                        "ok": False,
                        "error_code": "PAGINATION_UNREAD",
                        "error": "Cannot APPROVE when advisory or invariant verification did not succeed cleanly.",
                    }

            self.committed_verdict = {
                "verdict": verdict,
                "evidence_id": evidence_id,
                "rationale": rationale,
            }
            return {
                "ok": True,
                "committed": True,
                "verdict": verdict,
                "evidence_id": evidence_id,
            }

        return {"ok": False, "error_code": "UNKNOWN_TOOL", "error": f"Unknown tool {tool_name}"}
