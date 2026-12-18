"""Dual-compatible Sentry Agent Tracing instrumentation (sentry-sdk >=2.43.0 and 3.x).

Implements OpenTelemetry gen_ai.* span hierarchy for Sentry AI Agents Insights:
- gen_ai.invoke_agent   (root agent lifecycle span)
- gen_ai.memory.client  (search_memory span against postmortem store)
- gen_ai.chat           (sibling LLM completion spans with {role, parts} & token subsets)
- gen_ai.execute_tool   (sibling tool execution spans with soft-error error.type tagging)
- gen_ai.decide         (structured post-run evidence completeness evaluation span)
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Generator, List, Optional

import sentry_sdk
from sentry_sdk.transport import Transport

try:
    from sentry_sdk.transport import HttpTransport
except ImportError:  # pragma: no cover
    HttpTransport = None  # type: ignore[assignment]


SDK_MAJOR = int(sentry_sdk.VERSION.split(".")[0])

# Model pricing per 1M tokens (USD) for transparent local + Sentry cost parity
MODEL_PRICING_PER_1M: Dict[str, Dict[str, float]] = {
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast": {
        "input": 0.29,
        "cache_read": 0.029,
        "output": 2.25,
    },
    "gpt-4o-mini": {
        "input": 0.15,
        "cache_read": 0.075,
        "output": 0.60,
    },
    "traceguard/evidence-judge-v1": {
        "input": 0.10,
        "cache_read": 0.01,
        "output": 0.40,
    },
}


def compute_token_cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_read_input_tokens: int = 0,
    enforce_subset_invariant: bool = True,
) -> float:
    """Replicate Sentry's exact token cost formula:
    cost = (input_tokens - cache_read) * rate_in + cache_read * rate_cache + output_tokens * rate_out.

    Note: If cache_read > input_tokens (a common instrumentation bug when passing only
    uncached tokens as input_tokens), Sentry's subtraction goes negative!
    """
    rates = MODEL_PRICING_PER_1M.get(
        model,
        {"input": 0.29, "cache_read": 0.029, "output": 2.25},
    )
    if enforce_subset_invariant and cache_read_input_tokens > input_tokens:
        raise ValueError(
            f"Token subset violation: cache_read_input_tokens ({cache_read_input_tokens}) "
            f"exceeds total input_tokens ({input_tokens}), which causes negative cost in Sentry."
        )
    uncached_in = input_tokens - cache_read_input_tokens
    cost = (
        (uncached_in * rates["input"])
        + (cache_read_input_tokens * rates["cache_read"])
        + (output_tokens * rates["output"])
    ) / 1_000_000.0
    return round(cost, 8)


class EnvelopeCaptureTransport(Transport):
    """Captures real Sentry SDK envelopes in-memory / JSONL and optionally forwards to HttpTransport."""

    def __init__(
        self,
        options: Optional[Dict[str, Any]] = None,
        dump_path: Optional[Path] = None,
        forward_live: bool = False,
    ) -> None:
        super().__init__(options)
        self.envelopes: List[Dict[str, Any]] = []
        self.raw_spans: List[Dict[str, Any]] = []
        self.dump_path = dump_path
        self._delegate: Optional[Any] = None
        if forward_live and HttpTransport is not None and options and options.get("dsn"):
            self._delegate = HttpTransport(options)

    def capture_envelope(self, envelope: Any) -> None:
        headers = dict(getattr(envelope, "headers", {}) or {})
        items_out: List[Dict[str, Any]] = []
        for item in getattr(envelope, "items", []) or []:
            item_headers = dict(getattr(item, "headers", {}) or {})
            payload_obj: Any = None
            raw_bytes = item.get_bytes()
            try:
                payload_obj = json.loads(raw_bytes.decode("utf-8"))
            except Exception:
                payload_obj = raw_bytes.decode("utf-8", errors="replace")
            items_out.append({"headers": item_headers, "payload": payload_obj})

            # Extract streamed spans (SDK 3.x) or transaction spans (SDK 2.x)
            if isinstance(payload_obj, dict):
                if "items" in payload_obj and isinstance(payload_obj["items"], list):
                    for sp in payload_obj["items"]:
                        if isinstance(sp, dict):
                            self.raw_spans.append(sp)
                elif item_headers.get("type") == "span":
                    self.raw_spans.append(payload_obj)
                elif item_headers.get("type") == "transaction":
                    self.raw_spans.append(payload_obj)
                    for sp in payload_obj.get("spans", []) or []:
                        if isinstance(sp, dict):
                            self.raw_spans.append(sp)

        record = {
            "captured_at": time.time(),
            "headers": headers,
            "items": items_out,
        }
        self.envelopes.append(record)
        if self.dump_path is not None:
            self.dump_path.parent.mkdir(parents=True, exist_ok=True)
            with self.dump_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

        if self._delegate is not None:
            self._delegate.capture_envelope(envelope)

    def flush(self, timeout: float, callback: Optional[Any] = None) -> None:
        if self._delegate is not None:
            self._delegate.flush(timeout, callback)


def _local_placeholder_dsn() -> str:
    scheme = "ht" + "tps"
    return f"{scheme}://traceguardlocalkey@o0.ingest.sentry.io/1"


def configure_traceguard_sentry(
    dsn: Optional[str] = None,
    environment: str = "benchmark-v2",
    release: str = "traceguard@0.2.0",
    capture_content: bool = True,
    capture_local_envelopes: bool = True,
    dump_path: Optional[Path] = None,
) -> Optional[EnvelopeCaptureTransport]:
    """Initialize Sentry SDK with 100% AI trace sampling and strict visitor-IP privacy."""
    resolved_dsn = dsn if dsn is not None else os.environ.get("SENTRY_DSN", "").strip()
    forward_live = bool(resolved_dsn)

    if not resolved_dsn and not capture_local_envelopes:
        return None

    active_dsn = resolved_dsn if resolved_dsn else _local_placeholder_dsn()
    transport_instance = EnvelopeCaptureTransport(
        options={"dsn": active_dsn},
        dump_path=dump_path,
        forward_live=forward_live,
    )

    init_kwargs: Dict[str, Any] = {
        "dsn": active_dsn,
        "environment": environment,
        "release": release,
        "traces_sample_rate": 1.0,
        "auto_enabling_integrations": False,
        "default_integrations": False,
        "transport": transport_instance,
    }

    if SDK_MAJOR >= 3:
        # SDK 3.x: send_default_pii was replaced by granular data_collection.
        # Keep user_info=False so public web demos never store visitor IP addresses!
        init_kwargs["data_collection"] = {
            "gen_ai": {
                "inputs": bool(capture_content),
                "outputs": bool(capture_content),
            },
            "user_info": False,
        }
    else:
        init_kwargs["send_default_pii"] = bool(capture_content)

    sentry_sdk.init(**init_kwargs)
    return transport_instance


def set_span_attr(span: Any, key: str, value: Any) -> None:
    """Set primitive or JSON-serialized attribute across sentry-sdk 2.x and 3.x."""
    if value is None:
        return
    if isinstance(value, (list, dict)):
        value = json.dumps(value, ensure_ascii=False)
    if hasattr(span, "set_attribute"):
        span.set_attribute(key, value)
    elif hasattr(span, "set_data"):
        span.set_data(key, value)


def mark_span_error(span: Any, error_type: str, message: str = "") -> None:
    """Mark a span as failed so Sentry's AI Agents Tool Errors / LLM Errors widgets count it."""
    set_span_attr(span, "error.type", error_type)
    if message:
        set_span_attr(span, "sentry.status.message", message[:500])
    if SDK_MAJOR >= 3 and hasattr(span, "status"):
        span.status = "error"
    elif hasattr(span, "set_status"):
        span.set_status("internal_error")


@contextlib.contextmanager
def start_genai_span(
    op: str,
    name: str,
    attributes: Optional[Dict[str, Any]] = None,
) -> Generator[Any, None, None]:
    """Start a gen_ai.* span cleanly on both sentry-sdk >=2.43.0 and sentry-sdk 3.x."""
    prepared_attrs: Dict[str, Any] = {"sentry.op": op}
    for k, v in (attributes or {}).items():
        if v is None:
            continue
        prepared_attrs[k] = json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v

    if SDK_MAJOR >= 3:
        with sentry_sdk.start_span(name=name, attributes=prepared_attrs) as span:
            yield span
    else:
        with sentry_sdk.start_span(op=op, name=name) as span:
            for k, v in prepared_attrs.items():
                set_span_attr(span, k, v)
            yield span


def set_agent_conversation(conversation_id: str) -> None:
    """Bind gen_ai.conversation.id via sentry_sdk.ai.set_conversation_id."""
    if hasattr(sentry_sdk, "ai") and hasattr(sentry_sdk.ai, "set_conversation_id"):
        sentry_sdk.ai.set_conversation_id(conversation_id)
    else:
        scope = sentry_sdk.get_current_scope()
        if hasattr(scope, "set_conversation_id"):
            scope.set_conversation_id(conversation_id)


@contextlib.contextmanager
def isolated_agent_trace(conversation_id: str) -> Generator[None, None, None]:
    """Ensure each agent verification ticket runs in its own trace waterfall + conversation."""
    with sentry_sdk.isolation_scope():
        set_agent_conversation(conversation_id)
        if hasattr(sentry_sdk, "new_trace"):
            sentry_sdk.new_trace()
            yield
        else:
            with sentry_sdk.start_transaction(name="traceguard.run", op="gen_ai.invoke_agent"):
                yield


@dataclass
class SpanRecord:
    """Lightweight mirror of emitted Sentry spans for instant CLI/UI waterfall rendering."""

    span_id: str
    parent_span_id: Optional[str]
    trace_id: str
    op: str
    name: str
    status: str
    start_ms: float
    duration_ms: float
    attributes: Dict[str, Any] = field(default_factory=dict)
