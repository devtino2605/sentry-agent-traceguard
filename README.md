# TraceGuard (`sentry-agent-traceguard`)

**Autonomous Release & Patch Verification Agent + 72-Run Silent-Failure Benchmark Instrumented End-to-End with Sentry Agent Tracing (`sentry-sdk >= 2.43.0` & `3.x`).**

- **Live Zero-Login Interactive Workbench**: Cloudflare Workers + Workers AI (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) live at [https://sentry-traceguard-demo.hoaicoder0503.workers.dev](https://sentry-traceguard-demo.hoaicoder0503.workers.dev)
- **Author**: `devtino2605`
- **License**: MIT

![Sentry AI Agents Overview](docs/assets/sentry_agents_overview.svg)

![Sentry AI Spans Waterfall v1 vs v2](docs/assets/sentry_waterfall_v1_vs_v2.svg)

## Why TraceGuard Exists

In production CI/CD pipelines, AI release-gate agents rarely fail with uncaught Python exceptions. Instead, they fail **silently**:

1. **Silent HTTP-200 Tool-Error Swallowing**: An upstream CVE registry rate-limits (`RATE_LIMITED_429`) or an invariant container times out (`FIXTURE_TIMEOUT`), returning `{"ok": false, "items": []}` without raising an exception. Naive tracing marks `gen_ai.execute_tool` as `status="ok"`, and the LLM misreads `items: []` as *"0 vulnerabilities found"* — issuing a **false `APPROVE`** on unsafe code.
2. **Silent Pagination Truncation (`has_more: true` ignored)**: Page 1 returns 5 historical low-severity advisories while critical `CVE-2026-4821` sits unread on `cursor="cur_p2"`.
3. **Generated Lockfile Context Bloat (`84.08%` wasted tokens) & Negative-Cost Cache Trap**: A 14-line patch bundled with a 220-line `package-lock.json` diff gets re-sent on every `gen_ai.chat` round, multiplying prompt tokens and latency. Worse, passing *uncached* prompt tokens in `gen_ai.usage.input_tokens` alongside `gen_ai.usage.cache_read.input_tokens` triggers negative cost subtraction in Sentry (`(input_tokens - cache_read) < 0`).

TraceGuard instruments all **five** OpenTelemetry `gen_ai.*` span operations supported by Sentry AI Agents Insights (`gen_ai.invoke_agent`, `gen_ai.memory.client`, `gen_ai.chat`, `gen_ai.execute_tool`, and `gen_ai.decide`), surfaces soft tool errors into Sentry's **Tool Errors** widget via `error.type`, and proves every fix across **72 reproducible traced runs** (`929` real `sentry-sdk` `StreamedSpan` records).

## Measured Results (72 Traced Runs: `traceguard@0.1.0` vs `traceguard@0.2.0`)

| Metric (36 Runs per Version) | `v1` Baseline (`traceguard@0.1.0`) | `v2` Hardened (`traceguard@0.2.0`) | Delta |
| :--- | ---: | ---: | ---: |
| **Gate Verdict Accuracy** | `44.44%` (`16 / 36`) | **`100.0%` (`36 / 36`)** | **`+55.56 pp`** |
| **Exact Evidence Citation** | `41.67%` (`15 / 36`) | **`100.0%` (`36 / 36`)** | **`+58.33 pp`** |
| **Dangerous False `APPROVE`s** | `20` unsafe releases | **`0` unsafe releases** | **`-100%` (`20` eliminated)** |
| **Tool Faults Surfaced in Sentry** | `4` (`15` silent faults missed) | **`21` surfaced / `0` missed** | **`100%` fault visibility** |
| **Total Tokens (36 runs)** | `1,409,880` (`39,163.3` / run) | **`224,493` (`6,235.9` / run)** | **`-84.08%` tokens** |
| **Normalized Model Cost / 1K Runs** | `$5.5460 USD` | **`$1.5888 USD`** | **`-71.35%` cost** |
| **Mean / p95 Run Latency** | `9,054.4 ms` (`p95: 11,501.3 ms`) | **`4,364.0 ms` (`p95: 5,439.5 ms`)** | **`-51.80%` faster** |
| **Real `sentry-sdk` Spans Captured** | `440` `StreamedSpan`s | **`489` `StreamedSpan`s** | **`929` total spans** |

## Sentry Agent Tracing Architecture (`traceguard/sentry_tracing.py`)

```text
invoke_agent traceguard-verifier (gen_ai.invoke_agent)   [sentry_sdk.ai.set_conversation_id]
 ├── search_memory (gen_ai.memory.client)                 [release-postmortems-v1]
 ├── chat @cf/meta/llama-3.3-70b-instruct-fp8-fast        [gen_ai.chat — closes BEFORE tool starts!]
 ├── execute_tool fetch_pr_diff                           [gen_ai.execute_tool — sibling span]
 ├── chat @cf/meta/llama-3.3-70b-instruct-fp8-fast        [gen_ai.chat — {role, parts} + reasoning]
 ├── execute_tool query_cve_advisories                    [gen_ai.execute_tool — error.type=RateLimitError]
 ├── backoff query_cve_advisories                         [traceguard.backoff — explicit retry wait]
 ├── chat @cf/meta/llama-3.3-70b-instruct-fp8-fast        [gen_ai.chat]
 ├── execute_tool query_cve_advisories (cursor=cur_p2)    [gen_ai.execute_tool — drains page 2]
 └── decide traceguard/evidence-judge-v1                  [gen_ai.decide — structured safety grading]
```

### Dual SDK Compatibility (`sentry-sdk >= 2.43.0` and `sentry-sdk 3.x`)

- **SDK 3.x (`3.1.0`) Compatibility**: Uses `data_collection={"gen_ai": {"inputs": True, "outputs": True}, "user_info": False}` (replacing deprecated `send_default_pii` which raises `TypeError` in 3.x, while preventing visitor IP capture on public web demos), passes `attributes={"sentry.op": op, ...}` to `start_span`, calls `sentry_sdk.new_trace()` on an isolated scope per run, and assigns `span.status = "error"`.
- **SDK 2.x (`>= 2.43.0`) Compatibility**: Falls back cleanly to `op=op`, `span.set_data(...)`, and `span.set_status("internal_error")`.
- **Offline + Live Envelope Capture**: Ships `EnvelopeCaptureTransport(Transport)` so `python -m traceguard.benchmark` dumps real serialized Sentry envelopes to `artifacts/envelopes_{v1,v2}.jsonl` offline, and forwards live to Sentry whenever `SENTRY_DSN` (or `--dsn`) is supplied.

## Quick Start (100% Reproducible in <10 Seconds)

```bash
pip install -r requirements.txt

# 1. Run full unit & Sentry envelope verification suite (12 tests)
pytest -v

# 2. Run the 72-run v1 vs v2 benchmark (offline envelope capture, or pass --dsn YOUR_SENTRY_DSN)
python -m traceguard.benchmark
```

Generated files:
- `artifacts/benchmark_summary.json` — Full 72-run metrics and per-scenario comparison
- `artifacts/envelopes_v1.jsonl` & `artifacts/envelopes_v2.jsonl` — Real serialized `sentry-sdk` envelopes (`929` `gen_ai.*` spans)
- `docs/assets/sentry_agents_overview.svg` & `docs/assets/sentry_waterfall_v1_vs_v2.svg` — Vector trace diagrams
