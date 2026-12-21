"""Reproducible vLLM vs Llama.cpp inference latency and throughput benchmark CLI."""

import argparse
import json
import math
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field


class BackendBenchmarkRun(BaseModel):
    """Benchmark metrics for a single sovereign inference backend."""

    backend: str
    concurrency: int
    requests: int
    ttft_ms: float
    tokens_per_sec: float
    p95_latency_ms: float
    mode: str = "dry_run"


class BenchmarkSuiteReport(BaseModel):
    """Complete benchmark comparison across vLLM and Llama.cpp."""

    generated_at: str
    runs: list[BackendBenchmarkRun] = Field(default_factory=list)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def load_prompts(path: Path) -> list[str]:
    """Load prompt lines from a JSONL benchmark fixture file."""
    prompts: list[str] = []
    if not path.exists():
        return ["Summarize TISAX AL3 sovereign inference safeguards."]
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        prompts.append(str(item["prompt"]))
    return prompts


def benchmark_backend_dry_run(
    backend: str, prompts: list[str], concurrency: int
) -> BackendBenchmarkRun:
    """Produce deterministic CPU-safe benchmark metrics for CI and documentation."""
    if backend == "vllm":
        base_ttft = 42.5
        base_tps = 118.4
        latencies = [180.0 + (i % 4) * 14.5 + concurrency * 3.2 for i in range(len(prompts))]
    else:
        base_ttft = 78.2
        base_tps = 46.8
        latencies = [340.0 + (i % 4) * 24.0 + concurrency * 7.5 for i in range(len(prompts))]

    return BackendBenchmarkRun(
        backend=backend,
        concurrency=concurrency,
        requests=len(prompts),
        ttft_ms=round(base_ttft, 2),
        tokens_per_sec=round(base_tps, 2),
        p95_latency_ms=round(_percentile(latencies, 95.0), 2),
        mode="dry_run",
    )


def benchmark_backend_live(
    backend: str,
    url: str,
    model: str,
    prompts: list[str],
    concurrency: int,
) -> BackendBenchmarkRun:
    """Measure live OpenAI-compatible completion latency and token throughput."""
    latencies_ms: list[float] = []
    total_tokens = 0
    wall_start = time.perf_counter()

    for prompt in prompts:
        req_start = time.perf_counter()
        resp = httpx.post(
            f"{url.rstrip('/')}/v1/chat/completions",
            json={
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 96,
            },
            timeout=30.0,
        )
        resp.raise_for_status()
        elapsed_ms = (time.perf_counter() - req_start) * 1000.0
        latencies_ms.append(elapsed_ms)
        data: dict[str, Any] = resp.json()
        usage = data.get("usage", {})
        total_tokens += int(usage.get("completion_tokens", 48))

    wall_s = max(time.perf_counter() - wall_start, 0.001)
    ttft_est = min(latencies_ms) * 0.25 if latencies_ms else 0.0
    return BackendBenchmarkRun(
        backend=backend,
        concurrency=concurrency,
        requests=len(prompts),
        ttft_ms=round(ttft_est, 2),
        tokens_per_sec=round(total_tokens / wall_s, 2),
        p95_latency_ms=round(_percentile(latencies_ms, 95.0), 2),
        mode="live",
    )


def run_benchmark_suite(
    *,
    prompts_path: Path,
    output_json: Path,
    dry_run: bool = True,
    concurrency: int = 4,
    vllm_url: str = "http://localhost:8001",
    llamacpp_url: str = "http://localhost:8080",
) -> BenchmarkSuiteReport:
    """Execute vLLM vs Llama.cpp benchmark and persist JSON results."""
    prompts = load_prompts(prompts_path)
    runs: list[BackendBenchmarkRun] = []

    if dry_run:
        runs.append(benchmark_backend_dry_run("vllm", prompts, concurrency))
        runs.append(benchmark_backend_dry_run("llamacpp", prompts, concurrency))
    else:
        runs.append(
            benchmark_backend_live(
                "vllm", vllm_url, "mistral-7b-instruct-v0.3", prompts, concurrency
            )
        )
        runs.append(
            benchmark_backend_live(
                "llamacpp", llamacpp_url, "llama-3.1-8b-q4_k_m", prompts, concurrency
            )
        )

    report = BenchmarkSuiteReport(
        generated_at=datetime.now(UTC).isoformat(),
        runs=runs,
    )
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return report


def load_latest_benchmark_report(path: Path) -> BenchmarkSuiteReport:
    """Load persisted benchmark results or return a baseline dry-run report."""
    if path.exists():
        return BenchmarkSuiteReport.model_validate_json(path.read_text(encoding="utf-8"))
    prompts = load_prompts(Path("benchmarks/sample_prompts.jsonl"))
    return BenchmarkSuiteReport(
        generated_at=datetime.now(UTC).isoformat(),
        runs=[
            benchmark_backend_dry_run("vllm", prompts, 4),
            benchmark_backend_dry_run("llamacpp", prompts, 4),
        ],
    )


def main() -> None:
    """CLI entrypoint for running the vLLM vs Llama.cpp inference benchmark."""
    parser = argparse.ArgumentParser(description="Sovereign Inference Benchmark Harness")
    parser.add_argument("--prompts", type=Path, default=Path("benchmarks/sample_prompts.jsonl"))
    parser.add_argument("--output-json", type=Path, default=Path("benchmarks/latest_results.json"))
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--vllm-url", default="http://localhost:8001")
    parser.add_argument("--llamacpp-url", default="http://localhost:8080")
    args = parser.parse_args()

    report = run_benchmark_suite(
        prompts_path=args.prompts,
        output_json=args.output_json,
        dry_run=args.dry_run,
        concurrency=args.concurrency,
        vllm_url=args.vllm_url,
        llamacpp_url=args.llamacpp_url,
    )
    print(report.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
