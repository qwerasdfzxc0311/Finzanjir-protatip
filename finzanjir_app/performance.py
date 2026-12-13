"""Bounded in-process performance probe for synthetic FINZANJIR logic.

This measures only local rule evaluation latency; it is not a load test or SLO.
"""
from __future__ import annotations
from statistics import median
import math
from time import perf_counter_ns
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any
from .risk import evaluate

def performance_profile()->dict[str,Any]:
    return {
      "stage":"synthetic_prototype",
      "measurable_now":["in_process_rule_evaluation_latency","bounded_in_process_thread_contention_probe"],
      "not_measured":["http_server_concurrency","database_throughput","queue_lag","network_latency","peak_memory","multi_instance_capacity","disaster_recovery"],
      "benchmark_max_iterations":500,
      "safe_degradation":"No external side effects; benchmark is bounded and does not persist records.",
      "slo_status":"not_defined",
      "capacity_status":"not_certified",
      "bank_actions":False,
    }

def run_synthetic_benchmark(iterations:int)->dict[str,Any]:
    if not isinstance(iterations,int) or isinstance(iterations,bool) or not 1<=iterations<=500:
        raise ValueError("iterations must be an integer from 1 to 500")
    features={"amount_deviation":True,"new_device":True,"new_recipient":True,"rapid_outflow":True}
    samples=[]
    for _ in range(iterations):
        started=perf_counter_ns()
        evaluate(features,threshold=61)
        samples.append((perf_counter_ns()-started)/1_000_000)
    ordered=sorted(samples)
    # Nearest-rank percentile: rank=ceil(0.95*N), converted to zero-based index.
    p95=ordered[max(0, min(len(ordered)-1, math.ceil(0.95*len(ordered))-1))]
    total=sum(samples)
    return {
      "iterations":iterations,
      "operation":"synthetic_rule_evaluation",
      "latency_ms":{"min":min(samples),"median":median(samples),"p95":p95,"max":max(samples),"mean":total/iterations},
      "throughput_ops_per_second":(iterations/(total/1000)) if total>0 else None,
      "storage_writes":0,
      "audit_events_written":0,
      "risk_rule_calibration":"not_calibrated",
      "slo_status":"not_defined",
      "load_test":False,
      "capacity_certified":False,
      "data_mode":"synthetic",
    }


def run_synthetic_concurrency_benchmark(workers: int, iterations: int) -> dict[str, Any]:
    """Bounded in-process thread-contention probe; not an HTTP or capacity test."""
    if not isinstance(workers, int) or isinstance(workers, bool) or not 1 <= workers <= 8:
        raise ValueError("workers must be an integer from 1 to 8")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or not 1 <= iterations <= 500:
        raise ValueError("iterations must be an integer from 1 to 500")
    active_workers = min(workers, iterations)
    base, remainder = divmod(iterations, active_workers)
    counts = [base + (1 if index < remainder else 0) for index in range(active_workers)]
    barrier = Barrier(active_workers)
    features = {"amount_deviation": True, "new_device": True,
                "new_recipient": True, "rapid_outflow": True}

    def run_worker(count: int) -> dict[str, Any]:
        barrier.wait(timeout=5)
        elapsed: list[float] = []
        worker_started = perf_counter_ns()
        for _ in range(count):
            started = perf_counter_ns()
            evaluate(features, threshold=61)
            elapsed.append((perf_counter_ns() - started) / 1_000_000)
        return {"latencies": elapsed,
                "worker_elapsed_ms": (perf_counter_ns() - worker_started) / 1_000_000,
                "operations": count}

    wall_started = perf_counter_ns()
    with ThreadPoolExecutor(max_workers=active_workers) as pool:
        futures = [pool.submit(run_worker, count) for count in counts]
        results = [future.result(timeout=10) for future in futures]
    wall_ms = (perf_counter_ns() - wall_started) / 1_000_000
    samples = sorted(value for result in results for value in result["latencies"])
    p95 = samples[max(0, min(len(samples)-1, math.ceil(0.95*len(samples))-1))]
    return {
        "operation": "synthetic_rule_evaluation_thread_contention",
        "requested_workers": workers,
        "active_workers": active_workers,
        "iterations": iterations,
        "wall_clock_ms": wall_ms,
        "latency_ms": {"min": min(samples), "median": median(samples),
                       "p95": p95, "max": max(samples), "mean": sum(samples)/len(samples)},
        "worker_elapsed_ms": [result["worker_elapsed_ms"] for result in results],
        "throughput_ops_per_second": (iterations / (wall_ms / 1000)) if wall_ms > 0 else None,
        "storage_writes": 0,
        "audit_events_written": 0,
        "http_load_test": False,
        "database_load_test": False,
        "capacity_certified": False,
        "data_mode": "synthetic",
        "limitations": [
            "Measures only bounded in-process Python thread contention for synthetic rule evaluation.",
            "Does not exercise ASGI/HTTP, database, network, queue, multi-instance or production infrastructure.",
            "No SLO, capacity certification or production performance claim is produced.",
        ],
    }
