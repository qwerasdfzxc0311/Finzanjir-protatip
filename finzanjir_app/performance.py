"""Bounded in-process performance probe for synthetic FINZANJIR logic.

This measures only local rule evaluation latency; it is not a load test or SLO.
"""
from __future__ import annotations
from statistics import median
import math
from time import perf_counter_ns
from typing import Any
from .risk import evaluate

def performance_profile()->dict[str,Any]:
    return {
      "stage":"synthetic_prototype",
      "measurable_now":["in_process_rule_evaluation_latency"],
      "not_measured":["http_concurrency","database_throughput","queue_lag","network_latency","peak_memory","multi_instance_capacity","disaster_recovery"],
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
