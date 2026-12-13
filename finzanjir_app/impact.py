"""Synthetic-only performance, error and citizen-harm measurement helpers.

No metric from this module is a real-world outcome or eligible for model calibration.
"""
from __future__ import annotations
from collections import defaultdict
from hashlib import sha256
import json
from statistics import mean, median
import math
from typing import Any

def _metrics(rows:list[dict[str,Any]])->dict[str,Any]:
    tp=sum(1 for x in rows if x["predicted_alert"] and x["synthetic_truth"])
    fp=sum(1 for x in rows if x["predicted_alert"] and not x["synthetic_truth"])
    tn=sum(1 for x in rows if not x["predicted_alert"] and not x["synthetic_truth"])
    fn=sum(1 for x in rows if not x["predicted_alert"] and x["synthetic_truth"])
    div=lambda n,d: (n/d) if d else None
    return {
      "sample_count":len(rows),"tp":tp,"fp":fp,"tn":tn,"fn":fn,
      "precision":div(tp,tp+fp),"recall":div(tp,tp+fn),
      "false_positive_rate":div(fp,fp+tn),"false_negative_rate":div(fn,fn+tp),
      "specificity":div(tn,tn+fp),"accuracy":div(tp+tn,len(rows)),
      "metric_denominators":{"precision":tp+fp,"recall":tp+fn,
        "false_positive_rate":fp+tn,"false_negative_rate":fn+tp,
        "specificity":tn+fp,"accuracy":len(rows)},
    }

def _harm_metrics(rows:list[dict[str,Any]])->dict[str,Any]:
    appeals=[x for x in rows if x.get("appeal_submitted",False)]
    upheld=sum(1 for x in appeals if x.get("appeal_upheld",False))
    correction=sorted(x["correction_latency_hours"] for x in rows if x.get("correction_latency_hours") is not None)
    outcomes=[x.get("bank_outcome","unknown") for x in rows if x.get("bank_outcome") in {"synthetic_recovered","synthetic_not_recovered"}]
    recovered=sum(1 for x in outcomes if x=="synthetic_recovered")
    repeat_errors=sum(1 for x in rows if x.get("repeat_error",False))
    privacy_incidents=sum(1 for x in rows if x.get("privacy_incident",False))
    sample_count=len(rows)
    percentile=lambda values,q: values[max(0,min(len(values)-1,math.ceil(q*len(values))-1))] if values else None
    return {
      "population_sample_count":sample_count,
      "appeals_submitted":len(appeals),"appeals_upheld":upheld,
      "appeal_upheld_rate":(upheld/len(appeals)) if appeals else None,
      "appeal_upheld_rate_denominator":len(appeals),
      "correction_latency_hours_mean":mean(correction) if correction else None,
      "correction_latency_hours_median":median(correction) if correction else None,
      "correction_latency_hours_p95":percentile(correction,0.95),
      "correction_latency_sample_count":len(correction),
      "repeat_error_count":repeat_errors,
      "repeat_error_rate":(repeat_errors/sample_count) if sample_count else None,
      "repeat_error_rate_denominator":sample_count,
      "privacy_incident_count":privacy_incidents,
      "privacy_incident_rate":(privacy_incidents/sample_count) if sample_count else None,
      "privacy_incident_rate_denominator":sample_count,
      "synthetic_bank_outcomes":len(outcomes),
      "synthetic_recovered_outcomes":recovered,
      "synthetic_recovery_rate":(recovered/len(outcomes)) if outcomes else None,
      "synthetic_recovery_rate_denominator":len(outcomes),
      "harm_review_required":True,
    }

def evaluate_synthetic_impact(rows:list[dict[str,Any]])->dict[str,Any]:
    canonical=json.dumps(rows,ensure_ascii=False,sort_keys=True,separators=(",",":"))
    groups:dict[str,list[dict[str,Any]]]=defaultdict(list)
    for row in rows: groups[row["cohort"]].append(row)
    cohort_results={}
    for name,items in sorted(groups.items()):
        cohort_results[name]={
          **_metrics(items),
          "harm_indicators":_harm_metrics(items),
          "sample_governance":{
            "sample_count":len(items),
            "minimum_sample_size_status":"not_approved",
            "baseline_status":"not_available",
            "comparison_allowed":False,
            "interpretation":"descriptive_synthetic_only",
            "independent_fairness_review":"required_before_any_pilot_comparison",
          },
        }
    return {
      "evaluation_type":"synthetic_test_fixture_only",
      "fixture_digest_sha256":sha256(canonical.encode("utf-8")).hexdigest(),
      "overall":_metrics(rows),
      "harm_indicators":_harm_metrics(rows),
      "cohorts":cohort_results,
      "cohort_comparison_allowed":False,
      "cohort_comparison_status":"not_authorised_without_approved_sample_threshold_baseline_and_independent_fairness_review",
      "ground_truth_quality":"synthetic_fixture_label_not_authoritative",
      "feedback_eligible":False,"rule_calibration_performed":False,
      "causal_impact_claim":False,"harm_review_required":True,
      "limitations":[
        "Metrics describe only the supplied synthetic fixtures.",
        "No real-world fraud prevalence, customer harm or bank performance is estimated.",
        "Appeal, correction, repeat-error, privacy and recovery indicators are optional synthetic fields.",
        "No model calibration, training or production rule change is performed.",
        "Cohort comparisons require adequate samples and fairness review before interpretation."
      ],
    }

def metric_definitions()->dict[str,Any]:
    return {
      "stage":"synthetic_prototype",
      "metrics":{
        "precision":"TP / (TP + FP): share of predicted alerts that match synthetic positive labels.",
        "recall":"TP / (TP + FN): share of synthetic positive labels detected.",
        "false_positive_rate":"FP / (FP + TN): share of synthetic negative labels incorrectly alerted.",
        "false_negative_rate":"FN / (FN + TP): share of synthetic positive labels missed.",
        "specificity":"TN / (TN + FP): share of synthetic negative labels correctly not alerted.",
        "accuracy":"(TP + TN) / N: overall agreement on synthetic fixtures.",
        "appeal_upheld_rate":"Synthetic upheld appeals / synthetic submitted appeals.",
        "correction_latency_hours_mean":"Mean supplied synthetic correction time; denominator is records with a latency.",
        "repeat_error_count":"Count of synthetic records marked as repeat errors.",
        "privacy_incident_count":"Count of synthetic records marked as privacy incidents.",
        "synthetic_recovery_rate":"Synthetic recovered outcomes / synthetic known bank outcomes."
      },
      "zero_denominator":"Rate is null when its denominator is zero; never silently report zero.",
      "cohort_governance":{
        "minimum_sample_size_status":"must_be_approved_before_pilot",
        "baseline_status":"not_available_until_authorised_pilot",
        "comparison_allowed":False,
        "independent_fairness_review":"required_before_any_pilot_comparison",
        "sensitive_attribute_inference":"not_performed",
      },
      "kpi_governance":{
        "required_specification_fields":[
          "name_and_objective","definition","formula_and_unit","population_and_denominator",
          "exclusions_and_filters","source_and_timestamp","measurement_period","baseline",
          "target_and_acceptance_threshold","version_and_environment","responsible_owner",
          "evidence_reference","limitations_and_interpretation"
        ],
        "baseline_status":"not_available_until_authorised_pilot",
        "target_status":"must_be_approved_before_pilot",
        "acceptance_threshold_status":"must_be_approved_before_pilot",
        "owner_status":"must_be_assigned_in_signed_pilot_charter",
        "evidence_status":"synthetic_fixture_digest_only",
        "independent_recalculation":"required_for_material_kpis",
        "definition_change_control":"version_reason_impact_and_approver_required",
        "production_kpi_claim":False
      },
      "real_world_impact":"not_measured","pilot_baseline":"not_available",
    }
