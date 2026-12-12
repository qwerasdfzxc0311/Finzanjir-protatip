"""Synthetic-only harm/impact metric harness. Never trains or calibrates rules."""
from __future__ import annotations
from collections import defaultdict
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

def evaluate_synthetic_impact(rows:list[dict[str,Any]])->dict[str,Any]:
    overall=_metrics(rows)
    groups:dict[str,list[dict[str,Any]]]=defaultdict(list)
    for row in rows: groups[row["cohort"]].append(row)
    return {
      "evaluation_type":"synthetic_test_fixture_only",
      "overall":overall,
      "cohorts":{name:_metrics(items) for name,items in sorted(groups.items())},
      "ground_truth_quality":"synthetic_fixture_label_not_authoritative",
      "feedback_eligible":False,
      "rule_calibration_performed":False,
      "causal_impact_claim":False,
      "harm_review_required":True,
      "limitations":[
        "Metrics describe only the supplied synthetic fixtures.",
        "No real-world fraud prevalence, customer harm or bank performance is estimated.",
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
        "accuracy":"(TP + TN) / N: overall agreement on synthetic fixtures."
      },
      "zero_denominator":"Metric is null when its denominator is zero; never silently report zero.",
      "real_world_impact":"not_measured",
      "pilot_baseline":"not_available",
    }
