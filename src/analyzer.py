# src/analyzer.py
# Master Orchestrator — combines all 3 layers into final output
# Rule Engine + Security Scanner + LLM Reasoning = Final Report

import json
from src.rule_engine import run_rules
from src.security_scanner import scan_security
from src.llm_reasoning import get_llm_analysis


def analyze_resource(resource: dict, use_llm: bool = True) -> dict:
    """
    Runs all 3 layers on a single resource and returns final report.

    Args:
        resource  : dict of infrastructure metrics
        use_llm   : set False to skip LLM (faster, offline mode)

    Returns:
        Final structured report dict
    """

    rid = resource.get("resource_id", "unknown")
    print(f"  🔍 Analyzing {rid}...")

    # ── Layer 1: Rule Engine ──────────────────────────────────────────────────
    print(f"     ├── Layer 1: Running rule engine...")
    rule_result = run_rules(resource)

    # ── Layer 3: Security Scanner ─────────────────────────────────────────────
    print(f"     ├── Layer 2: Running security scanner...")
    security_result = scan_security(resource, rule_result)

    # ── Layer 2: LLM Reasoning ────────────────────────────────────────────────
    llm_result = {}
    if use_llm:
        print(f"     └── Layer 3: Calling LLM for reasoning...")
        llm_result = get_llm_analysis(resource, rule_result, security_result)
    else:
        print(f"     └── Layer 3: LLM skipped (offline mode)")
        llm_result = {
            "success"              : False,
            "summary"              : "LLM disabled",
            "detailed_reason"      : "",
            "suggested_action"     : "",
            "priority"             : "unknown",
            "estimated_cost_impact": "Unknown",
            "confidence_adjustment": 0.0,
            "llm_insight"          : "",
            "model_used"           : "none",
        }

    # ── Combine confidence scores ─────────────────────────────────────────────
    base_confidence = rule_result.get("confidence", 0.0)
    adjustment      = llm_result.get("confidence_adjustment", 0.0)
    final_confidence = round(
        max(0.0, min(1.0, base_confidence + adjustment)), 2
    )

    # ── Determine final anomaly type (primary) ────────────────────────────────
    anomaly_types = rule_result.get("anomaly_types", [])
    primary_anomaly = anomaly_types[0] if anomaly_types else "none"

    # ── Build final clean output ──────────────────────────────────────────────
    final_report = {

        # ── Core fields (matches assignment format) ───────────────────────────
        "resource_id"     : rid,
        "is_anomalous"    : rule_result.get("is_anomalous", False),
        "anomaly_type"    : primary_anomaly,
        "all_anomaly_types": anomaly_types,

        # ── Reasoning ─────────────────────────────────────────────────────────
        "reason"          : (
            llm_result.get("detailed_reason")
            or " | ".join(rule_result.get("rule_reasons", ["No anomaly detected"]))
        ),
        "summary"         : llm_result.get("summary", ""),
        "llm_insight"     : llm_result.get("llm_insight", ""),

        # ── Action ────────────────────────────────────────────────────────────
        "suggested_action": (
            llm_result.get("suggested_action")
            or _default_action(primary_anomaly)
        ),
        "priority"        : llm_result.get("priority", "medium"),
        "estimated_cost_impact": llm_result.get("estimated_cost_impact", "Unknown"),

        # ── Confidence ────────────────────────────────────────────────────────
        "confidence"      : final_confidence,
        "base_confidence" : base_confidence,
        "llm_adjustment"  : adjustment,

        # ── Security ──────────────────────────────────────────────────────────
        "security_note"   : (
            security_result["risks"][0]["description"]
            if security_result.get("total_risks_found", 0) > 0
            else "No significant security risks detected."
        ),
        "security_risk_level" : security_result.get("overall_risk_level", "NONE"),
        "security_risk_score" : security_result.get("risk_score", 0),
        "all_security_risks"  : security_result.get("risks", []),

        # ── Raw metrics (for audit/debug) ─────────────────────────────────────
        "raw_metrics"     : rule_result.get("raw_metrics", {}),

        # ── Meta ──────────────────────────────────────────────────────────────
        "llm_used"        : llm_result.get("success", False),
        "model_used"      : llm_result.get("model_used", "none"),
    }

    return final_report


def analyze_all(resources: list, use_llm: bool = True) -> list:
    """
    Runs analysis on a list of resources.
    Returns list of final reports.
    """
    print(f"\n{'='*60}")
    print(f"  SentnelOps Anomaly Detection Engine")
    print(f"  Analyzing {len(resources)} resource(s)...")
    print(f"{'='*60}\n")

    results = []
    for i, resource in enumerate(resources, 1):
        print(f"[{i}/{len(resources)}]", end=" ")
        result = analyze_resource(resource, use_llm=use_llm)
        results.append(result)
        print(f"     ✅ Done — Anomalous: {result['is_anomalous']} | "
              f"Risk: {result['security_risk_level']} | "
              f"Confidence: {result['confidence']}\n")

    print(f"{'='*60}")
    print(f"  Analysis complete. {len(results)} resources processed.")
    print(f"{'='*60}\n")

    return results


def _default_action(anomaly_type: str) -> str:
    """
    Returns a default suggested action based on anomaly type.
    Used as fallback if LLM is unavailable.
    """
    actions = {
        "over_provisioned"           : "Downsize instance to a smaller type to reduce cost.",
        "cpu_overload"               : "Scale up instance or investigate runaway processes.",
        "cpu_spike"                  : "Enable auto-scaling or investigate burst traffic patterns.",
        "memory_pressure"            : "Upgrade memory or investigate memory leaks.",
        "network_saturation"         : "Investigate traffic source. Enable flow logs.",
        "idle_ghost_resource"        : "Terminate or hibernate this idle resource.",
        "suspicious_network_activity": "Isolate instance immediately. Inspect network flows.",
        "none"                       : "No action required. Continue monitoring.",
    }
    return actions.get(anomaly_type, "Review resource metrics manually.")