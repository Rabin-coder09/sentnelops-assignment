# main.py
# Entry point for SentnelOps Anomaly Detection Engine
# Run: python main.py

import json
import os
import argparse
from datetime import datetime
from src.analyzer import analyze_all


def load_input(filepath: str) -> list:
    """Loads resource metrics from a JSON file."""
    with open(filepath, "r") as f:
        data = json.load(f)
    print(f"✅ Loaded {len(data)} resources from {filepath}")
    return data


def save_output(results: list, output_dir: str = "outputs") -> str:
    """Saves results to a timestamped JSON file in outputs/."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"analysis_{timestamp}.json"
    filepath  = os.path.join(output_dir, filename)

    final_output = {
        "meta": {
            "generated_at"    : datetime.now().isoformat(),
            "total_resources" : len(results),
            "total_anomalous" : sum(1 for r in results if r["is_anomalous"]),
            "total_clean"     : sum(1 for r in results if not r["is_anomalous"]),
            "critical_risks"  : sum(1 for r in results if r["security_risk_level"] == "CRITICAL"),
            "high_risks"      : sum(1 for r in results if r["security_risk_level"] == "HIGH"),
        },
        "results": results
    }

    with open(filepath, "w") as f:
        json.dump(final_output, f, indent=2)

    print(f"💾 Results saved to {filepath}")
    return filepath


def print_summary(results: list):
    """Prints a clean summary table to the terminal."""

    print("\n" + "="*70)
    print("  📊 ANALYSIS SUMMARY")
    print("="*70)
    print(f"  {'ID':<10} {'ANOMALOUS':<12} {'TYPE':<28} {'RISK':<10} {'CONF'}")
    print("-"*70)

    for r in results:
        anomaly  = "⚠️  YES" if r["is_anomalous"] else "✅  NO"
        atype    = r["anomaly_type"] if r["anomaly_type"] != "none" else "-"
        risk     = r["security_risk_level"]
        conf     = r["confidence"]
        rid      = r["resource_id"]

        # Color-code risk level
        risk_display = {
            "CRITICAL": "🔴 CRITICAL",
            "HIGH"    : "🟠 HIGH",
            "MEDIUM"  : "🟡 MEDIUM",
            "LOW"     : "🟢 LOW",
            "NONE"    : "✅ NONE",
        }.get(risk, risk)

        print(f"  {rid:<10} {anomaly:<12} {atype:<28} {risk_display:<10} {conf}")

    print("="*70)

    # Totals
    total     = len(results)
    anomalous = sum(1 for r in results if r["is_anomalous"])
    critical  = sum(1 for r in results if r["security_risk_level"] == "CRITICAL")
    high      = sum(1 for r in results if r["security_risk_level"] == "HIGH")

    print(f"\n  Total Resources : {total}")
    print(f"  Anomalous       : {anomalous} / {total}")
    print(f"  Critical Risks  : {critical}")
    print(f"  High Risks      : {high}")
    print("="*70 + "\n")


def print_detailed(results: list):
    """Prints detailed report for each resource."""

    print("\n" + "="*70)
    print("  📋 DETAILED REPORT")
    print("="*70)

    for r in results:
        print(f"\n  Resource  : {r['resource_id']}")
        print(f"  Anomalous : {r['is_anomalous']}")
        print(f"  Type      : {r['anomaly_type']}")
        print(f"  Priority  : {r.get('priority', 'N/A').upper()}")
        print(f"  Confidence: {r['confidence']}")
        print(f"\n  📝 Reason:")
        print(f"     {r['reason']}")
        if r.get("llm_insight"):
            print(f"\n  🧠 LLM Insight:")
            print(f"     {r['llm_insight']}")
        print(f"\n  🔧 Suggested Action:")
        print(f"     {r['suggested_action']}")
        if r.get("estimated_cost_impact"):
            print(f"\n  💰 Cost Impact:")
            print(f"     {r['estimated_cost_impact']}")
        print(f"\n  🔐 Security:")
        print(f"     Risk Level : {r['security_risk_level']}")
        print(f"     Risk Score : {r['security_risk_score']}/100")
        print(f"     Note       : {r['security_note']}")
        print("\n" + "-"*70)


def main():
    parser = argparse.ArgumentParser(
        description="SentnelOps — AI-Powered Infrastructure Anomaly Detection"
    )
    parser.add_argument(
        "--input", "-i",
        default="data/sample_input.json",
        help="Path to input JSON file (default: data/sample_input.json)"
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Skip LLM reasoning (faster, offline mode)"
    )
    parser.add_argument(
        "--detailed",
        action="store_true",
        help="Print detailed report for each resource"
    )

    args = parser.parse_args()

    print("\n🚀 SentnelOps Anomaly Detection Engine")
    print(f"   Input  : {args.input}")
    print(f"   LLM    : {'Disabled' if args.no_llm else 'Enabled (Groq llama-3.3-70b)'}")
    print(f"   Mode   : {'Detailed' if args.detailed else 'Summary'}\n")

    # ── Load input ────────────────────────────────────────────────────────────
    resources = load_input(args.input)

    # ── Run analysis ──────────────────────────────────────────────────────────
    results = analyze_all(resources, use_llm=not args.no_llm)

    # ── Print summary ─────────────────────────────────────────────────────────
    print_summary(results)

    # ── Print detailed if requested ───────────────────────────────────────────
    if args.detailed:
        print_detailed(results)

    # ── Save output ───────────────────────────────────────────────────────────
    save_output(results)


if __name__ == "__main__":
    main()