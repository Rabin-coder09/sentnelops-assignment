# src/rule_engine.py
# Layer 1: Rule-Based Anomaly Detection Engine
# Fast, deterministic checks on infrastructure metrics

from typing import Optional


# ─── Thresholds (easy to tune) ───────────────────────────────────────────────
CPU_LOW        = 10   # % — below this = under-utilised
CPU_HIGH       = 85   # % — above this = overloaded
CPU_P95_HIGH   = 90   # % — p95 spike threshold
MEMORY_LOW     = 20   # % — suspiciously idle
MEMORY_HIGH    = 85   # % — memory pressure
NETWORK_LOW    = 5    # % — near-zero traffic
NETWORK_HIGH   = 80   # % — network saturation
CPU_MEM_RATIO  = 5    # if cpu_avg < this AND memory_avg > 60 → over-provisioned


def run_rules(resource: dict) -> dict:
    """
    Applies all rules to a single resource dict.
    Returns a structured result with anomaly info.
    """

    rid          = resource.get("resource_id", "unknown")
    cpu_avg      = resource.get("cpu_avg", 0)
    cpu_p95      = resource.get("cpu_p95", 0)
    mem_avg      = resource.get("memory_avg", 0)
    net_pct      = resource.get("network_pct", 0)
    inet_facing  = resource.get("internet_facing", False)
    identity     = resource.get("identity_attached", False)

    anomalies      = []
    anomaly_types  = []
    confidence     = 0.0
    security_notes = []

    # ── Rule 1: Over-provisioned (low CPU + low memory) ──────────────────────
    if cpu_avg < CPU_LOW and mem_avg < MEMORY_LOW:
        anomalies.append(
            f"CPU avg {cpu_avg}% and memory avg {mem_avg}% are both very low — "
            f"resource is severely over-provisioned."
        )
        anomaly_types.append("over_provisioned")
        confidence = max(confidence, 0.90)

    # ── Rule 2: Over-provisioned (low CPU + decent memory) ───────────────────
    elif cpu_avg < CPU_MEM_RATIO and mem_avg > 60:
        anomalies.append(
            f"CPU avg is only {cpu_avg}% but memory avg is {mem_avg}% — "
            f"instance is over-provisioned for compute."
        )
        anomaly_types.append("over_provisioned")
        confidence = max(confidence, 0.78)

    # ── Rule 3: CPU overloaded ────────────────────────────────────────────────
    if cpu_avg > CPU_HIGH:
        anomalies.append(
            f"CPU avg {cpu_avg}% exceeds {CPU_HIGH}% threshold — "
            f"instance is under-provisioned or has a runaway process."
        )
        anomaly_types.append("cpu_overload")
        confidence = max(confidence, 0.88)

    # ── Rule 4: CPU p95 spike ─────────────────────────────────────────────────
    if cpu_p95 > CPU_P95_HIGH:
        anomalies.append(
            f"CPU p95 hit {cpu_p95}% — frequent burst spikes detected."
        )
        anomaly_types.append("cpu_spike")
        confidence = max(confidence, 0.80)

    # ── Rule 5: Memory pressure ───────────────────────────────────────────────
    if mem_avg > MEMORY_HIGH:
        anomalies.append(
            f"Memory avg {mem_avg}% is critically high — risk of OOM or swap."
        )
        anomaly_types.append("memory_pressure")
        confidence = max(confidence, 0.85)

    # ── Rule 6: Network saturation ────────────────────────────────────────────
    if net_pct > NETWORK_HIGH:
        anomalies.append(
            f"Network usage {net_pct}% is near saturation — "
            f"possible data exfiltration, DDoS, or bandwidth bottleneck."
        )
        anomaly_types.append("network_saturation")
        confidence = max(confidence, 0.82)

    # ── Rule 7: Ghost / idle resource ────────────────────────────────────────
    if cpu_avg < CPU_LOW and net_pct < NETWORK_LOW:
        anomalies.append(
            f"CPU avg {cpu_avg}% and network {net_pct}% are near zero — "
            f"resource appears completely idle (ghost instance)."
        )
        anomaly_types.append("idle_ghost_resource")
        confidence = max(confidence, 0.87)

    # ── Rule 8: Unusual network on idle CPU ──────────────────────────────────
    if cpu_avg < CPU_LOW and net_pct > NETWORK_HIGH:
        anomalies.append(
            f"Very low CPU ({cpu_avg}%) but very high network ({net_pct}%) — "
            f"suspicious traffic pattern, possible data exfiltration."
        )
        anomaly_types.append("suspicious_network_activity")
        confidence = max(confidence, 0.92)

    # ── Security Rule 1: Internet-facing + identity ───────────────────────────
    if inet_facing and identity:
        security_notes.append(
            "Internet-facing resource with identity attached — "
            "high blast radius if compromised. Review IAM permissions."
        )

    # ── Security Rule 2: Internet-facing + network saturation ────────────────
    if inet_facing and net_pct > NETWORK_HIGH:
        security_notes.append(
            f"Internet-facing resource with {net_pct}% network usage — "
            f"possible DDoS attack or data breach in progress."
        )

    # ── Security Rule 3: Internet-facing + CPU overload ──────────────────────
    if inet_facing and cpu_avg > CPU_HIGH:
        security_notes.append(
            "Internet-facing resource under heavy CPU load — "
            "could indicate crypto-mining malware or brute-force attack."
        )

    # ── Build final result ────────────────────────────────────────────────────
    is_anomalous = len(anomalies) > 0

    # Deduplicate anomaly types
    anomaly_types = list(dict.fromkeys(anomaly_types))

    return {
        "resource_id"   : rid,
        "is_anomalous"  : is_anomalous,
        "anomaly_types" : anomaly_types,
        "rule_reasons"  : anomalies,
        "confidence"    : round(confidence, 2),
        "security_notes": security_notes,
        "raw_metrics"   : {
            "cpu_avg"         : cpu_avg,
            "cpu_p95"         : cpu_p95,
            "memory_avg"      : mem_avg,
            "network_pct"     : net_pct,
            "internet_facing" : inet_facing,
            "identity_attached": identity,
        }
    }