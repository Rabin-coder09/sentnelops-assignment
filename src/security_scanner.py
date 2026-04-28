# src/security_scanner.py
# Layer 3: Security Risk Scanner
# Detects security risks and assigns a risk level

from typing import Optional


# ─── Risk Levels ─────────────────────────────────────────────────────────────
RISK_CRITICAL = "CRITICAL"
RISK_HIGH     = "HIGH"
RISK_MEDIUM   = "MEDIUM"
RISK_LOW      = "LOW"
RISK_NONE     = "NONE"


def scan_security(resource: dict, rule_result: dict) -> dict:
    """
    Scans a resource for security risks.
    Takes the original resource + rule engine result as input.
    Returns a security report.
    """

    rid          = resource.get("resource_id", "unknown")
    cpu_avg      = resource.get("cpu_avg", 0)
    cpu_p95      = resource.get("cpu_p95", 0)
    mem_avg      = resource.get("memory_avg", 0)
    net_pct      = resource.get("network_pct", 0)
    inet_facing  = resource.get("internet_facing", False)
    identity     = resource.get("identity_attached", False)
    anomaly_types = rule_result.get("anomaly_types", [])

    risks        = []
    risk_level   = RISK_NONE
    risk_score   = 0  # 0-100


    # ── Check 1: Internet-facing + Identity = Blast Radius ───────────────────
    if inet_facing and identity:
        risks.append({
            "check"      : "blast_radius",
            "severity"   : RISK_HIGH,
            "description": (
                "Resource is internet-facing AND has an identity/role attached. "
                "If compromised, attacker gains both network access and cloud "
                "permissions. Review and restrict IAM role to least privilege."
            ),
            "recommended_action": "Apply least-privilege IAM policy. Consider removing identity if not needed."
        })
        risk_score += 35

    # ── Check 2: Suspicious Network on Low CPU (Exfiltration Signal) ─────────
    if "suspicious_network_activity" in anomaly_types:
        risks.append({
            "check"      : "data_exfiltration_signal",
            "severity"   : RISK_CRITICAL,
            "description": (
                f"CPU is very low ({cpu_avg}%) but network usage is very high "
                f"({net_pct}%). This pattern is a classic indicator of data "
                "exfiltration — a process silently sending data out."
            ),
            "recommended_action": "Immediately inspect network flows. Enable VPC flow logs. Consider isolating instance."
        })
        risk_score += 50

    # ── Check 3: Internet-facing + Network Saturation ────────────────────────
    if inet_facing and net_pct > 80:
        risks.append({
            "check"      : "ddos_or_breach_signal",
            "severity"   : RISK_CRITICAL,
            "description": (
                f"Internet-facing resource with {net_pct}% network utilization. "
                "Could indicate an active DDoS attack, port scanning, or "
                "unauthorized bulk data transfer."
            ),
            "recommended_action": "Enable AWS Shield / WAF. Review security groups. Check for open ports."
        })
        risk_score += 45

    # ── Check 4: Internet-facing + CPU Overload ───────────────────────────────
    if inet_facing and cpu_avg > 85:
        risks.append({
            "check"      : "cryptomining_or_bruteforce_signal",
            "severity"   : RISK_HIGH,
            "description": (
                f"Internet-facing resource with {cpu_avg}% CPU avg. "
                "High CPU on a public instance can indicate crypto-mining "
                "malware or an active brute-force attack being processed."
            ),
            "recommended_action": "Run malware scan. Check for unknown processes. Review SSH/RDP access logs."
        })
        risk_score += 30

    # ── Check 5: Identity on Ghost/Idle Resource ──────────────────────────────
    if "idle_ghost_resource" in anomaly_types and identity:
        risks.append({
            "check"      : "orphaned_identity_risk",
            "severity"   : RISK_MEDIUM,
            "description": (
                "Resource appears completely idle but still has an identity "
                "role attached. Orphaned instances with active IAM roles are "
                "a common attack vector for privilege escalation."
            ),
            "recommended_action": "Terminate or hibernate the instance. Detach IAM role immediately."
        })
        risk_score += 20

    # ── Check 6: Memory Pressure on Internet-facing Resource ─────────────────
    if inet_facing and mem_avg > 85:
        risks.append({
            "check"      : "memory_exhaustion_dos_risk",
            "severity"   : RISK_MEDIUM,
            "description": (
                f"Internet-facing resource with {mem_avg}% memory usage. "
                "Memory exhaustion on public resources can cause service "
                "outages — a potential denial-of-service condition."
            ),
            "recommended_action": "Investigate memory usage. Check for memory leak or malicious process."
        })
        risk_score += 15

    # ── Check 7: No anomaly, no internet, no identity = clean ────────────────
    if not risks:
        risks.append({
            "check"      : "no_security_risk_detected",
            "severity"   : RISK_NONE,
            "description": "No significant security risks detected for this resource.",
            "recommended_action": "Continue monitoring. Maintain regular audits."
        })

    # ── Determine overall risk level ─────────────────────────────────────────
    risk_score = min(risk_score, 100)  # cap at 100

    if risk_score >= 70:
        risk_level = RISK_CRITICAL
    elif risk_score >= 45:
        risk_level = RISK_HIGH
    elif risk_score >= 20:
        risk_level = RISK_MEDIUM
    elif risk_score > 0:
        risk_level = RISK_LOW
    else:
        risk_level = RISK_NONE

    return {
        "resource_id"       : rid,
        "overall_risk_level": risk_level,
        "risk_score"        : risk_score,
        "risks"             : risks,
        "total_risks_found" : len([r for r in risks if r["severity"] != RISK_NONE])
    }