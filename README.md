# SentnelOps — AI-Powered Infrastructure Anomaly Detection

## Overview
A hybrid AI system that detects anomalous and inefficient cloud infrastructure
resources by combining rule-based logic, security scanning, and LLM reasoning
(Groq / Llama 3.3). Returns structured JSON reports with confidence scores,
security risk levels, and cost impact estimates.

---

## Approach

### 3-Layer Hybrid Architecture

| Layer | Component | Purpose |
|-------|-----------|---------|
| Layer 1 | Rule Engine | Fast, deterministic threshold-based checks |
| Layer 2 | Security Scanner | Detects security risks, assigns risk scores (0-100) |
| Layer 3 | LLM Reasoning | Groq Llama 3.3-70b generates human-like explanations |

---

## Why This Approach?

- **Rule Engine first** — reliable, explainable, works offline, zero API cost
- **LLM second** — adds context, nuance, and actionable reasoning rules alone cannot provide
- **Security layer** — covers bonus criteria and reflects real-world SRE/SecOps thinking
- **Hybrid beats pure ML** — dataset too small for training; rules + LLM gives best accuracy

---

## Tradeoffs

| What We Gain | What We Give Up |
|---|---|
| Full explainability on every decision | LLM adds ~1-2 seconds latency per resource |
| Works without internet (--no-llm flag) | Groq API has rate limits on free tier |
| No training data needed | Rules need manual tuning for new environments |
| LLM catches patterns rules miss | LLM can hallucinate (mitigated by temperature=0.3) |

---

## What I Would Improve With More Time

1. **Add time-series data** — single snapshots miss trends; anomaly detection improves
   dramatically with historical data and sliding windows
2. **Train an Isolation Forest model** — unsupervised ML for statistical anomaly
   detection as a 4th layer
3. **Add Prometheus / CloudWatch integration** — pull live metrics instead of static JSON
4. **Build a real-time dashboard** — visualize anomalies and risk scores across the fleet
5. **Add alerting** — PagerDuty / Slack webhook when CRITICAL risk is detected
6. **Feedback loop** — let engineers mark false positives to improve rule thresholds

---

## Project Structure

```
sentnelops-assignment/
├── data/
│   └── sample_input.json
├── outputs/
│   └── analysis_TIMESTAMP.json
├── src/
│   ├── rule_engine.py
│   ├── security_scanner.py
│   ├── llm_reasoning.py
│   └── analyzer.py
├── main.py
├── requirements.txt
└── README.md
```

---

## Setup

```bash
git clone https://github.com/Rabin-coder09/sentnelops-assignment
cd sentnelops-assignment
conda create -n sentnelops python=3.11 -y
conda activate sentnelops
pip install -r requirements.txt
echo GROQ_API_KEY=your-key-here > .env
```

---

## Usage

```bash
# Run with LLM reasoning (default)
python main.py

# Run without LLM (faster, offline mode)
python main.py --no-llm

# Run with detailed per-resource report
python main.py --detailed
```

---

## Sample Output

```json
{
  "resource_id": "i-1",
  "is_anomalous": true,
  "anomaly_type": "over_provisioned",
  "reason": "CPU avg 2% but memory avg 70% — over-provisioned for compute.",
  "suggested_action": "Downsize instance. Consider t3.small or t3.micro.",
  "confidence": 0.83,
  "security_risk_level": "MEDIUM",
  "security_risk_score": 35,
  "security_note": "Internet-facing with identity attached — review IAM."
}
```

---

## Anomaly Types Detected

| Anomaly Type | Description |
|---|---|
| `over_provisioned` | CPU/memory too low — wasting money |
| `cpu_overload` | CPU consistently above 85% |
| `cpu_spike` | p95 CPU above 90% — burst spikes |
| `memory_pressure` | Memory above 85% — OOM risk |
| `network_saturation` | Network above 80% — bottleneck or breach |
| `idle_ghost_resource` | Near-zero CPU and network — zombie instance |
| `suspicious_network_activity` | Low CPU + high network — exfiltration signal |

---

## Security Risk Levels

| Level | Score | Meaning |
|---|---|---|
| CRITICAL | 70-100 | Immediate action required |
| HIGH | 45-69 | Investigate within hours |
| MEDIUM | 20-44 | Review within days |
| LOW | 1-19 | Monitor closely |
| NONE | 0 | No risk detected |

---

## GitHub Repository

https://github.com/Rabin-coder09/sentnelops-assignment
