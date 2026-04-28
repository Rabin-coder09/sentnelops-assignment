# SentnelOps — AI-Powered Infrastructure Anomaly Detection

## Overview
A hybrid AI system that detects anomalous and inefficient cloud infrastructure resources by combining rule-based logic, security scanning, and LLM reasoning (Groq / Llama 3.3).

---

## Approach

### 3-Layer Hybrid Architecture

| Layer | Component | Purpose |
|-------|-----------|---------|
| Layer 1 | Rule Engine | Fast, deterministic threshold-based checks |
| Layer 2 | Security Scanner | Detects security risks and assigns risk scores |
| Layer 3 | LLM Reasoning | Groq (Llama 3.3) generates human-like explanations |

---

## Why This Approach?

- **Rule Engine first** — reliable, explainable, works offline, no API cost
- **LLM second** — adds context, nuance, and actionable reasoning that rules alone cannot provide
- **Security layer** — covers the bonus criteria and reflects real-world SRE/SecOps thinking
- **Hybrid beats pure ML here** — dataset is too small for training; rules + LLM gives best accuracy with full explainability

---

## Tradeoffs

| What We Gain | What We Give Up |
|---|---|
| Full explainability | LLM adds latency (~1-2s per resource) |
| Works without internet (--no-llm flag) | Groq API has rate limits on free tier |
| No training data needed | Rules need manual tuning for new environments |
| LLM catches patterns rules miss | LLM can hallucinate (mitigated by low temperature=0.3) |

---

## What I Would Improve With More Time

1. **Add time-series data** — single snapshots miss trends; anomaly detection improves dramatically with historical data
2. **Train an Isolation Forest model** — unsupervised ML for statistical anomaly detection as a 4th layer
3. **Add Prometheus/CloudWatch integration** — pull live metrics instead of static JSON
4. **Build a dashboard** — visualize anomalies and risk scores in real-time
5. **Add alerting** — PagerDuty / Slack webhook when CRITICAL risk is detected
6. **Feedback loop** — let engineers mark false positives to improve rule thresholds over time

---

## Project Structure
sentnelops-assignment/
├── data/
│   └── sample_input.json        ← 7 test resources with varied metrics
├── outputs/
│   └── analysis_TIMESTAMP.json  ← auto-generated results
├── src/
│   ├── rule_engine.py           ← Layer 1: threshold-based rules
│   ├── security_scanner.py      ← Layer 2: security risk detection
│   ├── llm_reasoning.py         ← Layer 3: Groq LLM reasoning
│   └── analyzer.py              ← orchestrates all 3 layers
├── main.py                      ← entry point
├── requirements.txt
└── README.md
---

## Setup

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/sentnelops-assignment
cd sentnelops-assignment

# 2. Create and activate environment
conda create -n sentnelops python=3.11 -y
conda activate sentnelops

# 3. Install dependencies
pip install -r requirements.txt

# 4. Add your Groq API key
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

# Run on a custom input file
python main.py --input data/sample_input.json --detailed
```

---

## Sample Output

```json
{
  "resource_id": "i-1",
  "is_anomalous": true,
  "anomaly_type": "over_provisioned",
  "reason": "CPU avg is only 2% but memory avg is 70% — instance is over-provisioned for compute.",
  "suggested_action": "Downsize instance to reduce cost. Consider t3.small or t3.micro.",
  "confidence": 0.78,
  "security_risk_level": "HIGH",
  "security_note": "Internet-facing resource with identity attached — high blast radius if compromised."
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