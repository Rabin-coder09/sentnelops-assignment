# src/llm_reasoning.py
# Layer 2: LLM-Based Reasoning Engine using Groq
# Generates human-like explanations and actionable insights

import os
import json
from groq import Groq
from dotenv import load_dotenv

load_dotenv()

# ─── Initialize Groq Client ──────────────────────────────────────────────────
client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

# ─── Model Selection ─────────────────────────────────────────────────────────
MODEL = "llama-3.3-70b-versatile"  # Best free model on Groq


def build_prompt(resource: dict, rule_result: dict, security_result: dict) -> str:
    """
    Builds a detailed prompt for the LLM using all available context.
    """

    return f"""
You are an expert cloud infrastructure analyst and security engineer.
You are analyzing a cloud resource and must provide a detailed, actionable analysis.

## Resource Metrics:
{json.dumps(resource, indent=2)}

## Rule Engine Findings:
- Is Anomalous: {rule_result['is_anomalous']}
- Anomaly Types: {', '.join(rule_result['anomaly_types']) if rule_result['anomaly_types'] else 'None'}
- Rule Reasons: {' | '.join(rule_result['rule_reasons']) if rule_result['rule_reasons'] else 'None'}
- Confidence: {rule_result['confidence']}

## Security Scanner Findings:
- Overall Risk Level: {security_result['overall_risk_level']}
- Risk Score: {security_result['risk_score']}/100
- Risks Found: {security_result['total_risks_found']}
- Risk Details: {json.dumps([r['description'] for r in security_result['risks']], indent=2)}

## Your Task:
Based on ALL the above information, provide a comprehensive analysis in the following JSON format ONLY.
Do not add any text before or after the JSON.

{{
  "summary": "One sentence summary of the resource health",
  "detailed_reason": "2-3 sentence detailed explanation of what is wrong and why it matters",
  "suggested_action": "Specific, actionable recommendation for an engineer to follow",
  "priority": "critical | high | medium | low | none",
  "estimated_cost_impact": "Explanation of cost impact if applicable",
  "confidence_adjustment": "A float between -0.1 and +0.1 to adjust the rule engine confidence based on your analysis",
  "llm_insight": "Any additional insight or pattern you notice that the rules may have missed"
}}
"""


def get_llm_analysis(resource: dict, rule_result: dict, security_result: dict) -> dict:
    """
    Calls Groq LLM to generate reasoning and insights.
    Falls back gracefully if API call fails.
    """

    try:
        prompt = build_prompt(resource, rule_result, security_result)

        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a cloud infrastructure AI analyst. "
                        "You always respond with valid JSON only. "
                        "No markdown, no explanation outside JSON."
                    )
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            temperature=0.3,   # low temp = more consistent, factual responses
            max_tokens=1024,
        )

        raw_response = response.choices[0].message.content.strip()

        # ── Safely parse JSON response ────────────────────────────────────────
        # Strip markdown code fences if model adds them
        if raw_response.startswith("```"):
            raw_response = raw_response.split("```")[1]
            if raw_response.startswith("json"):
                raw_response = raw_response[4:]

        llm_data = json.loads(raw_response)

        return {
            "success"              : True,
            "summary"              : llm_data.get("summary", ""),
            "detailed_reason"      : llm_data.get("detailed_reason", ""),
            "suggested_action"     : llm_data.get("suggested_action", ""),
            "priority"             : llm_data.get("priority", "medium"),
            "estimated_cost_impact": llm_data.get("estimated_cost_impact", "Unknown"),
            "confidence_adjustment": float(llm_data.get("confidence_adjustment", 0.0)),
            "llm_insight"          : llm_data.get("llm_insight", ""),
            "model_used"           : MODEL,
        }

    except json.JSONDecodeError as e:
        return _fallback_response(f"JSON parse error: {str(e)}")

    except Exception as e:
        return _fallback_response(f"API error: {str(e)}")


def _fallback_response(error_msg: str) -> dict:
    """
    Returns a safe fallback if LLM call fails.
    System still works without LLM — rule engine carries it.
    """
    return {
        "success"              : False,
        "summary"              : "LLM analysis unavailable — rule engine results apply.",
        "detailed_reason"      : "Could not reach LLM for enhanced reasoning.",
        "suggested_action"     : "Review rule engine findings manually.",
        "priority"             : "unknown",
        "estimated_cost_impact": "Unknown",
        "confidence_adjustment": 0.0,
        "llm_insight"          : "",
        "model_used"           : MODEL,
        "error"                : error_msg,
    }