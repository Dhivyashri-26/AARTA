import json
import os
import re
from typing import Any, Dict, List

from .. import config
from ..schemas import AttackChain, ExplanationBlock, SeverityAssessment, SharedContext
from ..scenarios.registry import get_scenario

try:
    import anthropic
except Exception:  # pragma: no cover - optional dependency
    anthropic = None


class LLMAdapter:
    def __init__(self, use_real: bool = False, model: str = "claude-sonnet-4-20250514", max_tokens: int = 1000):
        self.use_real = use_real and config.ALLOW_REAL_LLM
        self.model = model
        self.max_tokens = max_tokens
        self.client = None
        if self.use_real:
            if anthropic is None:
                raise RuntimeError("anthropic SDK is not installed")
            api_key = os.getenv("ANTHROPIC_API_KEY")
            if not api_key:
                raise RuntimeError("ANTHROPIC_API_KEY is required for real LLM calls")
            self.client = anthropic.Anthropic(api_key=api_key)

    def _build_messages(self, context: SharedContext, use_cot: bool) -> tuple[List[Dict[str, str]], str]:
        system = (
            "You are the Analysis Agent in AARTA, a defensive security research system operating only on authorized lab targets. "
            "Carefully analyze the provided scan and exploit context. Reason step by step internally, but do not reveal hidden chain-of-thought. "
            "Return only valid JSON matching the requested schema."
        )
        reasoning_template = """
Perform the analysis in this order:
1. Construct plausible attack chains from the evidence.
2. Estimate CVSS v3.1 base scores with brief justification.
3. Write plain-language explanations suitable for non-experts.
4. Identify gaps, ambiguities, or missing evidence requiring more investigation.

Output schema:
{
  "attack_chains": [{"steps": ["..."], "confidence": 0.0}],
  "severity_assessments": [{"cvss_base": 0.0, "justification": "..."}],
  "explanations": [{"title": "...", "body": "..."}],
  "gaps": ["..."]
}
""".strip()
        direct_template = """
Return only valid JSON with fields attack_chains, severity_assessments, explanations, and gaps.
""".strip()
        context_block = json.dumps(context.model_dump(), indent=2)
        user = f"{reasoning_template if use_cot else direct_template}\n\nContext:\n{context_block}"
        return [{"role": "user", "content": user}], system

    def _parse_json(self, text: str) -> Dict[str, Any]:
        candidate = text.strip()
        if candidate.startswith("```"):
            candidate = re.sub(r"^```(?:json)?\s*|\s*```$", "", candidate, flags=re.IGNORECASE | re.DOTALL)
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start != -1 and end != -1:
            candidate = candidate[start : end + 1]
        return json.loads(candidate)

    def analyze(self, context: SharedContext, use_cot: bool = True) -> Dict[str, Any]:
        if not self.use_real:
            if context.scenario_id:
                scenario = get_scenario(context.scenario_id)
                if use_cot:
                    chains = [AttackChain(steps=chain, confidence=0.9) for chain in scenario.expected_attack_chains]
                    severity = SeverityAssessment(cvss_base=7.8, justification=scenario.description)
                    explanation = ExplanationBlock(title=scenario.name, body=scenario.description)
                    gaps = list(scenario.expected_gaps)
                else:
                    degraded_chain = scenario.expected_attack_chains[0][: max(1, len(scenario.expected_attack_chains[0]) - 2)]
                    chains = [AttackChain(steps=degraded_chain, confidence=0.58)]
                    severity = SeverityAssessment(cvss_base=6.4, justification="Direct prompting produced a shorter, less certain analysis.")
                    explanation = ExplanationBlock(title=scenario.name, body="The service appears risky, but the reasoning is less specific without a structured template.")
                    gaps = ["Additional investigation needed because the direct prompt variant is less specific."]
            else:
                chains = [AttackChain(steps=["http outdated -> RCE potential"], confidence=0.8)]
                severity = SeverityAssessment(cvss_base=7.5, justification="Outdated Apache with known CVE; exploitability moderate.")
                explanation = ExplanationBlock(title="Outdated Apache", body="Apache 2.4.18 is outdated; upgrade recommended.")
                gaps = ["No direct exploit confirmation in mock mode."]
            return {
                "attack_chains": chains,
                "severity_assessments": [severity],
                "explanations": [explanation],
                "gaps": gaps,
            }

        messages, system = self._build_messages(context, use_cot=use_cot)
        response = self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            temperature=0,
            system=system,
            messages=messages,
        )
        text = "".join(block.text for block in response.content if getattr(block, "type", None) == "text")
        data = self._parse_json(text)
        return {
            "attack_chains": [AttackChain(**item) for item in data.get("attack_chains", [])],
            "severity_assessments": [SeverityAssessment(**item) for item in data.get("severity_assessments", [])],
            "explanations": [ExplanationBlock(**item) for item in data.get("explanations", [])],
            "gaps": data.get("gaps", []),
        }
