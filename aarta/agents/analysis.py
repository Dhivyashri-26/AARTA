from pathlib import Path

from ..schemas import SharedContext
from ..llm.adapter import LLMAdapter
from ..logging_utils import setup_logging


class AnalysisAgent:
    def __init__(self, use_cot: bool = True, use_real: bool = False):
        self.use_cot = use_cot
        self.adapter = LLMAdapter(use_real=use_real)
        self.logger = setup_logging(Path(__file__).resolve().parent.parent / "aarta.log")

    def run(self, ctx: SharedContext) -> SharedContext:
        self.logger.info("Analysis started target=%s scenario=%s cot=%s", ctx.target, ctx.scenario_id or "ad-hoc", self.use_cot)
        out = self.adapter.analyze(ctx, use_cot=self.use_cot)
        ctx.attack_chains = out.get("attack_chains", [])
        ctx.severity_assessments = out.get("severity_assessments", [])
        ctx.explanations = out.get("explanations", [])
        ctx.gaps = out.get("gaps", [])
        self.logger.info("Analysis completed chains=%d severities=%d gaps=%d", len(ctx.attack_chains), len(ctx.severity_assessments), len(ctx.gaps))
        return ctx
