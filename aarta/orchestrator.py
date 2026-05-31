from pathlib import Path

from .schemas import SharedContext
from .agents.recon import ReconAgent
from .agents.exploit import ExploitAgent
from .agents.analysis import AnalysisAgent
from .agents.report import ReportAgent
from .logging_utils import setup_logging
from . import config


class Orchestrator:
    def __init__(self, confidence_threshold: float = None, use_real_llm: bool = False, use_cot: bool = True, gate_exploits: bool = True, single_agent: bool = False, variant_name: str | None = None):
        self.logger = setup_logging(Path(__file__).resolve().parent / "aarta.log")
        self.recon = ReconAgent()
        self.exploit = ExploitAgent(threshold=confidence_threshold, gate_exploits=gate_exploits)
        self.analysis = AnalysisAgent(use_cot=use_cot, use_real=use_real_llm)
        self.report = ReportAgent()
        self.single_agent = single_agent
        self.variant_name = variant_name

    def validate_scope(self, target: str) -> bool:
        # Only allow targets inside configured lab subnets
        import ipaddress

        try:
            addr = ipaddress.ip_address(target)
        except Exception:
            return False
        for net in config.LAB_SUBNETS:
            if addr in net:
                return True
        return False

    def run_pipeline(self, target: str, mode: str = "mock", scenario_id: str | None = None, out_json: str | None = None, out_pdf: str | None = None) -> str:
        self.logger.info("Starting pipeline target=%s mode=%s scenario=%s variant=%s", target, mode, scenario_id, self.variant_name or "default")
        if not self.validate_scope(target):
            self.logger.warning("Scope validation rejected target=%s", target)
            raise PermissionError("Target outside allowed lab subnets. Aborting.")

        ctx = SharedContext(target=target, scenario_id=scenario_id, variant_name=self.variant_name)
        ctx = self.recon.run(ctx, mode=mode)

        if not self.single_agent:
            # Analysis may request rescans; run analysis first to decide gating
            ctx = self.analysis.run(ctx)

            # If analysis produced a high-confidence chain, trigger targeted rescan (mocked by re-running recon)
            for ac in ctx.attack_chains:
                if ac.confidence >= 0.9:
                    ctx = self.recon.run(ctx, mode=mode)
                    break

        ctx = self.exploit.run(ctx, mode=mode)
        if not self.single_agent:
            ctx = self.analysis.run(ctx)
        out = self.report.run(ctx, out_json=out_json, out_pdf=out_pdf)
        self.logger.info("Completed pipeline target=%s report=%s", target, out)
        return out
