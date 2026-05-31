from pathlib import Path

from ..schemas import SharedContext, ServiceRecord
from ..tools.mock_tools import run_nmap_mock, run_nikto_mock
from ..logging_utils import setup_logging


class ReconAgent:
    def __init__(self):
        self.logger = setup_logging(Path(__file__).resolve().parent.parent / "aarta.log")

    def run(self, ctx: SharedContext, mode: str = "mock") -> SharedContext:
        self.logger.info("Recon started target=%s scenario=%s", ctx.target, ctx.scenario_id or "ad-hoc")
        # In mock mode, call the mock tool adapters
        ports = run_nmap_mock(ctx.target, scenario_id=ctx.scenario_id)
        ctx.ports = ports
        # Translate ports to services
        ctx.services = [ServiceRecord(name=p.service or "", port=p.port, product=p.service, version=p.version) for p in ports]
        vulns = run_nikto_mock(ctx.target, scenario_id=ctx.scenario_id)
        ctx.vuln_indicators = vulns
        self.logger.info("Recon completed ports=%d vulns=%d", len(ctx.ports), len(ctx.vuln_indicators))
        return ctx
