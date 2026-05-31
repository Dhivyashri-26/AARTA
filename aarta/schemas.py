from typing import List, Optional
from pydantic import BaseModel


class PortRecord(BaseModel):
    port: int
    protocol: str
    service: Optional[str]
    version: Optional[str]


class ServiceRecord(BaseModel):
    name: str
    port: int
    product: Optional[str]
    version: Optional[str]


class VulnIndicator(BaseModel):
    id: str
    source: str
    description: Optional[str]
    confidence: float = 0.5


class ExploitResult(BaseModel):
    indicator_id: str
    success: bool
    access: Optional[str]
    poc_ref: Optional[str]


class AttackChain(BaseModel):
    steps: List[str]
    confidence: float


class SeverityAssessment(BaseModel):
    cvss_base: float
    justification: str


class ExplanationBlock(BaseModel):
    title: str
    body: str


class SharedContext(BaseModel):
    target: str
    scenario_id: str | None = None
    variant_name: str | None = None
    ports: List[PortRecord] = []
    services: List[ServiceRecord] = []
    vuln_indicators: List[VulnIndicator] = []
    exploit_results: List[ExploitResult] = []
    attack_chains: List[AttackChain] = []
    severity_assessments: List[SeverityAssessment] = []
    explanations: List[ExplanationBlock] = []
    gaps: List[str] = []
