from typing import List
from ipaddress import ip_network, IPv4Network

# Default lab subnet(s) — only these are allowed unless overridden
LAB_SUBNET_STRS = ["127.0.0.1/32"]
LAB_SUBNETS: List[IPv4Network] = [ip_network(s) for s in LAB_SUBNET_STRS]

# If True, the system may call real external tools and LLM APIs when configured.
# Default is False to ensure safe, mock-first behaviour.
ALLOW_REAL_TOOLS = False
ALLOW_REAL_LLM = False

# Confidence threshold for exploit gating (0..1)
CONFIDENCE_THRESHOLD = 0.75
