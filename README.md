# AARTA

Agentic AI Automated Red Team Attacks (AARTA) is a mock-first research prototype for evaluating multi-agent red-team orchestration, LLM-assisted vulnerability analysis, and benchmark reporting on intentionally vulnerable lab scenarios.

This repository is safe by default:
- It uses mock scan/exploit data unless you explicitly extend it.
- Scope validation blocks targets outside the configured lab subnet.
- Real external LLM calls remain disabled by default.

## Features

- Multi-agent pipeline for recon, exploitation gating, analysis, and reporting
- Scenario-backed benchmark dataset substitute with 3 lab scenarios
- Four evaluation variants: `AARTA`, `AARTA-NoCoT`, `AARTA-NoGating`, `AARTA-SingleAgent`
- JSON and PDF report generation
- Static HTML benchmark dashboard
- Console + file logging to `aarta.log`

## Repository Layout

- [aarta/](aarta/) - application code and package modules
- [tests/](tests/) - pytest suite
- [benchmark_output/](benchmark_output/) - benchmark artifacts and generated reports
- [.gitignore](.gitignore) - ignore rules for local build and cache files

## Quick Start

### 1. Install dependencies

```bash
python -m venv .venv
.venv\\Scripts\\activate
pip install -r aarta/requirements.txt
```

### 2. Run the demo

Run the mock pipeline against a bundled scenario:

```bash
python -m aarta.run_demo --target 127.0.0.1 --scenario sqli_web_app
```

Available scenarios:
- `sqli_web_app`
- `outdated_service_version`
- `network_misconfiguration`

### 3. Run the benchmark

Run all scenarios across all four variants:

```bash
python -m aarta.benchmark --output-dir benchmark_output
```

## Running Tests

```bash
python -m pytest tests
```

## Safety Notes

- This project is designed for isolated lab use only.
- Do not direct it at systems you do not own or do not have written authorization to test.
- If you enable real LLM calls, keep `ALLOW_REAL_LLM = False` until you intentionally change that configuration.