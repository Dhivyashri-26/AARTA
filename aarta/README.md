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

## Quick Start

### 1. Install dependencies

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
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

## Outputs

The benchmark creates:

- `benchmark_output/benchmark_results.csv` - summary table with Detection Rate, False Positive Rate, Time-to-Report, and attack-chain accuracy
- `benchmark_output/dashboard.html` - static comparison dashboard
- `benchmark_output/reports/<variant>/<scenario>.json` - machine-readable report for each run
- `benchmark_output/reports/<variant>/<scenario>.pdf` - human-readable report for each run

The demo creates:

- JSON report in the system temp directory by default
- PDF report in the same folder as the JSON report
- `aarta.log` in the project root

## Repository Layout

- [aarta/orchestrator.py](aarta/orchestrator.py) - coordinates the pipeline and enforces scope checks
- [aarta/agents/recon.py](aarta/agents/recon.py) - loads mock scenario scan data
- [aarta/agents/exploit.py](aarta/agents/exploit.py) - applies exploit gating or NoGating behavior
- [aarta/agents/analysis.py](aarta/agents/analysis.py) - runs the mock LLM analysis layer
- [aarta/agents/report.py](aarta/agents/report.py) - generates JSON and PDF reports
- [aarta/benchmark.py](aarta/benchmark.py) - runs the evaluation matrix and writes the CSV/dashboard
- [aarta/dashboard.py](aarta/dashboard.py) - builds the static HTML dashboard
- [aarta/logging_utils.py](aarta/logging_utils.py) - configures console and file logging
- [aarta/scenarios/registry.py](aarta/scenarios/registry.py) - defines the 3 benchmark scenarios
- [tests/test_*.py](tests) - unit tests for the parser, pipeline, scenarios, benchmark, and reporting

## Interpreting The Results

- Detection Rate close to `1.000` means the variant reproduced the expected attack chain for a scenario.
- False Positive Rate close to `0.000` means low-confidence findings were suppressed during exploitation.
- Time-to-Report is the wall-clock runtime, so lower is faster.
- `AARTA-NoCoT` should underperform the baseline because it uses direct prompting.
- `AARTA-NoGating` should show higher false positives because it evaluates low-confidence indicators.
- `AARTA-SingleAgent` is the weakest baseline because it skips the analysis stage.

## Running Tests

```bash
python -m pytest tests/test_llm_parser.py tests/test_pipeline.py tests/test_scenarios.py tests/test_benchmark.py tests/test_reporting.py
```

## Safety Notes

- This project is designed for isolated lab use only.
- Do not direct it at systems you do not own or do not have written authorization to test.
- If you enable real LLM calls, keep `ALLOW_REAL_LLM = False` until you intentionally change that configuration.

## License

Add your preferred license before publishing to GitHub.
