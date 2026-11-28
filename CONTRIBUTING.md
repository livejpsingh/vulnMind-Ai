# Contributing to VulnMind AI

We welcome contributions across scanner adapters, language profiles, detection rules, AI agent improvements, benchmark test cases, and dashboard UI.

## Development Workflow
1. Fork and create a feature branch.
2. Ensure `python -m ruff check .` and `python -m pytest` pass.
3. Include unit tests for new scanners, rules, or agents.
4. Respect the `ScannerAdapter` contract and never interpret a failed scanner execution as a clean scan.
