"""VulnMind AI CLI entrypoint."""

from __future__ import annotations

import argparse
from pathlib import Path

from core.orchestrator.workflow import VulnMindOrchestrator
from database.models.schema import OperatingMode
from reporting.json_report import export_html, export_json
from reporting.sarif import export_sarif_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vulnmind", description="VulnMind AI Security Platform CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan a local repository or archive")
    scan_cmd.add_argument("target", help="Path or Git URL to scan")
    scan_cmd.add_argument("--mode", choices=["passive", "assisted", "controlled_autonomous"], default="passive")
    scan_cmd.add_argument("--format", choices=["json", "sarif", "html"], default="json")
    scan_cmd.add_argument("--output", help="Optional output file path")

    args = parser.parse_args(argv)
    if args.command == "scan":
        orchestrator = VulnMindOrchestrator()
        record = orchestrator.run_scan_sync(args.target, mode=OperatingMode(args.mode))
        if args.format == "sarif":
            rendered = export_sarif_json(record)
        elif args.format == "html":
            rendered = export_html(record)
        else:
            rendered = export_json(record)

        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
