"""Semgrep SAST scanner adapter with built-in multi-language pattern engine fallback."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from core.intelligence.cwe_mapping import map_cwe_to_owasp
from core.repository.file_indexer import FileIndexer, redact_secrets
from database.models.schema import Finding, ScanContext
from scanners.base import ScannerAdapter

SEMGREP_PATTERNS: list[dict[str, object]] = [
    {
        "rule_id": "semgrep.python.sqli.formatted-execute",
        "title": "Potential SQL Injection via formatted query string",
        "severity": "high",
        "confidence": "medium",
        "cwe_ids": ["CWE-89"],
        "extensions": {".py"},
        "regex": re.compile(r"cursor\.execute\(\s*f[\"'].*\{.+\}"),
        "description": "Untrusted data interpolated directly into SQL cursor.execute().",
    },
    {
        "rule_id": "semgrep.python.cmdi.shell-true",
        "title": "Command Injection risk via subprocess shell=True",
        "severity": "critical",
        "confidence": "medium",
        "cwe_ids": ["CWE-78"],
        "extensions": {".py"},
        "regex": re.compile(r"subprocess\.(run|Popen|call)\(.*shell\s*=\s*True"),
        "description": "Subprocess executed with shell=True.",
    },
    {
        "rule_id": "semgrep.python.deser.pickle-loads",
        "title": "Insecure Deserialization via pickle.loads",
        "severity": "critical",
        "confidence": "high",
        "cwe_ids": ["CWE-502"],
        "extensions": {".py"},
        "regex": re.compile(r"\bpickle\.loads\("),
        "description": "pickle.loads() can execute arbitrary code on untrusted payloads.",
    },
    {
        "rule_id": "semgrep.js.rce.eval",
        "title": "Dynamic code execution via eval()",
        "severity": "critical",
        "confidence": "medium",
        "cwe_ids": ["CWE-95"],
        "extensions": {".js", ".ts", ".jsx", ".tsx"},
        "regex": re.compile(r"\beval\("),
        "description": "eval() executes arbitrary JavaScript strings.",
    },
    {
        "rule_id": "semgrep.java.sqli.statement",
        "title": "Unparameterized JDBC Statement execution",
        "severity": "high",
        "confidence": "medium",
        "cwe_ids": ["CWE-89"],
        "extensions": {".java"},
        "regex": re.compile(r"createStatement\(\)\.executeQuery\("),
        "description": "Use PreparedStatement instead of string-concatenated Statement.",
    },
    {
        "rule_id": "semgrep.php.cmdi.shell-exec",
        "title": "OS Command Execution via shell_exec()",
        "severity": "critical",
        "confidence": "medium",
        "cwe_ids": ["CWE-78"],
        "extensions": {".php"},
        "regex": re.compile(r"\bshell_exec\("),
        "description": "shell_exec() executes OS commands.",
    },
]


class SemgrepAdapter(ScannerAdapter):
    """Integrates Semgrep CLI when available, with deterministic built-in ruleset fallback."""

    def __init__(self, prefer_cli: bool = False) -> None:
        self.prefer_cli = prefer_cli

    def scanner_name(self) -> str:
        return "semgrep"

    async def scan(self, context: ScanContext) -> list[Finding]:
        if self.prefer_cli and shutil.which("semgrep"):
            return self._run_cli(context.repository_path)
        return self._run_builtin(Path(context.repository_path))

    def _run_cli(self, repo_path: str) -> list[Finding]:
        proc = subprocess.run(
            ["semgrep", "--config", "auto", "--json", repo_path],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode not in (0, 1):
            raise RuntimeError(f"Semgrep CLI failed (exit={proc.returncode}): {proc.stderr.strip()}")
        payload = json.loads(proc.stdout or "{}")
        findings: list[Finding] = []
        for res in payload.get("results", []):
            extra = res.get("extra", {})
            cwe_ids = extra.get("metadata", {}).get("cwe", [])
            if isinstance(cwe_ids, str):
                cwe_ids = [cwe_ids]
            findings.append(
                Finding(
                    title=res.get("check_id", "semgrep-finding"),
                    rule_id=res.get("check_id", "semgrep.rule"),
                    severity=extra.get("severity", "medium").lower(),
                    confidence="medium",
                    file_path=res.get("path", ""),
                    start_line=res.get("start", {}).get("line", 1),
                    end_line=res.get("end", {}).get("line", 1),
                    cwe_ids=cwe_ids,
                    owasp_categories=map_cwe_to_owasp(cwe_ids),
                    description=extra.get("message", "Semgrep finding"),
                    evidence={"snippet": redact_secrets(extra.get("lines", ""))},
                    scanner=self.scanner_name(),
                )
            )
        return findings

    def _run_builtin(self, repo_root: Path) -> list[Finding]:
        findings: list[Finding] = []
        for item in FileIndexer().index(repo_root):
            matching_rules = [r for r in SEMGREP_PATTERNS if item.extension in r["extensions"]]  # type: ignore[operator]
            if not matching_rules:
                continue
            try:
                lines = item.absolute_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, start=1):
                for rule in matching_rules:
                    regex: re.Pattern[str] = rule["regex"]  # type: ignore[assignment]
                    if regex.search(line):
                        cwe_ids: list[str] = list(rule["cwe_ids"])  # type: ignore[arg-type]
                        findings.append(
                            Finding(
                                title=str(rule["title"]),
                                rule_id=str(rule["rule_id"]),
                                severity=str(rule["severity"]),
                                confidence=str(rule["confidence"]),
                                file_path=item.relative_path,
                                start_line=idx,
                                end_line=idx,
                                cwe_ids=cwe_ids,
                                owasp_categories=map_cwe_to_owasp(cwe_ids),
                                description=str(rule["description"]),
                                evidence={"snippet": redact_secrets(line.strip())},
                                scanner=self.scanner_name(),
                            )
                        )
        return findings
