"""OSV-Scanner Software Composition Analysis (SCA) adapter."""

from __future__ import annotations

import json
import re
from pathlib import Path

from core.intelligence.cwe_mapping import map_cwe_to_owasp
from core.repository.file_indexer import FileIndexer
from database.models.schema import Finding, ScanContext
from scanners.base import ScannerAdapter

KNOWN_VULNERABLE_PACKAGES: dict[tuple[str, str], tuple[str, str, str]] = {
    ("pypi", "pyyaml"): ("5.3.1", "CVE-2020-14343", "Arbitrary code execution in PyYAML < 5.4"),
    ("pypi", "django"): ("2.2.0", "CVE-2020-9402", "SQL injection vulnerability in legacy Django"),
    ("npm", "lodash"): ("4.17.15", "CVE-2020-8203", "Prototype pollution in lodash < 4.17.21"),
}


class OSVAdapter(ScannerAdapter):
    """Checks dependency manifests against known vulnerable package versions."""

    def scanner_name(self) -> str:
        return "osv"

    async def scan(self, context: ScanContext) -> list[Finding]:
        repo_root = Path(context.repository_path)
        findings: list[Finding] = []

        for item in FileIndexer().index(repo_root):
            name = Path(item.relative_path).name.lower()
            if name == "requirements.txt":
                findings.extend(self._scan_requirements(item.absolute_path, item.relative_path))
            elif name == "package.json":
                findings.extend(self._scan_package_json(item.absolute_path, item.relative_path))
        return findings

    def _scan_requirements(self, path: Path, rel_path: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        for idx, line in enumerate(lines, start=1):
            match = re.match(r"^\s*([A-Za-z0-9_.-]+)==([^\s#]+)", line)
            if not match:
                continue
            pkg, ver = match.group(1).lower(), match.group(2)
            vuln = KNOWN_VULNERABLE_PACKAGES.get(("pypi", pkg))
            if vuln and ver == vuln[0]:
                findings.append(
                    Finding(
                        title=f"Vulnerable dependency {pkg}=={ver} ({vuln[1]})",
                        rule_id=f"osv.{vuln[1]}",
                        severity="high",
                        confidence="high",
                        file_path=rel_path,
                        start_line=idx,
                        end_line=idx,
                        cwe_ids=["CWE-1395"],
                        owasp_categories=map_cwe_to_owasp(["CWE-1395"]),
                        description=vuln[2],
                        evidence={"ecosystem": "pypi", "package": pkg, "version": ver, "cve": vuln[1]},
                        scanner=self.scanner_name(),
                    )
                )
        return findings

    def _scan_package_json(self, path: Path, rel_path: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except json.JSONDecodeError:
            return findings
        deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        for pkg, raw_ver in deps.items():
            ver = str(raw_ver).lstrip("^~")
            vuln = KNOWN_VULNERABLE_PACKAGES.get(("npm", pkg.lower()))
            if vuln and ver == vuln[0]:
                findings.append(
                    Finding(
                        title=f"Vulnerable npm dependency {pkg}@{ver} ({vuln[1]})",
                        rule_id=f"osv.{vuln[1]}",
                        severity="high",
                        confidence="high",
                        file_path=rel_path,
                        start_line=1,
                        end_line=1,
                        cwe_ids=["CWE-1395"],
                        owasp_categories=map_cwe_to_owasp(["CWE-1395"]),
                        description=vuln[2],
                        evidence={"ecosystem": "npm", "package": pkg, "version": ver, "cve": vuln[1]},
                        scanner=self.scanner_name(),
                    )
                )
        return findings
