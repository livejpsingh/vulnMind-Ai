"""Source-to-sink taint analysis and dependency/code graph models."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class TaintEdge:
    file_path: str
    function_name: str
    source_var: str
    source_line: int
    sink_call: str
    sink_line: int
    sanitized: bool = False
    cwe_id: str = "CWE-20"


DEFAULT_SOURCES = {"request", "req", "input", "argv", "environ", "query", "body", "form", "params"}
DEFAULT_SINKS: dict[str, str] = {
    "execute": "CWE-89",
    "cursor.execute": "CWE-89",
    "subprocess.run": "CWE-78",
    "subprocess.Popen": "CWE-78",
    "os.system": "CWE-78",
    "eval": "CWE-95",
    "exec": "CWE-95",
    "pickle.loads": "CWE-502",
    "requests.get": "CWE-918",
    "httpx.get": "CWE-918",
    "open": "CWE-22",
}
SANITIZERS = {"escape", "quote", "shlex.quote", "bleach.clean", "int", "sanitize"}


class DataflowAnalyzer:
    """Intraprocedural taint tracer for Python AST and pattern-based cross-language hints."""

    def trace_python_file(self, path: Path, relative_path: str) -> list[TaintEdge]:
        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(source)
        except (OSError, SyntaxError):
            return []

        edges: list[TaintEdge] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            tainted: dict[str, int] = {
                arg.arg: node.lineno
                for arg in node.args.args
                if arg.arg.lower() in DEFAULT_SOURCES or "input" in arg.arg.lower() or "user" in arg.arg.lower()
            }
            for stmt in ast.walk(node):
                if isinstance(stmt, ast.Assign):
                    rhs_src = ast.unparse(stmt.value) if hasattr(ast, "unparse") else ""
                    is_tainted = any(s in rhs_src for s in DEFAULT_SOURCES) or any(v in rhs_src for v in tainted)
                    is_sanitized = any(san in rhs_src for san in SANITIZERS)
                    if is_tainted and not is_sanitized:
                        for target in stmt.targets:
                            if isinstance(target, ast.Name):
                                tainted[target.id] = stmt.lineno
                if isinstance(stmt, ast.Call):
                    call_name = self._call_name(stmt.func)
                    cwe = DEFAULT_SINKS.get(call_name)
                    if not cwe:
                        continue
                    call_src = ast.unparse(stmt) if hasattr(ast, "unparse") else ""
                    for var_name, src_line in tainted.items():
                        if var_name in call_src:
                            edges.append(
                                TaintEdge(
                                    file_path=relative_path,
                                    function_name=node.name,
                                    source_var=var_name,
                                    source_line=src_line,
                                    sink_call=call_name,
                                    sink_line=stmt.lineno,
                                    sanitized=any(san in call_src for san in SANITIZERS),
                                    cwe_id=cwe,
                                )
                            )
        return edges

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = DataflowAnalyzer._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""


@dataclass
class DependencyNode:
    ecosystem: str
    name: str
    version: str
    manifest_path: str
    direct: bool = True


@dataclass
class CodeGraphSummary:
    nodes: int = 0
    edges: int = 0
    functions: list[str] = field(default_factory=list)
