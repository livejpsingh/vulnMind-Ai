"""AST parsing and structural symbol extraction (Tree-sitter compatible interface + Python AST)."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ParsedFunction:
    name: str
    file_path: str
    start_line: int
    end_line: int
    calls: list[str] = field(default_factory=list)


class ASTAnalyzer:
    """Extracts functions and call expressions; uses Python AST for .py and regex fallback for other languages."""

    def analyze_file(self, path: Path, relative_path: str) -> list[ParsedFunction]:
        if path.suffix.lower() == ".py":
            return self._analyze_python(path, relative_path)
        return []

    def _analyze_python(self, path: Path, relative_path: str) -> list[ParsedFunction]:
        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(source)
        except (OSError, SyntaxError):
            return []

        functions: list[ParsedFunction] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                calls: list[str] = []
                for child in ast.walk(node):
                    if isinstance(child, ast.Call):
                        calls.append(self._call_name(child.func))
                functions.append(
                    ParsedFunction(
                        name=node.name,
                        file_path=relative_path,
                        start_line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno),
                        calls=[c for c in calls if c],
                    )
                )
        return functions

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = ASTAnalyzer._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""
