"""Framework, API, database, and infrastructure manifest detection."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from core.repository.file_indexer import IndexedFile


@dataclass
class RepositoryTechStack:
    frameworks: list[str] = field(default_factory=list)
    apis: list[str] = field(default_factory=list)
    databases: list[str] = field(default_factory=list)
    infrastructure: list[str] = field(default_factory=list)
    build_manifests: list[str] = field(default_factory=list)


MANIFEST_FILES = {
    "requirements.txt",
    "pyproject.toml",
    "pipfile",
    "pom.xml",
    "build.gradle",
    "package.json",
    "composer.json",
    "go.mod",
    "cargo.toml",
    "gemfile",
}


class FrameworkDetector:
    """Identifies backend frameworks, APIs, databases, and IaC configurations."""

    def detect(self, files: list[IndexedFile]) -> RepositoryTechStack:
        stack = RepositoryTechStack()
        frameworks: set[str] = set()
        apis: set[str] = set()
        databases: set[str] = set()
        infra: set[str] = set()
        manifests: list[str] = []

        for item in files:
            name = Path(item.relative_path).name.lower()
            if name in MANIFEST_FILES or name.endswith(".csproj"):
                manifests.append(item.relative_path)
            if name == "dockerfile" or name.startswith("docker-compose"):
                infra.add("docker")
            if item.extension == ".tf":
                infra.add("terraform")
            if "k8s" in item.relative_path.lower() or "kubernetes" in item.relative_path.lower():
                infra.add("kubernetes")

            if item.extension in {".py", ".java", ".js", ".ts", ".php", ".rb", ".go", ".cs", ".json", ".toml", ".xml"}:
                text = self._safe_read(item.absolute_path)
                lower = text.lower()
                for marker, fw in [
                    ("fastapi", "fastapi"),
                    ("django", "django"),
                    ("flask", "flask"),
                    ("spring-boot", "spring-boot"),
                    ("springboot", "spring-boot"),
                    ("express", "express"),
                    ("@nestjs", "nestjs"),
                    ("laravel", "laravel"),
                    ("rails", "rails"),
                    ("asp.net", "asp.net"),
                ]:
                    if marker in lower:
                        frameworks.add(fw)
                api_markers = [
                    ("graphql", "graphql"),
                    ("grpc", "grpc"),
                    ("@app.get", "rest"),
                    ("@restcontroller", "rest"),
                    ("app.get(", "rest"),
                ]
                for marker, api_type in api_markers:
                    if marker in lower:
                        apis.add(api_type)
                db_markers = [
                    ("postgresql", "postgresql"),
                    ("psycopg", "postgresql"),
                    ("mysql", "mysql"),
                    ("mongodb", "mongodb"),
                    ("pymongo", "mongodb"),
                    ("redis", "redis"),
                ]
                for marker, db in db_markers:
                    if marker in lower:
                        databases.add(db)

        stack.frameworks = sorted(frameworks)
        stack.apis = sorted(apis)
        stack.databases = sorted(databases)
        stack.infrastructure = sorted(infra)
        stack.build_manifests = sorted(manifests)
        return stack

    @staticmethod
    def _safe_read(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="ignore")[:65536]
        except OSError:
            return ""
