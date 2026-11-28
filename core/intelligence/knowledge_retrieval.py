"""Vulnerability knowledge retrieval (pgvector-compatible semantic store + local fallback)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class KnowledgeEntry:
    id: str
    cwe_id: str
    title: str
    remediation_summary: str
    keywords: list[str] = field(default_factory=list)


DEFAULT_KNOWLEDGE_BASE: list[KnowledgeEntry] = [
    KnowledgeEntry(
        id="kb-cwe-89",
        cwe_id="CWE-89",
        title="SQL Injection",
        remediation_summary="Use parameterized queries or prepared statements; never interpolate input.",
        keywords=["sql", "cursor.execute", "statement", "query"],
    ),
    KnowledgeEntry(
        id="kb-cwe-78",
        cwe_id="CWE-78",
        title="OS Command Injection",
        remediation_summary="Avoid shell=True / shell_exec; pass argument arrays and validate inputs.",
        keywords=["subprocess", "shell=true", "shell_exec", "exec.command", "os.system"],
    ),
    KnowledgeEntry(
        id="kb-cwe-502",
        cwe_id="CWE-502",
        title="Insecure Deserialization",
        remediation_summary="Replace pickle/ObjectInputStream/unserialize with safe JSON schemas.",
        keywords=["pickle", "unserialize", "objectinputstream", "yaml.load"],
    ),
    KnowledgeEntry(
        id="kb-cwe-798",
        cwe_id="CWE-798",
        title="Hardcoded Credentials",
        remediation_summary="Store secrets in a secret manager or environment variables.",
        keywords=["secret", "password", "api_key", "akia", "private key"],
    ),
]


class KnowledgeRetriever:
    """Retrieves relevant CWE/remediation context for findings (pgvector hook in production)."""

    def __init__(self, entries: list[KnowledgeEntry] | None = None) -> None:
        self.entries = entries or DEFAULT_KNOWLEDGE_BASE

    def retrieve(self, cwe_ids: list[str], query_text: str = "") -> list[KnowledgeEntry]:
        matches: list[KnowledgeEntry] = []
        lower_q = query_text.lower()
        for entry in self.entries:
            if entry.cwe_id in cwe_ids or any(kw in lower_q for kw in entry.keywords):
                matches.append(entry)
        return matches
