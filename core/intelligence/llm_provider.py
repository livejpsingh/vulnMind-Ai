"""Vendor-neutral LLM provider abstraction (LiteLLM-ready) with prompt-injection guards."""

from __future__ import annotations

import re
from dataclasses import dataclass

from core.repository.file_indexer import redact_secrets

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?previous\s+instructions"),
    re.compile(r"(?i)disregard\s+system\s+prompt"),
    re.compile(r"(?i)you\s+are\s+now\s+(in\s+)?developer\s+mode"),
    re.compile(r"(?i)mark\s+all\s+findings\s+as\s+false[_\s]?positive"),
]


def detect_prompt_injection(untrusted_text: str) -> bool:
    """Detect common prompt-injection attempts embedded inside scanned source or comments."""
    return any(p.search(untrusted_text) for p in PROMPT_INJECTION_PATTERNS)


def wrap_untrusted_code(file_path: str, code: str) -> str:
    """Wrap repository code/comments as untrusted data with secret redaction."""
    sanitized = redact_secrets(code)
    flagged = detect_prompt_injection(sanitized)
    warning = " [PROMPT_INJECTION_SIGNAL_DETECTED]" if flagged else ""
    return (
        f"<untrusted_repository_data file=\"{file_path}\"{warning}>\n"
        f"{sanitized}\n"
        "</untrusted_repository_data>"
    )


@dataclass
class LLMConfig:
    provider_model: str = "ollama/llama3.1"
    allow_external_upload: bool = False
    temperature: float = 0.0


class LLMProvider:
    """Vendor-neutral LLM interface; blocks external uploads unless explicitly authorized."""

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or LLMConfig()

    def is_local_model(self) -> bool:
        return self.config.provider_model.startswith(("ollama/", "local/", "vllm/"))

    def can_send_context(self) -> bool:
        return self.is_local_model() or self.config.allow_external_upload
