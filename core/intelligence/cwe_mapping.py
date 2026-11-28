"""CWE / OWASP Top 10 mapping and vulnerability intelligence lookup."""

from __future__ import annotations

CWE_TO_OWASP_2021: dict[str, str] = {
    "CWE-89": "A03:2021-Injection",
    "CWE-78": "A03:2021-Injection",
    "CWE-79": "A03:2021-Injection",
    "CWE-95": "A03:2021-Injection",
    "CWE-502": "A08:2021-Software and Data Integrity Failures",
    "CWE-918": "A10:2021-Server-Side Request Forgery",
    "CWE-22": "A01:2021-Broken Access Control",
    "CWE-287": "A07:2021-Identification and Authentication Failures",
    "CWE-306": "A07:2021-Identification and Authentication Failures",
    "CWE-862": "A01:2021-Broken Access Control",
    "CWE-798": "A07:2021-Identification and Authentication Failures",
    "CWE-327": "A02:2021-Cryptographic Failures",
    "CWE-1395": "A06:2021-Vulnerable and Outdated Components",
}


def map_cwe_to_owasp(cwe_ids: list[str]) -> list[str]:
    categories: list[str] = []
    for cwe in cwe_ids:
        cat = CWE_TO_OWASP_2021.get(cwe)
        if cat and cat not in categories:
            categories.append(cat)
    return categories
