"""Minimal remediation patch generator for common vulnerability families."""

from __future__ import annotations

from database.models.schema import Finding, RemediationPatch

REMEDIATION_GUIDANCE: dict[str, tuple[str, str]] = {
    "CWE-89": (
        "# Replace string interpolation with parameterized query:\n"
        "- cursor.execute(f\"SELECT ...\")\n"
        "+ cursor.execute(\"SELECT ... WHERE id = %s\", (user_id,))",
        "Use parameterized SQL queries to separate code from untrusted data.",
    ),
    "CWE-78": (
        "# Avoid shell=True and pass argument list:\n"
        "- subprocess.run(cmd, shell=True)\n"
        "+ subprocess.run([\"cmd\", arg], shell=False)",
        "Disable shell=True and pass validated argument arrays.",
    ),
    "CWE-502": (
        "# Replace unsafe pickle/deserialization with JSON:\n- pickle.loads(payload)\n+ json.loads(payload)",
        "Avoid deserializing untrusted binary payloads; use safe structured formats like JSON.",
    ),
    "CWE-798": (
        "# Move credential to environment variable or secret manager:\n"
        "- SECRET = \"...\"\n"
        "+ SECRET = os.environ[\"APP_SECRET\"]",
        "Remove hardcoded credentials and load secrets from environment or vault.",
    ),
}


class PatchGenerator:
    """Generates minimal remediation guidance and diff suggestions."""

    def generate(self, finding: Finding) -> RemediationPatch | None:
        for cwe in finding.cwe_ids:
            if cwe in REMEDIATION_GUIDANCE:
                diff, explanation = REMEDIATION_GUIDANCE[cwe]
                return RemediationPatch(
                    finding_id=finding.id,
                    patch_diff=diff,
                    explanation=explanation,
                    regression_passed=False,
                    original_rule_retested=False,
                    human_approved=False,
                )
        return None
