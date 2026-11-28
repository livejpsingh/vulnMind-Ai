"""Language ecosystem profiles (Phase 1 deep support + Phase 2 detection)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class LanguageProfile:
    name: str
    phase: int
    frameworks: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    sinks: list[str] = field(default_factory=list)
    recommended_scanners: list[str] = field(default_factory=list)


LANGUAGE_PROFILES: dict[str, LanguageProfile] = {
    "python": LanguageProfile(
        name="python",
        phase=1,
        frameworks=["django", "flask", "fastapi"],
        sources=["request.args", "request.form", "request.json", "input"],
        sinks=["cursor.execute", "subprocess.run", "os.system", "pickle.loads", "eval"],
        recommended_scanners=["semgrep", "codeql", "joern", "osv", "trivy", "secrets"],
    ),
    "java": LanguageProfile(
        name="java",
        phase=1,
        frameworks=["spring-boot"],
        sources=["HttpServletRequest.getParameter", "@RequestParam", "@RequestBody"],
        sinks=["Statement.executeQuery", "Runtime.getRuntime().exec", "ObjectInputStream"],
        recommended_scanners=["semgrep", "codeql", "joern", "osv", "trivy", "secrets"],
    ),
    "javascript": LanguageProfile(
        name="javascript",
        phase=1,
        frameworks=["express", "nestjs"],
        sources=["req.query", "req.body", "req.params"],
        sinks=["eval", "child_process.exec", "innerHTML"],
        recommended_scanners=["semgrep", "codeql", "joern", "osv", "trivy", "secrets"],
    ),
    "typescript": LanguageProfile(
        name="typescript",
        phase=1,
        frameworks=["express", "nestjs"],
        sources=["req.query", "req.body", "req.params"],
        sinks=["eval", "child_process.exec", "innerHTML"],
        recommended_scanners=["semgrep", "codeql", "osv", "trivy", "secrets"],
    ),
    "php": LanguageProfile(
        name="php",
        phase=1,
        frameworks=["laravel", "symfony"],
        sources=["$_GET", "$_POST", "$_REQUEST"],
        sinks=["shell_exec", "unserialize", "mysqli_query"],
        recommended_scanners=["semgrep", "joern", "osv", "trivy", "secrets"],
    ),
    "go": LanguageProfile(name="go", phase=2, recommended_scanners=["semgrep", "codeql", "osv", "trivy"]),
    "cpp": LanguageProfile(name="cpp", phase=2, recommended_scanners=["codeql", "joern", "trivy"]),
    "csharp": LanguageProfile(name="csharp", phase=2, recommended_scanners=["semgrep", "codeql", "trivy"]),
    "ruby": LanguageProfile(name="ruby", phase=2, recommended_scanners=["semgrep", "codeql", "trivy"]),
    "rust": LanguageProfile(name="rust", phase=2, recommended_scanners=["osv", "trivy", "secrets"]),
}


def get_language_profile(language: str) -> LanguageProfile | None:
    return LANGUAGE_PROFILES.get(language.lower())
