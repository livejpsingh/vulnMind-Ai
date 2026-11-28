# Autonomous Security Agents

VulnMind AI coordinates 8 specialized agents under a stateful workflow controller:
1. **Reconnaissance Agent**: Maps languages, frameworks, API routes, auth middleware, and build manifests.
2. **Language Intelligence Agent**: Selects parsers/scanners and maps framework-specific sources and sinks.
3. **Code Audit Agent**: Reviews scanner findings and searches for dangerous patterns and variants.
4. **Taint Analysis Agent**: Traces untrusted input sources to sensitive sinks and checks sanitization.
5. **Dependency Intelligence Agent**: Inventories packages, matches CVEs/OSVs, and checks reachability.
6. **Attack Path Agent**: Correlates multi-weakness chains into hypotheses (never auto-confirmed exploits).
7. **Verification Agent**: Independently re-checks evidence and rejects unsupported AI findings.
8. **Remediation Agent**: Proposes minimal patches, runs regression tests, and re-runs original detection rules.
