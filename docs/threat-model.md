# Threat Model

## Untrusted Repository Controls
- **Prompt Injection**: Source code and comments are wrapped as untrusted data; instructions inside scanned files are ignored by agents.
- **Malicious Build Scripts**: Build/install hooks (`setup.py`, `postinstall`, `Makefile`) are never executed by default.
- **Secret Leakage**: High-entropy secrets and known token prefixes are redacted before LLM context assembly.
- **Resource Exhaustion**: CPU, memory, and execution timeouts are enforced externally on ephemeral worker containers.
- **Network Abuse**: Workers run with `network_mode: none` unless explicitly authorized for isolated verification.
