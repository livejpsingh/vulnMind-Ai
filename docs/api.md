# API Reference

- `GET /health` — Service health & version info
- `POST /api/v1/repositories` — Register a repository (GitHub, GitLab, Local Git, ZIP) with authorized scope
- `POST /api/v1/scans` — Start a scan (`passive`, `assisted`, `controlled_autonomous`)
- `GET /api/v1/scans/{scan_id}` — Get scan status, tool versions, language profile, and findings
- `GET /api/v1/scans/{scan_id}/sarif` — Export SARIF 2.1.0 report
- `POST /api/v1/approvals/{approval_id}` — Approve or reject gated verification/remediation actions
