# Scanner Integration Guide

All scanners implement `scanners.base.ScannerAdapter`:
- `scanner_name() -> str`
- `async def scan(context: ScanContext) -> list[Finding]` (plus `ScannerExecutionRecord` metadata)

## Fail-Closed Policy
Never interpret a failed scanner execution (non-zero exit code, missing binary, timeout) as a clean security scan. Always record `success=False` and surface the execution record in `scan_artifacts`.
