import React from "react";
import { SecurityOverview } from "../components/SecurityOverview";
import { FindingsTable, FindingRow } from "../components/FindingsTable";

const SAMPLE_FINDINGS: FindingRow[] = [
  {
    id: "demo-1",
    title: "Potential SQL Injection via formatted query string",
    severity: "high",
    confidence: "high",
    risk_score: 8.25,
    file_path: "app/routes.py",
    start_line: 14,
    status: "verified",
    scanner: "semgrep",
  },
];

const RECENT_SCANS = [
  { repo: "backend-api", status: "Completed", findings: 4 },
  { repo: "payment-service", status: "Review needed", findings: 2 },
  { repo: "auth-service", status: "Completed", findings: 1 },
];

export default function DashboardPage() {
  return (
    <main style={{ maxWidth: 1120, margin: "0 auto", padding: 32, fontFamily: "system-ui, sans-serif" }}>
      <header style={{ marginBottom: 24 }}>
        <h1 style={{ margin: 0, fontSize: 28 }}>VulnMind AI — Security Operations Dashboard</h1>
        <p style={{ color: "#475569", marginTop: 6 }}>
          Evidence-first AI-SAST, SCA, taint analysis, and autonomous code auditing.
        </p>
      </header>
      <SecurityOverview
        metrics={{
          repositories: 3,
          scansCompleted: 12,
          criticalFindings: 2,
          verifiedFindings: 7,
        }}
      />
      <section style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginTop: 24 }}>
        <div style={{ border: "1px solid #e2e8f0", borderRadius: 10, padding: 16 }}>
          <h2 style={{ marginTop: 0, fontSize: 16 }}>Recent Scan Activity</h2>
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {RECENT_SCANS.map((s) => (
              <li key={s.repo} style={{ marginBottom: 6 }}>
                <strong>{s.repo}</strong> — {s.status} ({s.findings} findings)
              </li>
            ))}
          </ul>
        </div>
        <div style={{ border: "1px solid #e2e8f0", borderRadius: 10, padding: 16 }}>
          <h2 style={{ marginTop: 0, fontSize: 16 }}>Agent & Remediation Review</h2>
          <p style={{ margin: 0, color: "#475569" }}>
            Independent Verification active. Proposed patches require explicit human approval before merge.
          </p>
        </div>
      </section>
      <FindingsTable findings={SAMPLE_FINDINGS} />
    </main>
  );
}
