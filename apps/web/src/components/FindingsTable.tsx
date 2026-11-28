import React from "react";

export interface FindingRow {
  id: string;
  title: string;
  severity: string;
  confidence: string;
  risk_score: number;
  file_path: string;
  start_line: number;
  status: string;
  scanner: string;
}

export function FindingsTable({ findings }: { findings: FindingRow[] }) {
  return (
    <table style={{ width: "100%", borderCollapse: "collapse", marginTop: 24 }}>
      <thead>
        <tr style={{ textAlign: "left", borderBottom: "2px solid #e2e8f0" }}>
          <th style={{ padding: 10 }}>Severity</th>
          <th style={{ padding: 10 }}>Confidence</th>
          <th style={{ padding: 10 }}>Risk</th>
          <th style={{ padding: 10 }}>Finding</th>
          <th style={{ padding: 10 }}>Location</th>
          <th style={{ padding: 10 }}>Scanner</th>
          <th style={{ padding: 10 }}>Status</th>
        </tr>
      </thead>
      <tbody>
        {findings.map((f) => (
          <tr key={f.id} style={{ borderBottom: "1px solid #f1f5f9" }}>
            <td style={{ padding: 10, fontWeight: 600 }}>{f.severity.toUpperCase()}</td>
            <td style={{ padding: 10 }}>{f.confidence}</td>
            <td style={{ padding: 10 }}>{f.risk_score.toFixed(1)}</td>
            <td style={{ padding: 10 }}>{f.title}</td>
            <td style={{ padding: 10, fontFamily: "monospace" }}>
              {f.file_path}:{f.start_line}
            </td>
            <td style={{ padding: 10 }}>{f.scanner}</td>
            <td style={{ padding: 10 }}>{f.status}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
