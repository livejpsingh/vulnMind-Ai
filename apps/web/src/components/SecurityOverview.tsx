import React from "react";

export interface DashboardMetrics {
  repositories: number;
  scansCompleted: number;
  criticalFindings: number;
  verifiedFindings: number;
}

export function SecurityOverview({ metrics }: { metrics: DashboardMetrics }) {
  const cards = [
    { label: "Repositories", value: metrics.repositories },
    { label: "Scans Completed", value: metrics.scansCompleted },
    { label: "Critical Findings", value: metrics.criticalFindings },
    { label: "Verified Findings", value: metrics.verifiedFindings },
  ];

  return (
    <section style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 16 }}>
      {cards.map((card) => (
        <div
          key={card.label}
          style={{
            border: "1px solid #e2e8f0",
            borderRadius: 10,
            padding: 16,
            background: "#ffffff",
          }}
        >
          <div style={{ fontSize: 12, color: "#64748b", textTransform: "uppercase" }}>{card.label}</div>
          <div style={{ fontSize: 28, fontWeight: 700, marginTop: 6 }}>{card.value}</div>
        </div>
      ))}
    </section>
  );
}
