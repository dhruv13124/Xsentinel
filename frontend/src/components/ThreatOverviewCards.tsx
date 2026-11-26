interface Props {
  total: number;
  malicious: number;
  misclassified: number;
  avgRisk: number;
}

export default function ThreatOverviewCards({ total, malicious, misclassified, avgRisk }: Props) {
  const cards = [
    { label: "Flows observed", value: total },
    { label: "Malicious (pred.)", value: malicious },
    { label: "Misclassified", value: misclassified },
    { label: "Avg risk score", value: avgRisk.toFixed(1) },
  ];
  return (
    <div className="grid grid-2">
      {cards.map((c) => (
        <div key={c.label} className="card">
          <div style={{ color: "var(--muted)", fontSize: "0.85rem" }}>{c.label}</div>
          <div style={{ fontSize: "1.6rem", fontWeight: 600 }}>{c.value}</div>
        </div>
      ))}
    </div>
  );
}
