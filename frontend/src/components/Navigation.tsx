import { NavLink } from "react-router-dom";

const linkStyle = ({ isActive }: { isActive: boolean }) => ({
  padding: "0.35rem 0.75rem",
  borderRadius: 8,
  border: `1px solid ${isActive ? "var(--accent)" : "var(--border)"}`,
  background: isActive ? "rgba(79,140,255,0.15)" : "transparent",
});

export default function Navigation() {
  return (
    <nav style={{ display: "flex", gap: "0.5rem", marginBottom: "1rem", flexWrap: "wrap" }}>
      <NavLink to="/" style={linkStyle}>
        Dashboard
      </NavLink>
      <NavLink to="/incidents" style={linkStyle}>
        Incidents
      </NavLink>
      <NavLink to="/blocked" style={linkStyle}>
        Blocked IPs
      </NavLink>
      <NavLink to="/analytics" style={linkStyle}>
        Analytics
      </NavLink>
    </nav>
  );
}
