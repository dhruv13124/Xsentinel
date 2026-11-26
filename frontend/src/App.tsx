import { Route, Routes } from "react-router-dom";
import Header from "./components/Header";
import Navigation from "./components/Navigation";
import Analytics from "./pages/Analytics";
import BlockedIPs from "./pages/BlockedIPs";
import Dashboard from "./pages/Dashboard";
import Incidents from "./pages/Incidents";

export default function App() {
  return (
    <div className="layout">
      <Header />
      <Navigation />
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/incidents" element={<Incidents />} />
        <Route path="/blocked" element={<BlockedIPs />} />
        <Route path="/analytics" element={<Analytics />} />
      </Routes>
    </div>
  );
}
