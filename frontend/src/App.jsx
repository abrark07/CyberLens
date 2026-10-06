import { useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router-dom";
import { api } from "./api.js";
import { MetaContext } from "./ui.jsx";
import { refreshMeta, useMetaState } from "./meta.js";
import Overview from "./pages/Overview.jsx";
import Queues from "./pages/Queues.jsx";
import Entity from "./pages/Entity.jsx";
import Entities from "./pages/Entities.jsx";
import Finding from "./pages/Finding.jsx";
import Findings from "./pages/Findings.jsx";
import { CasePage, AssetPage, AnalystPage, ControlPage } from "./pages/Records.jsx";
import Signals from "./pages/Signals.jsx";
import Pipeline from "./pages/Pipeline.jsx";
import Validation from "./pages/Validation.jsx";
import Reviews from "./pages/Reviews.jsx";
import Sampling from "./pages/Sampling.jsx";

export default function App() {
  const meta = useMetaState();
  const [health, setHealth] = useState(null);
  useEffect(() => { refreshMeta(); api("/health").then(setHealth).catch(() => setHealth(null)); }, []);
  const ready = health?.results_ready;
  return (
    <MetaContext.Provider value={meta}>
      <div className="shell">
        <aside className="rail">
          <NavLink to="/" className="brand" end>
            <img src="/favicon.svg" width="30" height="30" alt="" />
            <div><b>CyberLens</b><span>SOC supervisory analytics</span></div>
          </NavLink>
          <nav className="nav" aria-label="Main">
            <NavLink to="/" end>Overview</NavLink>
            <NavLink to="/queues">Review queues</NavLink>
            <NavLink to="/sampling">Assurance sampling</NavLink>
            <NavLink to="/entities">Entities <span className="count">{meta?.entities?.length ?? ""}</span></NavLink>
            <NavLink to="/findings">All findings</NavLink>
            <div className="nav-group">Assurance</div>
            <NavLink to="/reviews">Examiner decisions</NavLink>
            <NavLink to="/validation">Validation</NavLink>
            <NavLink to="/signals">Method & signals</NavLink>
            <div className="nav-group">Operations</div>
            <NavLink to="/pipeline">Pipeline & data</NavLink>
          </nav>
          <div className="rail-foot">
            <span className="dot" style={{ background: ready ? "#2f6b4f" : "#b7791f" }} />
            {ready ? "Results loaded" : "No results yet"}<br />
            Runs offline. No data leaves this machine.
          </div>
        </aside>
        <main className="main">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/queues" element={<Queues />} />
            <Route path="/sampling" element={<Sampling />} />
            <Route path="/entities" element={<Entities />} />
            <Route path="/entities/:id" element={<Entity />} />
            <Route path="/findings" element={<Findings />} />
            <Route path="/findings/:id" element={<Finding />} />
            <Route path="/cases/:id" element={<CasePage />} />
            <Route path="/assets/:id" element={<AssetPage />} />
            <Route path="/analysts/:id" element={<AnalystPage />} />
            <Route path="/controls/:id" element={<ControlPage />} />
            <Route path="/signals" element={<Signals />} />
            <Route path="/validation" element={<Validation />} />
            <Route path="/reviews" element={<Reviews />} />
            <Route path="/pipeline" element={<Pipeline onResults={() => { refreshMeta(); api("/health").then(setHealth); }} />} />
            <Route path="*" element={<div className="empty">That page does not exist. <NavLink to="/">Go to the overview</NavLink>.</div>} />
          </Routes>
        </main>
      </div>
    </MetaContext.Provider>
  );
}
