import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import Evaluation from "./views/Evaluation";
import Guard from "./views/Guard";
import "./styles.css";

const TABS = { live: "Live sessions", model: "ML detector evaluation" } as const;
type Tab = keyof typeof TABS;
const tabFromHash = (): Tab => (location.hash === "#model" ? "model" : "live");

function App() {
  const [tab, setTab] = useState<Tab>(tabFromHash);
  useEffect(() => {
    const on = () => setTab(tabFromHash());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return (
    <>
      <header className="header">
        <div className="brand">
          <span className="brand-logo">
            <svg viewBox="0 0 32 32" width="24" height="24" aria-hidden>
              <path d="M16 3 5 7.5v7.3c0 6.8 4.6 12.2 11 13.7 6.4-1.5 11-6.9 11-13.7V7.5z" fill="#fff" />
              <path d="m11 16 3.5 3.5L21.5 12.5" stroke="#4f46e5" strokeWidth="3" fill="none" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </span>
          <div>
            <div className="brand-name">Agent Guard</div>
            <div className="brand-sub">ML spots prompt injections · rules stop the leak</div>
          </div>
        </div>
        <nav className="tabs" aria-label="Views">
          {(Object.keys(TABS) as Tab[]).map((t) => (
            <a key={t} href={`#${t}`} className={`tab ${tab === t ? "active" : ""}`} aria-current={tab === t ? "page" : undefined}>
              {TABS[t]}
            </a>
          ))}
        </nav>
        <div className="header-right">
          <span className="live-pill">● Live</span>
        </div>
      </header>
      <main>
        {tab === "live" ? <Guard /> : <Evaluation />}
      </main>
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
