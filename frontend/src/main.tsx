import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, type DemoInfo } from "./api";
import Evaluation from "./views/Evaluation";
import Guard from "./views/Guard";
import Guide from "./views/Guide";
import Install from "./views/Install";
import Playground from "./views/Playground";
import "./styles.css";

type Tab = "try" | "live" | "model" | "install" | "guide";

function tabs(demo: boolean): Partial<Record<Tab, string>> {
  return demo
    ? { try: "Try it", live: "Recorded attack", model: "Model evaluation", install: "Install", guide: "Guide" }
    : { live: "Live sessions", model: "ML detector evaluation", guide: "Guide" };
}

function tabFromHash(demo: boolean): Tab {
  const h = location.hash.slice(1) as Tab;
  return h in tabs(demo) ? h : demo ? "try" : "live";
}

function App() {
  const [demo, setDemo] = useState<DemoInfo | null>(null);
  const [ready, setReady] = useState(false);
  const isDemo = !!demo?.enabled;
  const [tab, setTab] = useState<Tab>("live");
  useEffect(() => {
    api.demo().then(setDemo).catch(() => setDemo(null)).finally(() => setReady(true));
  }, []);
  useEffect(() => {
    if (!ready) return;
    const on = () => setTab(tabFromHash(isDemo));
    on();
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, [ready, isDemo]);
  const TABS = tabs(isDemo);
  // Cursor spotlight: each panel glows where the pointer is (CSS reads --mx / --my).
  useEffect(() => {
    const on = (e: PointerEvent) => {
      const el = (e.target as Element | null)?.closest?.(".panel") as HTMLElement | null;
      if (!el) return;
      const r = el.getBoundingClientRect();
      el.style.setProperty("--mx", `${e.clientX - r.left}px`);
      el.style.setProperty("--my", `${e.clientY - r.top}px`);
    };
    window.addEventListener("pointermove", on, { passive: true });
    return () => window.removeEventListener("pointermove", on);
  }, []);
  return (
    <>
      <div className="backdrop" aria-hidden>
        <div className="aurora a1" />
        <div className="aurora a2" />
        <div className="aurora a3" />
        <div className="gridlines" />
        <div className="grain" />
      </div>
      <header className="header">
        <div className="brand">
          <span className="brand-logo">
            <svg viewBox="0 0 32 32" width="24" height="24" aria-hidden>
              <path d="M16 3 5 7.5v7.3c0 6.8 4.6 12.2 11 13.7 6.4-1.5 11-6.9 11-13.7V7.5z" fill="#fff" />
              <path d="m11 16 3.5 3.5L21.5 12.5" stroke="#4c1d95" strokeWidth="3" fill="none" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </span>
          <div>
            <div className="brand-name">Agent Guard</div>
            <div className="brand-sub">ML spots prompt injections · rules stop the leak</div>
          </div>
        </div>
        <nav className="tabs" aria-label="Views">
          {ready && (Object.keys(TABS) as Tab[]).map((t) => (
            <a key={t} href={`#${t}`} className={`tab ${tab === t ? "active" : ""}`} aria-current={tab === t ? "page" : undefined}>
              {TABS[t]}
            </a>
          ))}
        </nav>
        <div className="header-right">
          {isDemo && demo?.repo_url && (
            <a className="btn btn-ghost btn-small" href={demo.repo_url} target="_blank" rel="noreferrer">
              Code on GitHub ↗
            </a>
          )}
          <span className={`live-pill ${isDemo ? "demo-pill" : ""}`}>{isDemo ? "Public demo" : "● Live"}</span>
        </div>
      </header>
      <main>
        {!ready ? null : tab === "try" && demo ? (
          <Playground info={demo} />
        ) : tab === "guide" ? (
          <Guide />
        ) : tab === "install" ? (
          <Install repoUrl={demo?.repo_url} />
        ) : tab === "model" ? (
          <Evaluation />
        ) : (
          <Guard demo={isDemo} />
        )}
      </main>
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
