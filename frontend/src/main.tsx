import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, type DemoInfo } from "./api";
import Evaluation from "./views/Evaluation";
import Guard from "./views/Guard";
import Guide from "./views/Guide";
import Install from "./views/Install";
import Playground from "./views/Playground";
// The theme's two faces, bundled with the app so the dashboard never calls a font CDN.
import "@fontsource/host-grotesk/latin-400.css";
import "@fontsource/host-grotesk/latin-500.css";
import "@fontsource/atkinson-hyperlegible-mono/latin-400.css";
import "@fontsource/atkinson-hyperlegible-mono/latin-500.css";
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
  // Each view gets its own tab title, so history and bookmarks say where they lead.
  useEffect(() => {
    if (ready) document.title = `${TABS[tab] ?? "Agent Guard"} – Agent Guard`;
  }, [ready, tab, TABS]);
  return (
    <>
      <header className="header">
        <div className="header-inner container">
        <a className="brand" href={isDemo ? "#try" : "#live"} aria-label="Agent Guard, home">
          <svg className="brand-logo" viewBox="0 0 32 32" width="22" height="22" aria-hidden>
            <path d="M16 3 5 7.5v7.3c0 6.8 4.6 12.2 11 13.7 6.4-1.5 11-6.9 11-13.7V7.5z" fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
            <path d="m11.5 16 3.2 3.2 6-6.4" stroke="currentColor" strokeWidth="2" fill="none" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span className="brand-name">Agent Guard</span>
          <span className="brand-sub">ML spots prompt injections, rules stop the leak</span>
        </a>
        <nav className="tabs" aria-label="Views">
          {ready && (Object.keys(TABS) as Tab[]).map((t) => (
            <a key={t} href={`#${t}`} className={`tab ${tab === t ? "active" : ""}`} aria-current={tab === t ? "page" : undefined}>
              {TABS[t]}
            </a>
          ))}
        </nav>
        <div className="header-right">
          {isDemo && demo?.repo_url && (
            <a className="btn btn-small" href={demo.repo_url} target="_blank" rel="noreferrer">
              Code on GitHub
            </a>
          )}
          <span className={`live-pill ${isDemo ? "demo-pill" : ""}`} role="status">{isDemo ? "Public demo" : "Live"}</span>
        </div>
        </div>
      </header>
      <main className="container">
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
