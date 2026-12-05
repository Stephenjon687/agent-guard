import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import Guard from "./views/Guard";
import "./styles.css";

function App() {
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
            <div className="brand-sub">Checks every Claude Code tool call before it runs</div>
          </div>
        </div>
        <div className="header-right">
          <span className="live-pill">● Live</span>
        </div>
      </header>
      <main>
        <Guard />
      </main>
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
