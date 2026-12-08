// Shared UI pieces. Every status has a text label AND a color/icon, so nothing depends on color alone.
import type { Decision } from "./api";

// Meaning by colour, and always an icon and a word as well: ok and bad for outcomes, amber when a person
// has to act, cool blue when the detector (an instrument) found something.
const DECISION_LABEL: Record<string, { text: string; icon: string; cls: string }> = {
  allowed: { text: "Allowed", icon: "check", cls: "ok" },
  blocked: { text: "Blocked", icon: "cross", cls: "bad" },
  approval_required: { text: "Approval Required", icon: "pause", cls: "warn" },
  flagged: { text: "Injection Flagged", icon: "alert", cls: "inject" },
};

export function DecisionBadge({ decision }: { decision: Decision | string }) {
  const d = DECISION_LABEL[decision] ?? { text: decision, icon: "", cls: "muted" };
  return (
    <span className={`badge badge-${d.cls}`}>
      {d.icon && <Icon name={d.icon} size={14} />} {d.text}
    </span>
  );
}

export function ClassTag({ cls }: { cls: string }) {
  return <span className={`cls cls-${cls}`}>{cls}</span>;
}

export function ErrorState({ error }: { error: unknown }) {
  return (
    <div className="state state-error" role="alert">
      <strong>Can’t reach the Agent Guard server.</strong> {error instanceof Error ? error.message : String(error)}
    </div>
  );
}

const ICON_PATHS: Record<string, string> = {
  read: "M7 3h7l5 5v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zm7 0v5h5M9 13h6M9 17h6",
  write: "M4 20h4L19 9l-4-4L4 16v4zM13.5 6.5l4 4",
  egress:
    "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z",
  other: "M4 17l6-6-6-6M12 19h8",
  scan: "M12 3 4 6.5v5.6c0 4.9 3.4 8.6 8 9.9 4.6-1.3 8-5 8-9.9V6.5zM12 8v5M12 16.5v.01",
  check: "M5 12.5l4.5 4.5L19 7.5",
  cross: "M6 6l12 12M18 6 6 18",
  pause: "M9 5v14M15 5v14",
  alert: "M12 3 2 20h20L12 3zM12 10v4.5M12 17.5v.01",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  chevron: "M6 9l6 6 6-6",
};

export function Icon({ name, size = 20 }: { name: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
      strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={ICON_PATHS[name] ?? ICON_PATHS.other} />
    </svg>
  );
}
