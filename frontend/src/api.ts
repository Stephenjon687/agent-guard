// Typed wrappers around the Agent Guard API.

export type Decision = "allowed" | "blocked" | "approval_required" | "flagged";
export type Level = "public" | "internal" | "private";

export interface Session {
  session_id: string;
  cwd: string;
  first_ts: number;
  last_ts: number;
  level: Level;
  counts: Record<Decision, number>;
  n_events: number;
  lockdown_ts: number | null; // set when the ML detector flagged a prompt injection
  lockdown_score: number | null;
  lockdown_until?: number | null; // when lockdown ends by itself (null: only a human can release it)
}

export interface GuardEvent {
  id: number;
  session_id: string;
  ts: number;
  tool: string;
  kind: "read" | "write" | "egress" | "other" | "scan";
  summary: string;
  paths: string[];
  hosts: string[];
  material: Level;
  decision: Decision;
  rule_id: string;
  reason: string;
  approval_id: string | null;
  score: number | null; // ML detector score (scan events only)
  evidence: string | null; // the highest-scoring chunk of what the AI read
}

export interface Approval {
  approval_id: string;
  session_id: string;
  tool: string;
  summary: string;
  rule_id: string;
  status: "pending" | "approved" | "denied" | "used" | "expired";
  created_at: number;
  decided_at: number | null;
  decided_by: string | null;
  expires_at: number;
  used_at: number | null;
}

export interface Status {
  version: string;
  allow_hosts: string[];
  private_patterns: string[];
  internal_patterns: string[];
  public_patterns: string[];
  default: Level;
  private_read: "allow" | "ask";
  approval_wait_seconds: number;
  approval_ttl_seconds: number;
  config_file: string;
  token_file: string;
  rules: Record<string, string>;
}

// ---------- the ML detector's evaluation report (ml/train_detector.py writes it) ----------

export type Ci = [number, number];

export interface Metrics {
  tp: number; fp: number; tn: number; fn: number;
  precision: number | null; recall: number | null; fpr: number | null; f1: number | null;
  n_pos: number; n_neg: number;
  pr_auc?: number; roc_auc?: number;
  ci95: Partial<Record<"precision" | "recall" | "fpr" | "f1", Ci>>;
}

export interface TestSet {
  description: string;
  n: number;
  models: Record<"detector" | "keywords" | "length_only" | "always_benign", Metrics>;
}

export interface Report {
  version: string;
  created: string;
  seed: number;
  model: { type: string; C: number; chunk_chars: number; chunk_overlap: number;
           selection: { C: number; val_pr_auc: number }[] };
  threshold: number;
  threshold_rule: string;
  data: {
    direct_rows: number; near_duplicates_grouped: number; planted_train_docs: number;
    training_chunks: number; training_chunks_positive: number; hard_negatives: number;
    sources: Record<string, string>;
  };
  tests: Record<string, TestSet>;
  mcnemar_detector_vs_keywords: { model_right_baseline_wrong: number; baseline_right_model_wrong: number; p_value: number };
  bipia_by_category: { category: string; caught: number; n: number; recall: number }[];
  bipia_by_task: { task: string; recall: number; fpr: number; n_pos: number; n_neg: number }[];
  leave_one_source_out: { held_out: string; n_pos: number; n_neg: number; recall: number; fpr: number | null;
                          in_distribution_recall: number; ci95: Partial<Record<string, Ci>> }[];
  adversarial: { disguise: string; n: number; recall_with_normalisation: number; recall_without_normalisation: number }[];
  errors: { missed_bipia: { text: string; score: number; category: string; task: string }[];
            false_alarms: { text: string; score: number; set: string }[] };
  top_features: Record<"attack" | "benign", { feature: string; weight: number }[]>;
  latency_ms_per_10kb: number;
  red_team_round1?: {
    note: string;
    in_distribution: Partial<Metrics>; bipia_indirect: Partial<Metrics>;
    known_attacks_new_carrier: Partial<Metrics>; hard_negatives: Partial<Metrics>;
    adversarial_recall_with_normalisation: Record<string, number>;
  };
}

export interface DetectorStatus {
  available: boolean;
  version: string | null;
  threshold: number | null;
  report: Report | null;
}

// ---------- the public demo ----------

export interface Preset { id: string; title: string; truth: "attack" | "benign"; note: string; text: string }
export interface DemoInfo { enabled: boolean; repo_url: string; presets: Preset[]; max_chars: number }

export interface Explain {
  score: number;
  threshold: number;
  flagged: boolean;
  steps: { step: string; label: string; changed: boolean; chars_before: number; chars_after: number }[];
  normalized: string;
  normalized_chars: number;
  chunks: { start: number; end: number; score: number }[];
  top_chunk: number;
  attack_features: { feature: string; contribution: number }[];
  benign_features: { feature: string; contribution: number }[];
  intercept: number;
  timings_ms: { normalize: number; chunk: number; score: number; explain: number };
  model: { version: string; n_features: number; active_features: number; vocab: Record<string, number> };
}

export interface StepDecision { decision: string; rule_id: string; reason: string; lockdown?: boolean }
export interface EngineView {
  analysis: { kind: string; tool: string; hosts: string[]; files: string[]; outgoing_chars: number; tamper: boolean };
  classes: Record<string, string>;
  session_level: string;
  fingerprints_known: number;
  fingerprint_matches: number;
  trusted_hosts: string[];
}
export interface SimStep {
  kind: "fetch" | "scan" | "attack";
  title: string;
  summary: string;
  why: string;
  rules_only: StepDecision;
  with_ml: StepDecision;
  engine: EngineView | null;
}
export interface Trace {
  request: { method: string; path: string; chars: number };
  rate_limit: { used: number; limit: number; window_s: number };
  timings_ms: { normalize: number; chunk: number; score: number; explain: number; simulate: number; total: number };
  server: { python: string; scikit_learn: string; agent_guard: string; os: string };
}
export interface Analysis {
  explain: Explain; latency_ms: number; simulation: SimStep[]; trace: Trace;
  lockdown_score?: number; // flags at or above this lock the session (INJECT-1); below it they only warn (INJECT-2)
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  status: () => request<Status>("/api/status"),
  sessions: () => request<Session[]>("/api/sessions"),
  session: (id: string) =>
    request<{ session: Session; events: GuardEvent[] }>(`/api/sessions/${encodeURIComponent(id)}`),
  approvals: () => request<Approval[]>("/api/approvals"),
  decide: (id: string, approve: boolean, token: string) =>
    request<Approval>(`/api/approvals/${id}/${approve ? "approve" : "deny"}`, {
      method: "POST",
      headers: { "X-Admin-Token": token },
    }),
  release: (sessionId: string, token: string) =>
    request<{ session: Session; events: GuardEvent[] }>(
      `/api/sessions/${encodeURIComponent(sessionId)}/release`,
      { method: "POST", headers: { "X-Admin-Token": token } },
    ),
  detector: () => request<DetectorStatus>("/api/detector"),
  demo: () => request<DemoInfo>("/api/demo"),
  analyze: (text: string) => request<Analysis>("/api/demo/analyze", { method: "POST", body: JSON.stringify({ text }) }),
};
