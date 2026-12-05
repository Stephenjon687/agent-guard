// Typed wrappers around the Agent Guard API.

export type Decision = "allowed" | "blocked" | "approval_required";
export type Level = "public" | "internal" | "private";

export interface Session {
  session_id: string;
  cwd: string;
  first_ts: number;
  last_ts: number;
  level: Level;
  counts: Record<Decision, number>;
  n_events: number;
}

export interface GuardEvent {
  id: number;
  session_id: string;
  ts: number;
  tool: string;
  kind: "read" | "write" | "egress" | "other";
  summary: string;
  paths: string[];
  hosts: string[];
  material: Level;
  decision: Decision;
  rule_id: string;
  reason: string;
  approval_id: string | null;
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
};
