export type Severity = "critical" | "high" | "medium" | "low";

export type EventKind = "auth" | "endpoint" | "network" | "web" | "dns";

export type Outcome = "success" | "failure" | "unknown";

export interface NormalizedEvent {
  id: string;
  line: number;
  ts: string;
  kind: EventKind;
  action: string;
  outcome: Outcome;
  srcIp?: string;
  dstIp?: string;
  srcPort?: number;
  dstPort?: number;
  user?: string;
  host?: string;
  process?: string;
  cmdline?: string;
  url?: string;
  method?: string;
  status?: number;
  userAgent?: string;
  query?: string;
  message: string;
  raw: string;
}

export interface ParseError {
  line: number;
  text: string;
}

export interface Alert {
  id: string;
  ruleId: string;
  title: string;
  summary: string;
  severity: Severity;
  mitre: string;
  mitreName: string;
  tactic: string;
  domain: string;
  entity: string;
  ts: string;
  keys: string[];
  evidenceIds: string[];
  evidenceCount: number;
}

export type CaseStatus = "new" | "investigating" | "contained" | "closed";

export interface CheckItem {
  id: string;
  label: string;
  done: boolean;
}

export interface CaseFile {
  id: string;
  title: string;
  severity: Severity;
  status: CaseStatus;
  ts: string;
  summary: string;
  hypothesis: string;
  alertIds: string[];
  eventIds: string[];
  checklist: CheckItem[];
  notes: string;
}

export interface CaseEdit {
  id: string;
  status: CaseStatus;
  notes: string;
  done: string[];
}

export interface Analysis {
  events: NormalizedEvent[];
  parseErrors: ParseError[];
  alerts: Alert[];
  cases: CaseFile[];
  lineCount: number;
}

export interface RuleInfo {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  mitre: string;
  mitreName: string;
  tactic: string;
  domain: string;
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};
