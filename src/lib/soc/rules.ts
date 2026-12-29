import { eventKeys, intelFor, isPrivileged } from "./enrich.ts";
import type { NormalizedEvent, RuleInfo, Severity } from "./types.ts";

export interface Hit {
  title: string;
  summary: string;
  entity: string;
  ts: string;
  keys: string[];
  evidence: NormalizedEvent[];
  evidenceCount: number;
}

interface Rule extends RuleInfo {
  run: (events: NormalizedEvent[]) => Hit[];
}

const EVIDENCE_CAP = 24;

function ms(iso: string): number {
  return Date.parse(iso);
}

function densest(items: NormalizedEvent[], windowMs: number): NormalizedEvent[] {
  const sorted = [...items].sort((a, b) => ms(a.ts) - ms(b.ts));
  let best: NormalizedEvent[] = [];
  let j = 0;
  for (let i = 0; i < sorted.length; i++) {
    while (ms(sorted[i].ts) - ms(sorted[j].ts) > windowMs) j += 1;
    const size = i - j + 1;
    if (size > best.length) best = sorted.slice(j, i + 1);
  }
  return best;
}

function groupBy(events: NormalizedEvent[], keyFn: (e: NormalizedEvent) => string | undefined) {
  const map = new Map<string, NormalizedEvent[]>();
  for (const event of events) {
    const key = keyFn(event);
    if (!key) continue;
    const bucket = map.get(key);
    if (bucket) bucket.push(event);
    else map.set(key, [event]);
  }
  return map;
}

function uniq(values: Array<string | undefined>): string[] {
  const set = new Set<string>();
  for (const value of values) if (value) set.add(value);
  return [...set];
}

function pack(evidence: NormalizedEvent[], extraKeys: string[] = []): Pick<Hit, "keys" | "evidence" | "evidenceCount" | "ts"> {
  const sorted = [...evidence].sort((a, b) => a.ts.localeCompare(b.ts));
  const keys = new Set<string>(extraKeys);
  for (const event of sorted) {
    for (const key of eventKeys(event)) keys.add(key);
  }
  return {
    ts: sorted[0]?.ts ?? new Date(0).toISOString(),
    keys: [...keys],
    evidence: sorted.slice(0, EVIDENCE_CAP),
    evidenceCount: sorted.length,
  };
}

function minutes(spanMs: number): number {
  return Math.max(1, Math.round(spanMs / 60000));
}

const SCANNER = /nikto|sqlmap|nuclei|masscan|dirbuster|gobuster|acunetix|nmap|zgrab|wpscan/i;
const TRAVERSAL = /\.\.|%2e%2e|%2fetc%2fpasswd|\/etc\/passwd|\/etc\/shadow/i;
const ENCODED = /-enc\b|encodedcommand|frombase64string|iex\s*\(|downloadstring/i;
const SHADOW = /vssadmin(\.exe)?\s+delete\s+shadows|shadowcopy\s+delete|recoveryenabled\s+no/i;
const LOCKED = /\.(locked|encrypted|crypt|ryk)$/i;

function parentZone(query: string): string {
  const labels = query.toLowerCase().split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  return labels.slice(-3).join(".");
}

function entropy(value: string): number {
  if (!value) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function beacon(events: NormalizedEvent[]): { mean: number; cv: number } | null {
  if (events.length < 6) return null;
  const times = events.map((e) => ms(e.ts)).sort((a, b) => a - b);
  const gaps: number[] = [];
  for (let i = 1; i < times.length; i++) gaps.push((times[i] - times[i - 1]) / 1000);
  const mean = gaps.reduce((sum, gap) => sum + gap, 0) / gaps.length;
  if (mean < 20 || mean > 180) return null;
  const variance = gaps.reduce((sum, gap) => sum + (gap - mean) ** 2, 0) / gaps.length;
  const cv = Math.sqrt(variance) / mean;
  if (cv >= 0.15) return null;
  return { mean, cv };
}

export const RULES: Rule[] = [
  {
    id: "AUTH-001",
    title: "SSH brute force",
    description:
      "Eight or more failed SSH passwords from one address inside ten minutes.",
    severity: "high",
    mitre: "T1110.001",
    mitreName: "Password guessing",
    tactic: "Credential Access",
    domain: "Authentication",
    run: (events) => {
      const fails = events.filter((e) => e.action === "ssh.login.failed" && e.srcIp);
      const hits: Hit[] = [];
      for (const [ip, group] of groupBy(fails, (e) => e.srcIp)) {
        const window = densest(group, 10 * 60 * 1000);
        if (window.length < 8) continue;
        const span = ms(window[window.length - 1].ts) - ms(window[0].ts);
        const users = uniq(window.map((e) => e.user));
        hits.push({
          title: `SSH brute force from ${ip}`,
          summary: `${window.length} failed SSH passwords (${users.length} account${users.length === 1 ? "" : "s"}) from ${ip} inside ${minutes(span)} min.`,
          entity: ip,
          ...pack(window),
        });
      }
      return hits;
    },
  },
  {
    id: "AUTH-002",
    title: "Password spray",
    description:
      "One address fails against six or more different accounts inside ten minutes.",
    severity: "high",
    mitre: "T1110.003",
    mitreName: "Password spraying",
    tactic: "Credential Access",
    domain: "Authentication",
    run: (events) => {
      const fails = events.filter((e) => e.action === "ssh.login.failed" && e.srcIp);
      const hits: Hit[] = [];
      for (const [ip, group] of groupBy(fails, (e) => e.srcIp)) {
        const window = densest(group, 10 * 60 * 1000);
        const users = uniq(window.map((e) => e.user));
        if (users.length < 6) continue;
        hits.push({
          title: `Password spray from ${ip}`,
          summary: `${ip} failed login against ${users.length} accounts (${users.slice(0, 6).join(", ")}${users.length > 6 ? "…" : ""}) inside ten minutes.`,
          entity: ip,
          ...pack(window),
        });
      }
      return hits;
    },
  },
  {
    id: "AUTH-003",
    title: "Success after failures",
    description:
      "A successful SSH login from an address with at least five failures in the previous fifteen minutes.",
    severity: "critical",
    mitre: "T1078",
    mitreName: "Valid accounts",
    tactic: "Defense Evasion",
    domain: "Authentication",
    run: (events) => {
      const hits: Hit[] = [];
      const fails = events.filter((e) => e.action === "ssh.login.failed");
      for (const success of events.filter((e) => e.action === "ssh.login.success" && e.srcIp)) {
        const prior = fails.filter(
          (e) =>
            e.srcIp === success.srcIp &&
            ms(success.ts) - ms(e.ts) <= 15 * 60 * 1000 &&
            ms(success.ts) >= ms(e.ts),
        );
        if (prior.length < 5) continue;
        const evidence = [...prior, success];
        hits.push({
          title: `Login succeeded after failures (${success.user})`,
          summary: `${success.user} authenticated from ${success.srcIp} after ${prior.length} failed passwords from that address.`,
          entity: success.user ?? success.srcIp ?? "unknown",
          ...pack(evidence),
        });
      }
      return hits;
    },
  },
  {
    id: "AUTH-004",
    title: "Off-hours privileged login",
    description:
      "A privileged account authenticates between 00:00 and 05:00 UTC.",
    severity: "medium",
    mitre: "T1078.003",
    mitreName: "Local accounts",
    tactic: "Defense Evasion",
    domain: "Authentication",
    run: (events) => {
      const hits: Hit[] = [];
      for (const success of events.filter((e) => e.action === "ssh.login.success")) {
        if (!isPrivileged(success.user)) continue;
        const hour = new Date(success.ts).getUTCHours();
        if (hour >= 5) continue;
        hits.push({
          title: `Off-hours login for ${success.user}`,
          summary: `Privileged account ${success.user} authenticated from ${success.srcIp ?? "an unknown address"} at ${success.ts.slice(11, 16)} UTC.`,
          entity: success.user ?? "privileged",
          ...pack([success]),
        });
      }
      return hits;
    },
  },
  {
    id: "AUTH-005",
    title: "Known-bad address authenticated",
    description: "A successful login comes from an address on the lab intel list.",
    severity: "critical",
    mitre: "T1078",
    mitreName: "Valid accounts",
    tactic: "Initial Access",
    domain: "Authentication",
    run: (events) => {
      const hits: Hit[] = [];
      for (const success of events.filter((e) => e.action === "ssh.login.success")) {
        const intel = intelFor(success.srcIp);
        if (!intel) continue;
        hits.push({
          title: `Auth from intel address ${success.srcIp}`,
          summary: `${success.user} signed in from ${success.srcIp}, listed as ${intel.label}.`,
          entity: success.srcIp ?? success.user ?? "unknown",
          ...pack([success]),
        });
      }
      return hits;
    },
  },
  {
    id: "END-001",
    title: "Encoded PowerShell",
    description: "A PowerShell process starts with an encoded command or a download cradle.",
    severity: "high",
    mitre: "T1059.001",
    mitreName: "PowerShell",
    tactic: "Execution",
    domain: "Endpoint",
    run: (events) => {
      const hits: Hit[] = [];
      for (const event of events.filter((e) => e.action === "process.start")) {
        const blob = `${event.process ?? ""} ${event.cmdline ?? ""}`;
        if (!/powershell/i.test(blob) || !ENCODED.test(blob)) continue;
        hits.push({
          title: `Encoded PowerShell on ${event.host ?? "a host"}`,
          summary: `${event.user ?? "A user"} started PowerShell with a hidden or encoded command on ${event.host ?? "an unnamed host"}.`,
          entity: event.host ?? event.user ?? "endpoint",
          ...pack([event]),
        });
      }
      return hits;
    },
  },
  {
    id: "END-002",
    title: "Shadow copy deletion",
    description: "vssadmin, wmic, or bcdedit is used to remove recovery points.",
    severity: "critical",
    mitre: "T1490",
    mitreName: "Inhibit system recovery",
    tactic: "Impact",
    domain: "Endpoint",
    run: (events) => {
      const hits: Hit[] = [];
      for (const event of events.filter((e) => e.action === "process.start")) {
        const blob = `${event.process ?? ""} ${event.cmdline ?? ""}`;
        if (!SHADOW.test(blob)) continue;
        hits.push({
          title: `Shadow copies deleted on ${event.host ?? "a host"}`,
          summary: `${event.user ?? "A user"} ran a command that deletes volume shadow copies on ${event.host ?? "an unnamed host"}.`,
          entity: event.host ?? "endpoint",
          ...pack([event]),
        });
      }
      return hits;
    },
  },
  {
    id: "END-003",
    title: "Mass encrypted filenames",
    description:
      "Twelve or more encryption-style filenames appear on one host inside five minutes.",
    severity: "critical",
    mitre: "T1486",
    mitreName: "Data encrypted for impact",
    tactic: "Impact",
    domain: "Endpoint",
    run: (events) => {
      const files = events.filter(
        (e) => e.action === "file.rename" || (e.cmdline ? LOCKED.test(e.cmdline) : false),
      );
      const hits: Hit[] = [];
      for (const [host, group] of groupBy(files, (e) => e.host ?? "unknown")) {
        const window = densest(group, 5 * 60 * 1000);
        if (window.length < 12) continue;
        hits.push({
          title: `Encryption-style files on ${host}`,
          summary: `${window.length} files with ransomware-style extensions were written on ${host} inside five minutes.`,
          entity: host,
          ...pack(window),
        });
      }
      return hits;
    },
  },
  {
    id: "NET-001",
    title: "Port scan",
    description: "One source touches twelve or more ports on a host inside five minutes.",
    severity: "medium",
    mitre: "T1046",
    mitreName: "Network service discovery",
    tactic: "Discovery",
    domain: "Network",
    run: (events) => {
      const conns = events.filter((e) => e.kind === "network" && e.srcIp && e.dstPort);
      const hits: Hit[] = [];
      for (const [ip, group] of groupBy(conns, (e) => e.srcIp)) {
        const window = densest(group, 5 * 60 * 1000);
        const ports = uniq(window.map((e) => (e.dstPort ? String(e.dstPort) : undefined)));
        if (ports.length < 12) continue;
        const targets = uniq(window.map((e) => e.dstIp));
        hits.push({
          title: `Port scan from ${ip}`,
          summary: `${ip} connected to ${ports.length} ports across ${targets.length} host${targets.length === 1 ? "" : "s"} inside five minutes.`,
          entity: ip,
          ...pack(window),
        });
      }
      return hits;
    },
  },
  {
    id: "NET-002",
    title: "Regular beacon",
    description:
      "Six or more connections to the same destination, 20–180 seconds apart, with very low jitter.",
    severity: "high",
    mitre: "T1071",
    mitreName: "Application layer protocol",
    tactic: "Command and Control",
    domain: "Network",
    run: (events) => {
      const conns = events.filter((e) => e.kind === "network" && e.srcIp && e.dstIp && e.dstPort);
      const hits: Hit[] = [];
      for (const [pair, group] of groupBy(conns, (e) => `${e.srcIp}|${e.dstIp}|${e.dstPort}`)) {
        const stats = beacon(group);
        if (!stats) continue;
        const [src, dst, port] = pair.split("|");
        hits.push({
          title: `Beacon ${src} → ${dst}`,
          summary: `${group.length} connections from ${src} to ${dst}:${port} about every ${Math.round(stats.mean)}s (jitter ${Math.round(stats.cv * 100)}%).`,
          entity: src,
          ...pack(group),
        });
      }
      return hits;
    },
  },
  {
    id: "WEB-001",
    title: "Path traversal",
    description: "A request URL contains a directory traversal or a sensitive file path.",
    severity: "high",
    mitre: "T1190",
    mitreName: "Exploit public-facing application",
    tactic: "Initial Access",
    domain: "Web",
    run: (events) => {
      const hits: Hit[] = [];
      const grouped = groupBy(
        events.filter((e) => e.kind === "web" && e.url && TRAVERSAL.test(e.url)),
        (e) => e.srcIp ?? "unknown",
      );
      for (const [ip, group] of grouped) {
        hits.push({
          title: `Path traversal from ${ip}`,
          summary: `${group.length} request${group.length === 1 ? "" : "s"} from ${ip} tried to walk the filesystem (${group[0].url}).`,
          entity: ip,
          ...pack(group),
        });
      }
      return hits;
    },
  },
  {
    id: "WEB-002",
    title: "Web scanner",
    description:
      "The user agent matches a known scanner, or one address causes twelve or more 404s.",
    severity: "medium",
    mitre: "T1595",
    mitreName: "Active scanning",
    tactic: "Reconnaissance",
    domain: "Web",
    run: (events) => {
      const web = events.filter((e) => e.kind === "web" && e.srcIp);
      const hits: Hit[] = [];
      for (const [ip, group] of groupBy(web, (e) => e.srcIp)) {
        const scanner = group.filter((e) => e.userAgent && SCANNER.test(e.userAgent));
        const missing = group.filter((e) => e.status === 404);
        if (scanner.length === 0 && missing.length < 12) continue;
        const evidence = scanner.length > 0 ? scanner : missing;
        const why =
          scanner.length > 0
            ? `user agent “${scanner[0].userAgent}”`
            : `${missing.length} responses were 404`;
        hits.push({
          title: `Scanner activity from ${ip}`,
          summary: `${ip} probed ${group[0].host ?? "the site"}: ${why}.`,
          entity: ip,
          ...pack(evidence),
        });
      }
      return hits;
    },
  },
  {
    id: "WEB-003",
    title: "Script upload",
    description: "A successful POST writes a script under an upload or image path.",
    severity: "high",
    mitre: "T1505.003",
    mitreName: "Web shell",
    tactic: "Persistence",
    domain: "Web",
    run: (events) => {
      const hits: Hit[] = [];
      const grouped = groupBy(
        events.filter((e) => {
          if (e.kind !== "web" || e.method !== "POST" || !e.url || !e.status) return false;
          if (e.status < 200 || e.status >= 300) return false;
          return /\.(php|jsp|aspx|asp)(\?|$)/i.test(e.url) && /upload|images|tmp|shell/i.test(e.url);
        }),
        (e) => e.srcIp ?? "unknown",
      );
      for (const [ip, group] of grouped) {
        hits.push({
          title: `Script upload from ${ip}`,
          summary: `${ip} posted a script into an upload path (${group[0].url}) and the server returned ${group[0].status}.`,
          entity: ip,
          ...pack(group),
        });
      }
      return hits;
    },
  },
  {
    id: "DNS-001",
    title: "DNS tunnel pattern",
    description:
      "Eight or more unusually long or high-entropy queries from one host to the same zone.",
    severity: "medium",
    mitre: "T1071.004",
    mitreName: "DNS",
    tactic: "Command and Control",
    domain: "DNS",
    run: (events) => {
      const odd = events.filter((e) => {
        if (e.kind !== "dns" || !e.query) return false;
        const label = e.query.split(".")[0] ?? "";
        return label.length >= 30 || entropy(label) >= 3.5;
      });
      const hits: Hit[] = [];
      for (const [key, group] of groupBy(odd, (e) => `${e.srcIp}|${parentZone(e.query ?? "")}`)) {
        if (group.length < 8) continue;
        const [src, zone] = key.split("|");
        hits.push({
          title: `Odd DNS to ${zone}`,
          summary: `${src} issued ${group.length} long or high-entropy queries under ${zone}.`,
          entity: src,
          ...pack(group, [`domain:${zone}`]),
        });
      }
      return hits;
    },
  },
];

export const RULE_INFO: RuleInfo[] = RULES.map(({ run: _run, ...info }) => info);

export function severityRank(severity: Severity): number {
  if (severity === "critical") return 4;
  if (severity === "high") return 3;
  if (severity === "medium") return 2;
  return 1;
}
