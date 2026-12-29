import { assetByHost, assetByIp, directoryUser, eventKeys, intelFor } from "./enrich.ts";
import { shortHash } from "./hash.ts";
import { severityRank } from "./rules.ts";
import type { Alert, CaseEdit, CaseFile, CaseStatus, NormalizedEvent } from "./types.ts";

const PLAYBOOK: Record<string, string[]> = {
  "AUTH-001": [
    "Block the source address at the edge",
    "Reset any real account that was targeted",
  ],
  "AUTH-002": [
    "Reset every account named in the spray",
    "Tighten lockout on the exposed service",
  ],
  "AUTH-003": [
    "Disable the account that succeeded until the owner confirms it",
    "Revoke that account’s active sessions",
  ],
  "AUTH-004": [
    "Confirm the privileged login with the owner out of band",
    "Review what the account did in the following hour",
  ],
  "AUTH-005": [
    "Block the intel-listed address",
    "Reset the credential even if the time looks familiar",
  ],
  "END-001": [
    "Isolate the host that ran encoded PowerShell",
    "Save the full command line before reimaging",
  ],
  "END-002": [
    "Isolate the host. Shadow-copy deletion often comes before ransomware",
    "Confirm backups are offline and restorable",
  ],
  "END-003": [
    "Isolate the host and stop the writing process",
    "Recover from a known-good backup",
  ],
  "NET-001": [
    "Block the scanner if it is outside the lab",
    "Check whether the ports it found should be open",
  ],
  "NET-002": [
    "Block the beacon destination",
    "Look for persistence that would restart the callback",
  ],
  "WEB-001": [
    "Disable the parameter that accepted traversal",
    "Look in the web root for unexpected files",
  ],
  "WEB-002": [
    "Rate-limit or block the scanner",
    "Read which requests returned something other than a miss",
  ],
  "WEB-003": [
    "Remove the uploaded script and close the upload path",
    "Rotate secrets that lived on that server",
  ],
  "DNS-001": [
    "Block the parent zone at the resolver",
    "Find the process that issued the queries",
  ],
};

const WINDOW_MS = 6 * 60 * 60 * 1000;

function shareKey(a: Alert, b: Alert): boolean {
  const keys = new Set(a.keys);
  return b.keys.some((key) => keys.has(key));
}

function hypothesis(alerts: Alert[]): string {
  const ids = new Set(alerts.map((a) => a.ruleId));
  const parts: string[] = [];
  if (ids.has("AUTH-001") || ids.has("AUTH-002")) {
    parts.push("Authentication failures clustered from one source, which fits password guessing or spraying.");
  }
  if (ids.has("AUTH-003") || ids.has("AUTH-005")) {
    parts.push("A login then succeeded, so treat that password as compromised.");
  }
  if (ids.has("AUTH-004")) {
    parts.push("A privileged account authenticated in the overnight window.");
  }
  if (ids.has("END-001")) {
    parts.push("A host ran encoded PowerShell, a common way to hide a payload.");
  }
  if (ids.has("END-002") || ids.has("END-003")) {
    parts.push("Shadow-copy deletion or a burst of encrypted filenames suggests an impact stage, not just recon.");
  }
  if (ids.has("NET-002")) {
    parts.push("Outbound connections left on a steady timer, which fits a beacon more than browsing.");
  }
  if (ids.has("DNS-001")) {
    parts.push("DNS queries carried unusually long labels, a pattern used to hide data in names.");
  }
  if (ids.has("WEB-001") || ids.has("WEB-002") || ids.has("WEB-003")) {
    parts.push("The site saw scanner traffic, path traversal, or a script upload.");
  }
  if (ids.has("NET-001")) {
    parts.push("One source touched many ports in a short window.");
  }
  if (parts.length === 0) {
    return "The alerts in this case do not form a longer story yet. Read the evidence before escalating.";
  }
  return parts.join(" ");
}

function lead(alerts: Alert[]): string {
  const ids = new Set(alerts.map((a) => a.ruleId));
  if (ids.has("END-002") || ids.has("END-003")) {
    return "Treat this as a probable intrusion with destructive follow-on. Isolate first, then preserve logs, then reset every credential on the timeline.";
  }
  if (ids.has("WEB-003") || ids.has("AUTH-003") || ids.has("AUTH-005")) {
    return "Something succeeded. Contain the account or server, then hunt for what it did next.";
  }
  if (ids.has("NET-002") || ids.has("DNS-001")) {
    return "This looks like command-and-control. Block the channel and inspect the host that started it.";
  }
  return "Triage the evidence, confirm it is not a lab exercise you already expected, and work the checklist.";
}

export function correlate(
  events: NormalizedEvent[],
  alerts: Alert[],
  edits: CaseEdit[],
): CaseFile[] {
  const parent = alerts.map((_, i) => i);
  const find = (i: number): number => {
    let p = i;
    while (parent[p] !== p) p = parent[p];
    return p;
  };
  const union = (i: number, j: number) => {
    const a = find(i);
    const b = find(j);
    if (a !== b) parent[b] = a;
  };

  for (let i = 0; i < alerts.length; i++) {
    for (let j = i + 1; j < alerts.length; j++) {
      const delta = Math.abs(Date.parse(alerts[i].ts) - Date.parse(alerts[j].ts));
      if (delta <= WINDOW_MS && shareKey(alerts[i], alerts[j])) union(i, j);
    }
  }

  const groups = new Map<number, Alert[]>();
  alerts.forEach((alert, index) => {
    const root = find(index);
    const bucket = groups.get(root);
    if (bucket) bucket.push(alert);
    else groups.set(root, [alert]);
  });

  const byId = new Map(events.map((event) => [event.id, event]));
  const editById = new Map(edits.map((edit) => [edit.id, edit]));

  const cases: CaseFile[] = [];
  for (const group of groups.values()) {
    const ranked = [...group].sort(
      (a, b) => severityRank(b.severity) - severityRank(a.severity) || b.evidenceCount - a.evidenceCount,
    );
    const top = ranked[0];
    const keys = new Set<string>();
    const alertIds: string[] = [];
    for (const alert of group) {
      alertIds.push(alert.id);
      for (const key of alert.keys) keys.add(key);
    }
    const id = `CASE-${shortHash([...keys].sort().join("|")).slice(0, 6).toUpperCase()}`;
    const eventIds: string[] = [];
    const seen = new Set<string>();
    for (const event of events) {
      if (seen.has(event.id)) continue;
      const linked = eventKeys(event).some((key) => keys.has(key));
      if (!linked) continue;
      seen.add(event.id);
      eventIds.push(event.id);
    }
    eventIds.sort((a, b) => (byId.get(a)?.ts ?? "").localeCompare(byId.get(b)?.ts ?? ""));

    const labels: string[] = [];
    const seenLabel = new Set<string>();
    for (const alert of ranked) {
      for (const label of PLAYBOOK[alert.ruleId] ?? []) {
        if (seenLabel.has(label)) continue;
        seenLabel.add(label);
        labels.push(label);
      }
    }
    const edit = editById.get(id);
    const done = new Set(edit?.done ?? []);
    const checklist = labels.map((label) => {
      const checkId = shortHash(label).slice(0, 6);
      return { id: checkId, label, done: done.has(checkId) };
    });

    cases.push({
      id,
      title: top.title,
      severity: top.severity,
      status: edit?.status ?? "new",
      ts: group.map((a) => a.ts).sort()[0] ?? top.ts,
      summary: lead(group),
      hypothesis: hypothesis(group),
      alertIds,
      eventIds,
      checklist,
      notes: edit?.notes ?? "",
    });
  }

  return cases.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.ts.localeCompare(b.ts));
}

export function entitiesFor(caseFile: CaseFile, events: NormalizedEvent[]) {
  const related = events.filter((event) => caseFile.eventIds.includes(event.id));
  const ips = new Set<string>();
  const users = new Set<string>();
  const hosts = new Set<string>();
  for (const event of related) {
    if (event.srcIp) ips.add(event.srcIp);
    if (event.dstIp) ips.add(event.dstIp);
    if (event.user) users.add(event.user);
    if (event.host) hosts.add(event.host);
  }
  return {
    ips: [...ips].map((ip) => ({
      ip,
      asset: assetByIp(ip),
      intel: intelFor(ip),
    })),
    users: [...users].map((user) => ({
      user,
      directory: directoryUser(user),
    })),
    hosts: [...hosts].map((host) => ({
      host,
      asset: assetByHost(host),
    })),
  };
}

export function statusLabel(status: CaseStatus): string {
  if (status === "investigating") return "Investigating";
  if (status === "contained") return "Contained";
  if (status === "closed") return "Closed";
  return "New";
}
