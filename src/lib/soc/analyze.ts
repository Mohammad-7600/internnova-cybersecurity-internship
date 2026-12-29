import { correlate } from "./correlate.ts";
import { shortHash } from "./hash.ts";
import { parseLogs } from "./parse.ts";
import { RULES, type Hit } from "./rules.ts";
import type { Alert, Analysis, CaseEdit } from "./types.ts";

function toAlert(ruleId: string, hit: Hit, meta: { severity: Alert["severity"]; mitre: string; mitreName: string; tactic: string; domain: string }): Alert {
  const id = `AL-${shortHash(`${ruleId}|${hit.entity}|${hit.ts}|${hit.summary}`)}`;
  return {
    id,
    ruleId,
    title: hit.title,
    summary: hit.summary,
    severity: meta.severity,
    mitre: meta.mitre,
    mitreName: meta.mitreName,
    tactic: meta.tactic,
    domain: meta.domain,
    entity: hit.entity,
    ts: hit.ts,
    keys: hit.keys,
    evidenceIds: hit.evidence.map((event) => event.id),
    evidenceCount: hit.evidenceCount,
  };
}

export function analyze(raw: string, disabled: string[], edits: CaseEdit[]): Analysis {
  const parsed = parseLogs(raw);
  const off = new Set(disabled);
  const alerts: Alert[] = [];
  for (const rule of RULES) {
    if (off.has(rule.id)) continue;
    for (const hit of rule.run(parsed.events)) {
      alerts.push(
        toAlert(rule.id, hit, {
          severity: rule.severity,
          mitre: rule.mitre,
          mitreName: rule.mitreName,
          tactic: rule.tactic,
          domain: rule.domain,
        }),
      );
    }
  }
  alerts.sort((a, b) => a.ts.localeCompare(b.ts) || a.ruleId.localeCompare(b.ruleId));
  const cases = correlate(parsed.events, alerts, edits);
  return {
    events: parsed.events,
    parseErrors: parsed.errors,
    alerts,
    cases,
    lineCount: parsed.lineCount,
  };
}
