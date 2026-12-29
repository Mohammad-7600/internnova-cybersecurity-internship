import { useState } from "react";
import { Check } from "lucide-react";
import { entitiesFor, statusLabel } from "@/lib/soc/correlate";
import { fmtStamp, kindLabel } from "@/lib/soc/format";
import { useDesk } from "@/lib/soc/store";
import type { CaseStatus } from "@/lib/soc/types";
import { Panel, SeverityTag } from "./ui";

const STATUSES: CaseStatus[] = ["new", "investigating", "contained", "closed"];

export function Cases() {
  const cases = useDesk((s) => s.cases);
  const alerts = useDesk((s) => s.alerts);
  const events = useDesk((s) => s.events);
  const selectedCaseId = useDesk((s) => s.selectedCaseId);
  const selectCase = useDesk((s) => s.selectCase);
  const setStatus = useDesk((s) => s.setStatus);
  const setNotes = useDesk((s) => s.setNotes);
  const toggleCheck = useDesk((s) => s.toggleCheck);
  const [mobileDetail, setMobileDetail] = useState(false);
  const [showAll, setShowAll] = useState(false);

  const selected = cases.find((item) => item.id === selectedCaseId) ?? cases[0];
  const byId = new Map(events.map((event) => [event.id, event]));
  const byAlert = new Map(alerts.map((alert) => [alert.id, alert]));

  if (!selected) {
    return (
      <div>
        <p className="font-mono text-xs uppercase tracking-widest text-muted">Cases</p>
        <h1 className="mt-1 text-3xl font-medium tracking-tight">No case file</h1>
        <p className="mt-2 max-w-xl text-sm text-muted">
          This capture did not trip a rule. Load Bastion night if you want a full investigation.
        </p>
      </div>
    );
  }

  const timeline = selected.eventIds
    .map((id) => byId.get(id))
    .filter((event) => event !== undefined);
  const visible = showAll ? timeline : timeline.slice(0, 18);
  const entities = entitiesFor(selected, events);
  const caseAlerts = selected.alertIds
    .map((id) => byAlert.get(id))
    .filter((alert) => alert !== undefined);

  return (
    <div className="flex flex-col gap-4">
      <div className={mobileDetail ? "max-lg:hidden" : ""}>
        <p className="font-mono text-xs uppercase tracking-widest text-muted">Cases</p>
        <h1 className="mt-1 text-3xl font-medium tracking-tight">Investigation</h1>
      </div>
      <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
        <ul className={`flex flex-col gap-2 ${mobileDetail ? "max-lg:hidden" : ""}`}>
          {cases.map((item) => (
            <li key={item.id}>
              <button
                type="button"
                onClick={() => {
                  selectCase(item.id);
                  setMobileDetail(true);
                  setShowAll(false);
                }}
                className={`w-full border p-3 text-left ${
                  item.id === selected.id ? "border-signal bg-signal-soft" : "border-line bg-surface"
                }`}
              >
                <span className="flex flex-wrap items-center gap-2">
                  <SeverityTag severity={item.severity} />
                  <span className="font-mono text-xs text-muted">{statusLabel(item.status)}</span>
                </span>
                <span className="mt-2 block text-sm font-medium">{item.title}</span>
              </button>
            </li>
          ))}
        </ul>

        <article className={!mobileDetail ? "max-lg:hidden" : ""}>
          <button
            type="button"
            onClick={() => setMobileDetail(false)}
            className="mb-3 min-h-11 px-1 text-sm text-signal lg:hidden"
          >
            Back to cases
          </button>
          <Panel className="p-4 sm:p-5">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityTag severity={selected.severity} />
              <span className="font-mono text-xs text-muted">{selected.id}</span>
              <span className="font-mono text-xs text-muted">{fmtStamp(selected.ts)}</span>
            </div>
            <h2 className="mt-3 text-2xl font-medium tracking-tight">{selected.title}</h2>
            <p className="mt-3 text-sm">{selected.summary}</p>
            <p className="mt-2 text-sm text-muted">{selected.hypothesis}</p>

            <div className="mt-4 flex flex-wrap gap-2">
              {STATUSES.map((status) => (
                <button
                  key={status}
                  type="button"
                  onClick={() => setStatus(selected.id, status)}
                  className={`min-h-11 px-3 text-sm capitalize ${
                    selected.status === status ? "bg-ink text-surface" : "border border-line"
                  }`}
                >
                  {statusLabel(status)}
                </button>
              ))}
            </div>

            <div className="mt-6 grid gap-6 lg:grid-cols-2">
              <div>
                <h3 className="text-sm font-medium uppercase tracking-wider text-muted">Timeline</h3>
                <ol className="mt-3 border-l border-line">
                  {visible.map((event) => (
                    <li key={event.id} className="relative pb-4 pl-4">
                      <span className="absolute top-1.5 -left-1 size-2 bg-signal" />
                      <p className="font-mono text-xs text-muted">
                        {fmtStamp(event.ts)} · {kindLabel(event.kind)}
                      </p>
                      <p className="mt-1 text-sm break-words">{event.message}</p>
                    </li>
                  ))}
                </ol>
                {timeline.length > 18 && (
                  <button
                    type="button"
                    onClick={() => setShowAll((value) => !value)}
                    className="min-h-11 text-sm text-signal"
                  >
                    {showAll ? "Show less" : `Show all ${timeline.length} lines`}
                  </button>
                )}
              </div>

              <div className="flex flex-col gap-4">
                <div>
                  <h3 className="text-sm font-medium uppercase tracking-wider text-muted">Alerts inside</h3>
                  <ul className="mt-2 flex flex-col gap-2">
                    {caseAlerts.map((alert) => (
                      <li key={alert.id} className="text-sm">
                        <span className="font-mono text-xs text-muted">{alert.ruleId}</span> {alert.title}
                      </li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="text-sm font-medium uppercase tracking-wider text-muted">Enrichment</h3>
                  <ul className="mt-2 flex flex-col gap-3">
                    {entities.ips.map((item) => (
                      <li key={item.ip} className="border border-line p-3">
                        <p className="font-mono text-sm">{item.ip}</p>
                        {item.asset && (
                          <p className="mt-1 text-sm">
                            {item.asset.hostname} · {item.asset.role} · {item.asset.owner} · {item.asset.criticality}
                          </p>
                        )}
                        {item.intel && (
                          <p className="mt-1 text-sm text-signal">
                            {item.intel.label} · {item.intel.confidence} · {item.intel.source}
                          </p>
                        )}
                        {!item.asset && !item.intel && (
                          <p className="mt-1 text-sm text-muted">
                            {item.ip.startsWith("10.") ? "Internal, not in the inventory." : "External, not on the intel list."}
                          </p>
                        )}
                      </li>
                    ))}
                    {entities.users.map((item) => (
                      <li key={item.user} className="border border-line p-3 text-sm">
                        <p className="font-mono">{item.user}</p>
                        {item.directory ? (
                          <p className="mt-1">
                            {item.directory.name}, {item.directory.title}
                            {item.directory.privileged ? " · privileged" : ""}
                          </p>
                        ) : (
                          <p className="mt-1 text-muted">Not in the lab directory. May be a guessed name.</p>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>

            <h3 className="mt-6 text-sm font-medium uppercase tracking-wider text-muted">Response</h3>
            <ul className="mt-2 flex flex-col">
              {selected.checklist.map((check) => (
                <li key={check.id}>
                  <button
                    type="button"
                    aria-pressed={check.done}
                    onClick={() => toggleCheck(selected.id, check.id)}
                    className="flex min-h-11 w-full items-start gap-3 py-2 text-left text-sm"
                  >
                    <span
                      className={`mt-0.5 grid size-5 shrink-0 place-items-center border ${
                        check.done ? "border-ok bg-ok text-surface" : "border-line"
                      }`}
                      aria-hidden="true"
                    >
                      {check.done ? <Check className="size-3" strokeWidth={2.5} /> : null}
                    </span>
                    <span className={check.done ? "text-muted line-through" : ""}>{check.label}</span>
                  </button>
                </li>
              ))}
            </ul>

            <label className="mt-4 block text-sm font-medium" htmlFor="case-notes">
              Analyst notes
            </label>
            <textarea
              id="case-notes"
              value={selected.notes}
              onChange={(event) => setNotes(selected.id, event.target.value)}
              rows={4}
              placeholder="What you confirmed, who you called, what you blocked."
              className="mt-2 w-full border border-line bg-bg p-3 text-sm"
            />
          </Panel>
        </article>
      </div>
    </div>
  );
}
