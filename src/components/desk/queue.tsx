import { useState } from "react";
import { fmtStamp, kindLabel } from "@/lib/soc/format";
import { useDesk } from "@/lib/soc/store";
import type { Severity } from "@/lib/soc/types";
import { Panel, SeverityTag } from "./ui";

const FILTERS: Array<Severity | "all"> = ["all", "critical", "high", "medium", "low"];

export function Queue() {
  const alerts = useDesk((s) => s.alerts);
  const events = useDesk((s) => s.events);
  const cases = useDesk((s) => s.cases);
  const selectCase = useDesk((s) => s.selectCase);
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [openId, setOpenId] = useState<string | null>(null);
  const byId = new Map(events.map((event) => [event.id, event]));
  const shown = alerts.filter((alert) => filter === "all" || alert.severity === filter);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <p className="font-mono text-xs uppercase tracking-widest text-muted">Queue</p>
        <h1 className="mt-1 text-3xl font-medium tracking-tight">Alerts</h1>
        <p className="mt-2 max-w-xl text-sm text-muted">
          An alert is one rule, one entity, and the lines that convinced it. Cases group alerts that share a
          host, user, or address.
        </p>
      </div>

      <div className="flex gap-2 overflow-x-auto">
        {FILTERS.map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => setFilter(item)}
            className={`min-h-11 shrink-0 px-3 text-sm capitalize ${
              filter === item ? "bg-ink text-surface" : "border border-line bg-surface"
            }`}
          >
            {item}
          </button>
        ))}
      </div>

      {shown.length === 0 ? (
        <Panel className="p-4">
          <p className="text-sm text-muted">Nothing in this slice of the queue.</p>
        </Panel>
      ) : (
        <ul className="flex flex-col gap-3">
          {shown.map((alert) => {
            const open = openId === alert.id;
            const evidence = alert.evidenceIds
              .map((id) => byId.get(id))
              .filter((event) => event !== undefined);
            const parent = cases.find((item) => item.alertIds.includes(alert.id));
            return (
              <li key={alert.id}>
                <Panel>
                  <button
                    type="button"
                    onClick={() => setOpenId(open ? null : alert.id)}
                    className="flex w-full flex-col gap-2 p-4 text-left"
                  >
                    <span className="flex flex-wrap items-center gap-2">
                      <SeverityTag severity={alert.severity} />
                      <span className="font-mono text-xs">{alert.ruleId}</span>
                      <span className="font-mono text-xs text-muted">{alert.mitre}</span>
                    </span>
                    <span className="text-base font-medium">{alert.title}</span>
                    <span className="text-sm text-muted">{alert.summary}</span>
                    <span className="font-mono text-xs text-muted">
                      {fmtStamp(alert.ts)} · {alert.evidenceCount} evidence line
                      {alert.evidenceCount === 1 ? "" : "s"}
                    </span>
                  </button>
                  {open && (
                    <div className="border-t border-line p-4">
                      <ul className="flex flex-col gap-3">
                        {evidence.map((event) => (
                          <li key={event.id}>
                            <p className="font-mono text-xs text-muted">
                              {fmtStamp(event.ts)} · {kindLabel(event.kind)} · line {event.line}
                            </p>
                            <p className="mt-1 text-sm break-words">{event.message}</p>
                          </li>
                        ))}
                      </ul>
                      {parent && (
                        <button
                          type="button"
                          onClick={() => selectCase(parent.id)}
                          className="mt-4 min-h-11 bg-ink px-4 text-sm text-surface"
                        >
                          Open {parent.id}
                        </button>
                      )}
                    </div>
                  )}
                </Panel>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
