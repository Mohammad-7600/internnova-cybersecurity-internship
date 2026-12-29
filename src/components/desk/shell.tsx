import { useEffect } from "react";
import { useDesk, type DeskView } from "@/lib/soc/store";
import { Cases } from "./cases";
import { Floor } from "./floor";
import { Hunt } from "./hunt";
import { Lab } from "./lab";
import { Ingest } from "./ingest";
import { Queue } from "./queue";
import { Report } from "./report";
import { RulesView } from "./rules-view";

const NAV: Array<{ id: DeskView; label: string }> = [
  { id: "floor", label: "Floor" },
  { id: "lab", label: "Lab" },
  { id: "ingest", label: "Ingest" },
  { id: "rules", label: "Rules" },
  { id: "queue", label: "Queue" },
  { id: "cases", label: "Cases" },
  { id: "hunt", label: "Hunt" },
  { id: "report", label: "Report" },
];

export function Desk() {
  const view = useDesk((s) => s.view);
  const setView = useDesk((s) => s.setView);
  const sourceName = useDesk((s) => s.sourceName);
  const alerts = useDesk((s) => s.alerts.length);
  const cases = useDesk((s) => s.cases.length);
  const alertLabel = `${alerts} ${alerts === 1 ? "alert" : "alerts"}`;
  const caseLabel = `${cases} ${cases === 1 ? "case" : "cases"}`;

  useEffect(() => {
    void useDesk.persist.rehydrate();
  }, []);

  return (
    <div className="min-h-screen">
      <header className="no-print sticky top-0 z-10 border-b border-line bg-bg">
        <div className="h-1 bg-signal" />
        <div className="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-3 md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-3">
            <span className="grid size-11 place-items-center bg-ink text-surface" aria-hidden="true">
              <svg viewBox="0 0 24 24" className="size-6">
                <path d="M9 3v18" stroke="currentColor" strokeWidth="2" />
                <path d="M14 3v18" stroke="var(--color-signal)" strokeWidth="2" />
              </svg>
            </span>
            <div>
              <p className="text-lg font-medium tracking-widest">MERIDIAN</p>
              <p className="font-mono text-xs text-muted">
                {sourceName} · {alertLabel} · {caseLabel}
              </p>
            </div>
          </div>
          <nav aria-label="Desk" className="flex flex-wrap">
            {NAV.map((item) => {
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? "page" : undefined}
                  onClick={() => setView(item.id)}
                  className={`min-h-11 shrink-0 px-3 text-sm ${
                    active ? "border-b-2 border-signal text-ink" : "text-muted"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-6">
        {view === "floor" && <Floor />}
        {view === "lab" && <Lab />}
        {view === "ingest" && <Ingest />}
        {view === "rules" && <RulesView />}
        {view === "queue" && <Queue />}
        {view === "cases" && <Cases />}
        {view === "hunt" && <Hunt />}
        {view === "report" && <Report />}
      </main>
    </div>
  );
}
