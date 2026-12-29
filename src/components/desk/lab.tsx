import { useMemo } from "react";
import { analyze } from "@/lib/soc/analyze";
import { attacks } from "@/lib/soc/attacks";
import { useDesk } from "@/lib/soc/store";
import { Panel } from "./ui";

export function Lab() {
  const disabled = useDesk((s) => s.disabledRules);
  const sourceName = useDesk((s) => s.sourceName);
  const alerts = useDesk((s) => s.alerts);
  const cases = useDesk((s) => s.cases);
  const loadCapture = useDesk((s) => s.loadCapture);
  const setView = useDesk((s) => s.setView);

  const board = useMemo(
    () =>
      attacks.map((attack) => {
        const result = analyze(attack.raw, disabled, []);
        const fired = [...new Set(result.alerts.map((alert) => alert.ruleId))];
        const missed = attack.expect.filter((id) => !fired.includes(id));
        const extra = fired.filter((id) => !attack.expect.includes(id));
        const pass = missed.length === 0 && (attack.expect.length > 0 || fired.length === 0);
        return { attack, fired, missed, extra, pass, events: result.events.length };
      }),
    [disabled],
  );

  const passed = board.filter((row) => row.pass).length;

  return (
    <div className="flex flex-col gap-6">
      <div>
        <p className="font-mono text-xs uppercase tracking-widest text-muted">Project 12 · purple team</p>
        <h1 className="mt-1 text-3xl font-medium tracking-tight">Attack lab</h1>
        <p className="mt-2 max-w-xl text-sm text-muted">
          Each row is a controlled action inside the fake company. Run it and the desk checks whether the
          matching detection fired. Nothing here leaves the browser.
        </p>
        <p className="mt-3 font-mono text-xs text-muted">
          {passed} of {board.length} techniques match the armed rules
        </p>
      </div>

      <ul className="flex flex-col gap-3">
        {board.map((row) => {
          const loaded = sourceName === row.attack.name;
          return (
            <li key={row.attack.id}>
              <Panel className="flex flex-col gap-3 p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-muted">{row.attack.mitre}</span>
                  <span
                    className={`px-2 py-1 font-mono text-xs uppercase tracking-wider ${
                      row.pass ? "bg-ok-soft text-ok" : "bg-signal-soft text-signal"
                    }`}
                  >
                    {row.pass ? "Caught" : "Miss"}
                  </span>
                  {loaded && <span className="font-mono text-xs text-muted">In the pipeline</span>}
                </div>
                <div>
                  <h2 className="text-lg font-medium">{row.attack.name}</h2>
                  <p className="mt-1 text-sm text-muted">{row.attack.blurb}</p>
                </div>
                <p className="text-sm">
                  <span className="text-muted">Expect </span>
                  {row.attack.expect.length === 0 ? "no alert" : row.attack.expect.join(", ")}
                  <span className="text-muted"> · Saw </span>
                  {row.fired.length === 0 ? "nothing" : row.fired.join(", ")}
                  <span className="text-muted"> · {row.events} events</span>
                </p>
                {row.missed.length > 0 && (
                  <p className="text-sm text-signal">Missing {row.missed.join(", ")}. It may be switched off under Rules.</p>
                )}
                {row.extra.length > 0 && <p className="text-sm text-amber">Also fired {row.extra.join(", ")}.</p>}
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => loadCapture(row.attack.name, row.attack.raw)}
                    className="min-h-11 bg-signal px-4 text-sm font-medium text-surface"
                  >
                    {loaded ? "Run again" : "Run in the desk"}
                  </button>
                  {loaded && cases.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setView("cases")}
                      className="min-h-11 border border-line bg-surface px-4 text-sm"
                    >
                      Open the case
                    </button>
                  )}
                  {loaded && cases.length === 0 && alerts.length === 0 && (
                    <span className="self-center text-sm text-muted">Pipeline is quiet, as intended.</span>
                  )}
                </div>
              </Panel>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
