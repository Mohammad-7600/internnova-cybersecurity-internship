import { RULE_INFO } from "@/lib/soc/rules";
import { scenarios } from "@/lib/soc/scenarios";
import { useDesk } from "@/lib/soc/store";
import { fmtStamp } from "@/lib/soc/format";
import { Meter, Panel, SeverityTag } from "./ui";

export function Floor() {
  const events = useDesk((s) => s.events);
  const alerts = useDesk((s) => s.alerts);
  const cases = useDesk((s) => s.cases);
  const lineCount = useDesk((s) => s.lineCount);
  const disabled = useDesk((s) => s.disabledRules);
  const scenarioId = useDesk((s) => s.scenarioId);
  const loadScenario = useDesk((s) => s.loadScenario);
  const selectCase = useDesk((s) => s.selectCase);
  const resetLab = useDesk((s) => s.resetLab);
  const setView = useDesk((s) => s.setView);

  const armed = RULE_INFO.length - disabled.length;
  const fired = RULE_INFO.map((rule) => ({
    ...rule,
    n: alerts.filter((alert) => alert.ruleId === rule.id).length,
  })).filter((rule) => rule.n > 0);
  const max = Math.max(...fired.map((rule) => rule.n), 1);
  const steps = [
    { label: "Lines", value: lineCount },
    { label: "Events", value: events.length },
    { label: "Rules armed", value: armed },
    { label: "Alerts", value: alerts.length },
    { label: "Cases", value: cases.length },
  ];

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-muted">Project 11 · defensive</p>
          <h1 className="mt-1 text-3xl font-medium tracking-tight">Detection desk</h1>
          <p className="mt-2 max-w-xl text-sm text-muted">
            Synthetic lab logs go in. Normalized events, detection rules, and a case file come out.
            Nothing here touches a network you do not own.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setView("lab")}
            className="min-h-11 bg-signal px-4 text-sm font-medium text-surface"
          >
            Run an attack
          </button>
          <button
            type="button"
            onClick={resetLab}
            className="min-h-11 border border-line bg-surface px-4 text-sm"
          >
            Reset to bastion night
          </button>
        </div>
      </div>

      <ol className="grid gap-px border border-line bg-line sm:grid-cols-5">
        {steps.map((step) => (
          <li key={step.label} className="bg-surface px-4 py-3">
            <p className="font-mono text-xs uppercase tracking-wider text-muted">{step.label}</p>
            <p className="mt-1 text-2xl font-medium tabular-nums">{step.value}</p>
          </li>
        ))}
      </ol>

      <div className="grid gap-4 lg:grid-cols-[1.2fr_0.8fr]">
        <Panel className="p-4">
          <h2 className="text-lg font-medium">Lab captures</h2>
          <p className="mt-1 text-sm text-muted">Load one. The pipeline runs immediately.</p>
          <ul className="mt-4 grid gap-3 sm:grid-cols-2">
            {scenarios.map((scenario) => {
              const active = scenario.id === scenarioId;
              return (
                <li key={scenario.id}>
                  <button
                    type="button"
                    onClick={() => loadScenario(scenario.id)}
                    className={`flex h-full w-full flex-col border p-4 text-left ${
                      active ? "border-signal bg-signal-soft" : "border-line bg-bg"
                    }`}
                  >
                    <span className="font-mono text-xs uppercase tracking-wider text-muted">
                      {scenario.kicker}
                    </span>
                    <span className="mt-1 text-base font-medium">{scenario.name}</span>
                    <span className="mt-2 text-sm text-muted">{scenario.blurb}</span>
                    <span className="mt-3 text-sm">{active ? "Loaded" : "Load capture"}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </Panel>

        <Panel className="p-4">
          <div className="flex items-center justify-between gap-3">
            <h2 className="text-lg font-medium">Open cases</h2>
            <button type="button" onClick={() => setView("cases")} className="min-h-11 px-2 text-sm text-signal">
              All cases
            </button>
          </div>
          {cases.length === 0 ? (
            <p className="mt-4 text-sm text-muted">No case on this capture. That is a result, not an empty page.</p>
          ) : (
            <ul className="mt-3 flex flex-col">
              {cases.map((item) => (
                <li key={item.id} className="border-t border-line">
                  <button
                    type="button"
                    onClick={() => selectCase(item.id)}
                    className="flex w-full flex-col gap-2 py-3 text-left"
                  >
                    <span className="flex flex-wrap items-center gap-2">
                      <SeverityTag severity={item.severity} />
                      <span className="font-mono text-xs text-muted">{item.id}</span>
                    </span>
                    <span className="text-sm font-medium">{item.title}</span>
                    <span className="font-mono text-xs text-muted">{fmtStamp(item.ts)}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel className="p-4">
        <h2 className="text-lg font-medium">What fired</h2>
        {fired.length === 0 ? (
          <p className="mt-3 text-sm text-muted">No rule fired. Quiet Monday is supposed to look like this.</p>
        ) : (
          <ul className="mt-4 flex flex-col gap-3">
            {fired.map((rule) => (
              <li key={rule.id} className="grid gap-1">
                <span className="flex items-baseline justify-between gap-3 text-sm">
                  <span>
                    <span className="font-mono text-xs text-muted">{rule.id}</span> {rule.title}
                  </span>
                  <span className="font-mono tabular-nums">{rule.n}</span>
                </span>
                <Meter value={rule.n} max={max} tone={rule.severity} />
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
