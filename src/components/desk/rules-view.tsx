import { RULE_INFO } from "@/lib/soc/rules";
import { useDesk } from "@/lib/soc/store";
import { Panel, SeverityTag } from "./ui";

export function RulesView() {
  const disabled = useDesk((s) => s.disabledRules);
  const alerts = useDesk((s) => s.alerts);
  const toggleRule = useDesk((s) => s.toggleRule);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <p className="font-mono text-xs uppercase tracking-widest text-muted">Detection engineering</p>
        <h1 className="mt-1 text-3xl font-medium tracking-tight">Rules</h1>
        <p className="mt-2 max-w-xl text-sm text-muted">
          Each rule is a small, explainable check. Turn one off and run the capture again in your head — the
          floor updates immediately.
        </p>
      </div>
      <ul className="flex flex-col gap-3">
        {RULE_INFO.map((rule) => {
          const on = !disabled.includes(rule.id);
          const hits = alerts.filter((alert) => alert.ruleId === rule.id).length;
          return (
            <li key={rule.id}>
              <Panel className="flex flex-col gap-3 p-4 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs">{rule.id}</span>
                    <SeverityTag severity={rule.severity} />
                    <span className="font-mono text-xs text-muted">
                      {rule.mitre} · {rule.tactic}
                    </span>
                  </div>
                  <h2 className="mt-2 text-lg font-medium">{rule.title}</h2>
                  <p className="mt-1 text-sm text-muted">{rule.description}</p>
                  <p className="mt-2 font-mono text-xs text-muted">
                    {rule.domain} · {hits} hit{hits === 1 ? "" : "s"} on this capture
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={on}
                  aria-label={`${on ? "Disable" : "Enable"} ${rule.id}`}
                  onClick={() => toggleRule(rule.id)}
                  className={`relative h-11 w-16 shrink-0 ${on ? "bg-ink" : "bg-line"}`}
                >
                  <span className={`absolute top-2 size-7 bg-surface ${on ? "left-7" : "left-2"}`} />
                </button>
              </Panel>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
