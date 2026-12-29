import type { ReactNode } from "react";
import { analyze } from "@/lib/soc/analyze";
import { RULE_INFO } from "@/lib/soc/rules";
import { scenarios } from "@/lib/soc/scenarios";
import { useDesk } from "@/lib/soc/store";

export function Report() {
  const report = useDesk((s) => s.report);
  const setReport = useDesk((s) => s.setReport);
  const disabled = useDesk((s) => s.disabledRules);
  const sourceName = useDesk((s) => s.sourceName);
  const events = useDesk((s) => s.events);
  const alerts = useDesk((s) => s.alerts);
  const cases = useDesk((s) => s.cases);

  const lab = scenarios.map((scenario) => {
    const result = analyze(scenario.raw, disabled, []);
    return {
      name: scenario.name,
      events: result.events.length,
      alerts: result.alerts.length,
      cases: result.cases.length,
    };
  });

  return (
    <div className="flex flex-col gap-4">
      <div className="no-print flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-muted">One-page report</p>
          <h1 className="mt-1 text-3xl font-medium tracking-tight">Week 6 write-up</h1>
          <p className="mt-2 max-w-xl text-sm text-muted">
            Edit the personal sections, then print or save as PDF. The lab numbers follow the rules you currently have armed.
          </p>
        </div>
        <button
          type="button"
          onClick={() => window.print()}
          className="min-h-11 bg-signal px-4 text-sm font-medium text-surface"
        >
          Print report
        </button>
      </div>

      <article className="report-page border border-line bg-surface p-5 sm:p-8">
        <p className="font-mono text-xs uppercase tracking-widest text-muted">
          InternNova Cybersecurity · Week 6 of 6 · Project 11 · Advanced defensive
        </p>
        <h2 className="mt-2 text-2xl font-medium tracking-tight">
          Meridian Desk — detection engineering and SOC automation
        </h2>
        <label className="mt-3 block text-sm" htmlFor="student-name">
          <span className="text-muted">Name</span>
          <input
            id="student-name"
            value={report.name}
            onChange={(event) => setReport({ name: event.target.value })}
            placeholder="Your name"
            className="mt-1 w-full border-b border-line bg-transparent py-1 text-base"
          />
        </label>

        <Section title="Project title">
          Meridian Desk: an enterprise-style detection pipeline that ingests security logs, normalizes them,
          applies detection rules, opens alerts, enriches them, and turns related alerts into an investigation
          with a response checklist.
        </Section>

        <Field
          id="why"
          title="Why did you choose this project?"
          value={report.why}
          onChange={(why) => setReport({ why })}
        />

        <Section title="Technologies / tools used">
          TypeScript and React for the desk itself. The detection engine is original code: parsers for SSH
          syslog, Sysmon-style JSON, Apache access logs, connection lines, and DNS. Fourteen rules cover
          authentication, endpoint, network, web, and DNS, labeled with MITRE ATT&CK. Enrichment uses a small
          lab asset inventory, a user directory, and a threat-intel table of documentation-range addresses
          (TEST-NET), not live indicators. No paid SIEM, course, or scanner.
        </Section>

        <Section title="How you completed the project">
          The pipeline is Log, then Normalize, then Detect, then Alert, then Case. Each raw line becomes one
          event with a time, a kind, and the actor fields later rules need. Rules use time windows (brute
          force, spray, scans, file bursts), a success-after-failure check, intel lookup, command patterns,
          and a beacon test based on interval and jitter. Alerts that share a host, user, or address within
          six hours become one case. The case keeps a timeline, the enrichment, and a checklist drawn from the
          rules that fired. Four synthetic captures ship with the desk, including a quiet day used as a true
          negative. The Lab page then generates one technique at a time — guessing, a beacon, a scan, a quiet
          morning — and checks that the expected rule fires. That is the loop from attack, to telemetry, to
          detection, to alert, to the case.
        </Section>

        <Field
          id="learned"
          title="What you learned"
          value={report.learned}
          onChange={(learned) => setReport({ learned })}
        />

        <Field
          id="challenges"
          title="Challenges faced"
          value={report.challenges}
          onChange={(challenges) => setReport({ challenges })}
        />

        <Section title="Final outcome">
          The desk runs in the browser on synthetic data. With {RULE_INFO.length - disabled.length} of{" "}
          {RULE_INFO.length} rules armed, the loaded capture ({sourceName}) has {events.length} events,{" "}
          {alerts.length} alerts, and {cases.length} case{cases.length === 1 ? "" : "s"}. Across the lab set:
        </Section>

        <table className="mt-3 w-full text-left text-sm">
          <thead>
            <tr className="border-b border-line font-mono text-xs uppercase tracking-wider text-muted">
              <th className="py-2 font-medium">Capture</th>
              <th className="py-2 font-medium">Events</th>
              <th className="py-2 font-medium">Alerts</th>
              <th className="py-2 font-medium">Cases</th>
            </tr>
          </thead>
          <tbody>
            {lab.map((row) => (
              <tr key={row.name} className="border-b border-line">
                <td className="py-2">{row.name}</td>
                <td className="py-2 tabular-nums">{row.events}</td>
                <td className="py-2 tabular-nums">{row.alerts}</td>
                <td className="py-2 tabular-nums">{row.cases}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="mt-3 text-sm leading-relaxed">
          Bastion night is one case: password guessing, a successful login from an intel-listed address,
          encoded PowerShell, shadow-copy deletion, encryption-style filenames, and a timed beacon. Storefront
          is the scan plus the web attack. Slow channel is the beacon and the odd DNS. Quiet Monday stays at
          zero alerts, which is the check that the rules are not simply noisy.
        </p>
      </article>
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mt-4">
      <h3 className="text-sm font-medium uppercase tracking-wider text-muted">{title}</h3>
      <p className="mt-1 text-sm leading-relaxed">{children}</p>
    </section>
  );
}

function Field({
  id,
  title,
  value,
  onChange,
}: {
  id: string;
  title: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <section className="mt-4">
      <h3 className="text-sm font-medium uppercase tracking-wider text-muted">
        <label htmlFor={id}>{title}</label>
      </h3>
      <textarea
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        rows={4}
        className="mt-1 w-full resize-y bg-transparent text-sm leading-relaxed"
      />
    </section>
  );
}
