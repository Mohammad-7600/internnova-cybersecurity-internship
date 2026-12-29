import { scenarios } from "@/lib/soc/scenarios";
import { useDesk } from "@/lib/soc/store";
import { Panel } from "./ui";

const FORMATS = [
  { name: "SSH syslog", sample: "Jan 12 03:41:05 ssh-gw sshd[12]: Failed password for root from 198.51.100.23 port 51000 ssh2" },
  { name: "Sysmon JSON", sample: '{"TimeCreated":"2027-01-12T03:51:18Z","EventID":1,"Computer":"WS-FIN-14","User":"FINANCE\\\\j.okonkwo","Image":"powershell.exe","CommandLine":"powershell.exe -enc SQBF"}' },
  { name: "Apache", sample: '203.0.113.50 - - [13/Jan/2027:14:05:01 +0000] "GET /robots.txt HTTP/1.1" 404 196 "-" "Nikto/2.5.0"' },
  { name: "Conn", sample: "2027-01-12T03:50:00Z C1 10.4.20.14 49000 198.51.100.77 443 tcp" },
  { name: "DNS", sample: "2027-01-14T11:04:00Z,dns,10.4.20.22,8.8.8.8,longlabel.cdn-sync.example.net" },
];

export function Ingest() {
  const draft = useDesk((s) => s.draft);
  const committed = useDesk((s) => s.committed);
  const setDraft = useDesk((s) => s.setDraft);
  const run = useDesk((s) => s.run);
  const loadScenario = useDesk((s) => s.loadScenario);
  const events = useDesk((s) => s.events);
  const errors = useDesk((s) => s.parseErrors);
  const lineCount = useDesk((s) => s.lineCount);
  const dirty = draft !== committed;

  return (
    <div className="flex flex-col gap-6">
      <div>
        <p className="font-mono text-xs uppercase tracking-widest text-muted">Ingest</p>
        <h1 className="mt-1 text-3xl font-medium tracking-tight">Raw logs</h1>
        <p className="mt-2 max-w-xl text-sm text-muted">
          Paste authorized lab lines, or load a capture. A leading <span className="font-mono"># host web-01</span> tells
          the parser which asset produced a web log. Year defaults to 2027.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {scenarios.map((scenario) => (
          <button
            key={scenario.id}
            type="button"
            onClick={() => loadScenario(scenario.id)}
            className="min-h-11 border border-line bg-surface px-3 text-sm"
          >
            {scenario.name}
          </button>
        ))}
      </div>

      <textarea
        value={draft}
        onChange={(event) => setDraft(event.target.value)}
        spellCheck={false}
        aria-label="Raw log lines"
        className="min-h-80 w-full bg-ink p-4 font-mono text-sm leading-relaxed text-surface placeholder:text-line"
      />

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <button type="button" onClick={run} className="min-h-11 bg-signal px-4 text-sm font-medium text-surface">
          Run pipeline
        </button>
        <p className="text-sm text-muted">
          {dirty ? "Edits are not in the pipeline yet." : "Pipeline matches the editor."} {lineCount} lines in,{" "}
          {events.length} events, {errors.length} skipped.
        </p>
      </div>

      <Panel className="p-4">
        <h2 className="text-lg font-medium">Formats this desk reads</h2>
        <ul className="mt-4 flex flex-col gap-4">
          {FORMATS.map((format) => (
            <li key={format.name}>
              <p className="text-sm font-medium">{format.name}</p>
              <p className="mt-1 overflow-x-auto font-mono text-xs text-muted">{format.sample}</p>
            </li>
          ))}
        </ul>
      </Panel>

      {errors.length > 0 && (
        <Panel className="p-4">
          <h2 className="text-lg font-medium">Skipped lines</h2>
          <ul className="mt-3 flex flex-col gap-2">
            {errors.slice(0, 12).map((error) => (
              <li key={`${error.line}-${error.text}`} className="font-mono text-xs text-muted">
                Line {error.line}: {error.text}
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}
