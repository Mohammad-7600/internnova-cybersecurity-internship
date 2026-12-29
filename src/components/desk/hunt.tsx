import { useMemo, useState } from "react";
import { fmtStamp, kindLabel } from "@/lib/soc/format";
import { useDesk } from "@/lib/soc/store";
import type { EventKind } from "@/lib/soc/types";
import { Panel } from "./ui";

const KINDS: Array<EventKind | "all"> = ["all", "auth", "endpoint", "network", "web", "dns"];

export function Hunt() {
  const events = useDesk((s) => s.events);
  const hunt = useDesk((s) => s.hunt);
  const setHunt = useDesk((s) => s.setHunt);
  const [kind, setKind] = useState<EventKind | "all">("all");
  const [openId, setOpenId] = useState<string | null>(null);

  const matches = useMemo(() => {
    const q = hunt.trim().toLowerCase();
    return events.filter((event) => {
      if (kind !== "all" && event.kind !== kind) return false;
      if (!q) return true;
      const blob = [
        event.message,
        event.user,
        event.srcIp,
        event.dstIp,
        event.host,
        event.query,
        event.url,
        event.raw,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return blob.includes(q);
    });
  }, [events, hunt, kind]);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <p className="font-mono text-xs uppercase tracking-widest text-muted">Hunt</p>
        <h1 className="mt-1 text-3xl font-medium tracking-tight">Normalized events</h1>
        <p className="mt-2 max-w-xl text-sm text-muted">
          Search the parsed capture by address, account, host, or a fragment of the raw line.
        </p>
      </div>

      <input
        value={hunt}
        onChange={(event) => setHunt(event.target.value)}
        placeholder="198.51.100.23 or j.okonkwo"
        aria-label="Search events"
        className="min-h-11 w-full border border-line bg-surface px-3 text-sm"
      />

      <div className="flex gap-2 overflow-x-auto">
        {KINDS.map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => setKind(item)}
            className={`min-h-11 shrink-0 px-3 text-sm capitalize ${
              kind === item ? "bg-ink text-surface" : "border border-line bg-surface"
            }`}
          >
            {item === "all" ? "All" : kindLabel(item)}
          </button>
        ))}
      </div>

      <p className="font-mono text-xs text-muted">
        {matches.length} of {events.length}
      </p>

      {matches.length === 0 ? (
        <Panel className="p-4">
          <p className="text-sm text-muted">No event matches.</p>
        </Panel>
      ) : (
        <ul className="flex flex-col border-t border-line">
          {matches.slice(0, 80).map((event) => (
            <li key={event.id} className="border-b border-line">
              <button
                type="button"
                onClick={() => setOpenId(openId === event.id ? null : event.id)}
                className="flex w-full flex-col gap-1 py-3 text-left"
              >
                <span className="font-mono text-xs text-muted">
                  {fmtStamp(event.ts)} · {kindLabel(event.kind)} · {event.action}
                </span>
                <span className="text-sm break-words">{event.message}</span>
              </button>
              {openId === event.id && (
                <p className="pb-3 font-mono text-xs break-all text-muted">{event.raw}</p>
              )}
            </li>
          ))}
        </ul>
      )}
      {matches.length > 80 && (
        <p className="text-sm text-muted">Showing the first 80 matches. Narrow the search to see the rest.</p>
      )}
    </div>
  );
}
