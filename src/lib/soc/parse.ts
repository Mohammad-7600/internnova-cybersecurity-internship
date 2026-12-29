import { assetByHost, bareUser } from "./enrich.ts";
import { shortHash } from "./hash.ts";
import type { NormalizedEvent, Outcome, ParseError } from "./types.ts";

const MONTHS: Record<string, number> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

const SYSLOG =
  /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([^:]+):\s+(.*)$/;

const SSH_FAIL =
  /^Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)/;

const SSH_OK = /^Accepted password for (\S+) from (\S+) port (\d+)/;

const APACHE =
  /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d+) \S+ "[^"]*" "([^"]*)"/;

const ZEEK =
  /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) (\S+) (\d+\.\d+\.\d+\.\d+) (\d+) (\d+\.\d+\.\d+\.\d+) (\d+) (tcp|udp)$/;

const DNS =
  /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z),dns,([^,\s]+),([^,\s]+),(\S+)\s*$/;

const MAX_LINES = 4000;

interface Ctx {
  year: number;
  host?: string;
}

function iso(ms: number): string {
  return new Date(ms).toISOString().replace(".000Z", "Z");
}

function eventId(line: number, raw: string): string {
  return `EV-${shortHash(`${line}|${raw}`)}`;
}

function syslogMs(ctx: Ctx, mon: string, day: string, hh: string, mm: string, ss: string): number {
  const month = MONTHS[mon];
  return Date.UTC(ctx.year, month, Number(day), Number(hh), Number(mm), Number(ss));
}

function apacheMs(stamp: string): number | null {
  const m = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})$/.exec(stamp);
  if (!m) return null;
  const month = MONTHS[m[2]];
  if (month === undefined) return null;
  const local = Date.UTC(
    Number(m[3]),
    month,
    Number(m[1]),
    Number(m[4]),
    Number(m[5]),
    Number(m[6]),
  );
  const sign = m[7][0] === "-" ? -1 : 1;
  const off = (Number(m[7].slice(1, 3)) * 60 + Number(m[7].slice(3, 5))) * 60000;
  return local - sign * off;
}

function base(
  ctxLine: { line: number; raw: string },
  partial: Omit<NormalizedEvent, "id" | "line" | "raw">,
): NormalizedEvent {
  return {
    id: eventId(ctxLine.line, ctxLine.raw),
    line: ctxLine.line,
    raw: ctxLine.raw,
    ...partial,
  };
}

function parseSyslog(ctx: Ctx, lineNo: number, raw: string, m: RegExpExecArray): NormalizedEvent | null {
  const host = m[6];
  const msg = m[8];
  const ts = iso(syslogMs(ctx, m[1], m[2], m[3], m[4], m[5]));
  const fail = SSH_FAIL.exec(msg);
  if (fail) {
    return base(
      { line: lineNo, raw },
      {
        ts,
        kind: "auth",
        action: "ssh.login.failed",
        outcome: "failure" as Outcome,
        srcIp: fail[2],
        srcPort: Number(fail[3]),
        dstPort: 22,
        user: bareUser(fail[1]),
        host,
        message: `Failed SSH password for ${bareUser(fail[1])} from ${fail[2]}`,
      },
    );
  }
  const ok = SSH_OK.exec(msg);
  if (ok) {
    return base(
      { line: lineNo, raw },
      {
        ts,
        kind: "auth",
        action: "ssh.login.success",
        outcome: "success",
        srcIp: ok[2],
        srcPort: Number(ok[3]),
        dstPort: 22,
        user: bareUser(ok[1]),
        host,
        message: `Accepted SSH password for ${bareUser(ok[1])} from ${ok[2]}`,
      },
    );
  }
  return null;
}

function parseApache(ctx: Ctx, lineNo: number, raw: string, m: RegExpExecArray): NormalizedEvent | null {
  const tsMs = apacheMs(m[2]);
  if (tsMs === null) return null;
  const host = ctx.host;
  const asset = assetByHost(host);
  const status = Number(m[5]);
  const method = m[3];
  const url = m[4];
  return base(
    { line: lineNo, raw },
    {
      ts: iso(tsMs),
      kind: "web",
      action: "http.request",
      outcome: status >= 400 ? "failure" : "success",
      srcIp: m[1],
      dstIp: asset?.ip,
      dstPort: 443,
      host,
      method,
      url,
      status,
      userAgent: m[6],
      message: `${method} ${url} → ${status}`,
    },
  );
}

function parseJson(lineNo: number, raw: string): NormalizedEvent | null {
  let data: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;
    data = parsed as Record<string, unknown>;
  } catch {
    return null;
  }
  const created = data.TimeCreated;
  if (typeof created !== "string") return null;
  const tsMs = Date.parse(created);
  if (Number.isNaN(tsMs)) return null;
  const ts = iso(tsMs);
  const host = typeof data.Computer === "string" ? data.Computer : undefined;
  const user = typeof data.User === "string" ? bareUser(data.User) : undefined;
  const image = typeof data.Image === "string" ? data.Image : undefined;
  const cmdline = typeof data.CommandLine === "string" ? data.CommandLine : undefined;
  const target = typeof data.TargetFilename === "string" ? data.TargetFilename : undefined;
  const process = image ? image.split(/[/\\]/).pop() : undefined;

  if (target) {
    const locked = /\.(locked|encrypted|crypt|ryk)$/i.test(target);
    return base(
      { line: lineNo, raw },
      {
        ts,
        kind: "endpoint",
        action: locked ? "file.rename" : "file.write",
        outcome: "unknown",
        user,
        host,
        process,
        cmdline: target,
        message: `${locked ? "Encrypted-style file" : "File write"} ${target}`,
      },
    );
  }

  if (image || cmdline) {
    return base(
      { line: lineNo, raw },
      {
        ts,
        kind: "endpoint",
        action: "process.start",
        outcome: "unknown",
        user,
        host,
        process,
        cmdline: cmdline ?? image,
        message: `Process ${process ?? "unknown"}${cmdline ? `: ${cmdline}` : ""}`,
      },
    );
  }
  return null;
}

function parseZeek(lineNo: number, raw: string, m: RegExpExecArray): NormalizedEvent {
  return base(
    { line: lineNo, raw },
    {
      ts: m[1],
      kind: "network",
      action: "conn",
      outcome: "unknown",
      srcIp: m[3],
      srcPort: Number(m[4]),
      dstIp: m[5],
      dstPort: Number(m[6]),
      message: `${m[7].toUpperCase()} ${m[3]}:${m[4]} → ${m[5]}:${m[6]}`,
    },
  );
}

function parseDns(lineNo: number, raw: string, m: RegExpExecArray): NormalizedEvent {
  return base(
    { line: lineNo, raw },
    {
      ts: m[1],
      kind: "dns",
      action: "dns.query",
      outcome: "unknown",
      srcIp: m[2],
      dstIp: m[3],
      dstPort: 53,
      query: m[4].replace(/\.$/, ""),
      message: `DNS query ${m[4].replace(/\.$/, "")}`,
    },
  );
}

export function parseLogs(raw: string): {
  events: NormalizedEvent[];
  errors: ParseError[];
  lineCount: number;
} {
  const lines = raw.split(/\r?\n/);
  const ctx: Ctx = { year: 2027 };
  const events: NormalizedEvent[] = [];
  const errors: ParseError[] = [];
  let considered = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const text = rawLine.trim();
    if (!text) continue;
    if (text.startsWith("#")) {
      const host = /^#\s*host\s+(\S+)/i.exec(text);
      if (host) ctx.host = host[1];
      const year = /^#\s*year\s+(\d{4})/i.exec(text);
      if (year) ctx.year = Number(year[1]);
      continue;
    }
    considered += 1;
    if (considered > MAX_LINES) {
      errors.push({ line: i + 1, text: "Stopped after 4000 log lines." });
      break;
    }

    let event: NormalizedEvent | null = null;
    if (text.startsWith("{")) {
      event = parseJson(i + 1, text);
    } else {
      const dns = DNS.exec(text);
      if (dns) event = parseDns(i + 1, text, dns);
      else {
        const zeek = ZEEK.exec(text);
        if (zeek) event = parseZeek(i + 1, text, zeek);
        else {
          const apache = APACHE.exec(text);
          if (apache) event = parseApache(ctx, i + 1, text, apache);
          else {
            const sys = SYSLOG.exec(text);
            if (sys) event = parseSyslog(ctx, i + 1, text, sys);
          }
        }
      }
    }

    if (!event) {
      errors.push({ line: i + 1, text: text.slice(0, 180) });
      continue;
    }
    events.push(event);
  }

  events.sort((a, b) => a.ts.localeCompare(b.ts) || a.line - b.line);
  return { events, errors, lineCount: considered };
}
