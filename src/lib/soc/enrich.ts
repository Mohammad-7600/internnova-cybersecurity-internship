export interface Asset {
  hostname: string;
  ip: string;
  owner: string;
  dept: string;
  criticality: "critical" | "high" | "medium" | "low";
  role: string;
}

export interface DirectoryUser {
  user: string;
  name: string;
  title: string;
  dept: string;
  privileged: boolean;
}

export interface IntelEntry {
  ip: string;
  label: string;
  confidence: "high" | "medium";
  source: string;
}

/** Fictional lab inventory. External addresses are documentation ranges only. */
export const ASSETS: Asset[] = [
  {
    hostname: "ssh-gw",
    ip: "10.4.1.12",
    owner: "NetOps",
    dept: "Infrastructure",
    criticality: "critical",
    role: "SSH bastion",
  },
  {
    hostname: "web-01",
    ip: "10.4.8.20",
    owner: "Platform",
    dept: "Engineering",
    criticality: "high",
    role: "Public site",
  },
  {
    hostname: "WS-FIN-14",
    ip: "10.4.20.14",
    owner: "Jordan Okonkwo",
    dept: "Finance",
    criticality: "high",
    role: "Workstation",
  },
  {
    hostname: "WS-HR-03",
    ip: "10.4.20.22",
    owner: "Mina Adebayo",
    dept: "People",
    criticality: "medium",
    role: "Workstation",
  },
];

export const DIRECTORY: DirectoryUser[] = [
  {
    user: "j.okonkwo",
    name: "Jordan Okonkwo",
    title: "Finance analyst",
    dept: "Finance",
    privileged: false,
  },
  {
    user: "m.adebayo",
    name: "Mina Adebayo",
    title: "People coordinator",
    dept: "People",
    privileged: false,
  },
  {
    user: "a.khan",
    name: "Amir Khan",
    title: "Platform engineer",
    dept: "Engineering",
    privileged: false,
  },
  {
    user: "l.nunez",
    name: "Luz Nunez",
    title: "Accountant",
    dept: "Finance",
    privileged: false,
  },
  {
    user: "svc-backup",
    name: "Backup service",
    title: "Service account",
    dept: "Infrastructure",
    privileged: true,
  },
];

export const INTEL: IntelEntry[] = [
  {
    ip: "198.51.100.23",
    label: "Lab hostile range (TEST-NET-2)",
    confidence: "high",
    source: "lab-intel",
  },
  {
    ip: "198.51.100.77",
    label: "Lab C2 range (TEST-NET-2)",
    confidence: "high",
    source: "lab-intel",
  },
  {
    ip: "203.0.113.90",
    label: "Lab unsolicited hosting (TEST-NET-3)",
    confidence: "medium",
    source: "lab-intel",
  },
  {
    ip: "203.0.113.50",
    label: "Lab external scanner (TEST-NET-3)",
    confidence: "medium",
    source: "lab-intel",
  },
];

const INFRA = new Set(["8.8.8.8", "1.1.1.1", "9.9.9.9"]);

export function assetByHost(host: string | undefined): Asset | undefined {
  if (!host) return undefined;
  const key = host.toLowerCase();
  return ASSETS.find((a) => a.hostname.toLowerCase() === key);
}

export function assetByIp(ip: string | undefined): Asset | undefined {
  if (!ip) return undefined;
  return ASSETS.find((a) => a.ip === ip);
}

export function directoryUser(user: string | undefined): DirectoryUser | undefined {
  if (!user) return undefined;
  const key = user.toLowerCase();
  return DIRECTORY.find((u) => u.user === key);
}

export function intelFor(ip: string | undefined): IntelEntry | undefined {
  if (!ip) return undefined;
  return INTEL.find((i) => i.ip === ip);
}

export function isPrivileged(user: string | undefined): boolean {
  return directoryUser(user)?.privileged ?? false;
}

export function eventKeys(event: {
  srcIp?: string;
  dstIp?: string;
  user?: string;
  host?: string;
}): string[] {
  const keys = new Set<string>();
  const src = ipKey(event.srcIp);
  const dst = ipKey(event.dstIp);
  if (src) keys.add(src);
  if (dst) keys.add(dst);
  if (event.user) keys.add(`user:${event.user.toLowerCase()}`);
  if (event.host) {
    keys.add(`host:${event.host.toLowerCase()}`);
    const asset = assetByHost(event.host);
    const hostIp = asset ? ipKey(asset.ip) : null;
    if (hostIp) keys.add(hostIp);
  }
  for (const ip of [event.srcIp, event.dstIp]) {
    const asset = assetByIp(ip);
    if (asset) keys.add(`host:${asset.hostname.toLowerCase()}`);
  }
  return [...keys];
}

export function ipKey(ip: string | undefined): string | null {
  if (!ip || INFRA.has(ip)) return null;
  return `ip:${ip}`;
}

export function bareUser(user: string): string {
  const parts = user.split(/[/\\]/);
  return (parts[parts.length - 1] || user).toLowerCase();
}
