import { scenarios } from "./scenarios.ts";

export interface Attack {
  id: string;
  name: string;
  mitre: string;
  blurb: string;
  expect: string[];
  raw: string;
}

function sshFail(hms: string, user: string, ip: string, port: number, day = "12"): string {
  return `Jan ${day} ${hms} ssh-gw sshd[${2000 + port}]: Failed password for ${user} from ${ip} port ${port} ssh2`;
}

function sshOk(hms: string, user: string, ip: string, port: number, day = "12"): string {
  return `Jan ${day} ${hms} ssh-gw sshd[${3000 + port}]: Accepted password for ${user} from ${ip} port ${port} ssh2`;
}

function zeek(ts: string, src: string, sport: number, dst: string, dport: number): string {
  return `${ts} C${sport} ${src} ${sport} ${dst} ${dport} tcp`;
}

function dns(ts: string, src: string, query: string): string {
  return `${ts},dns,${src},8.8.8.8,${query}`;
}

function proc(ts: string, host: string, user: string, image: string, command: string): string {
  return JSON.stringify({
    TimeCreated: ts,
    EventID: 1,
    Computer: host,
    User: `FINANCE\\${user}`,
    Image: image,
    CommandLine: command,
  });
}

function locked(ts: string, file: string): string {
  return JSON.stringify({
    TimeCreated: ts,
    EventID: 11,
    Computer: "WS-FIN-14",
    User: "FINANCE\\j.okonkwo",
    Image: "C:\\\\Windows\\\\System32\\\\cmd.exe",
    TargetFilename: file,
  });
}

function apache(ip: string, stamp: string, method: string, url: string, status: number, ua: string): string {
  return `${ip} - - [${stamp}] "${method} ${url} HTTP/1.1" ${status} 420 "-" "${ua}"`;
}

const HOSTILE = "198.51.100.23";
const C2 = "198.51.100.77";
const SCAN = "203.0.113.50";
const OFFICE = "10.4.0.8";
const FIN = "10.4.20.14";
const HR = "10.4.20.22";
const WEB = "10.4.8.20";

const chain = scenarios.find((item) => item.id === "bastion");

export const attacks: Attack[] = [
  {
    id: "brute",
    name: "Password guessing",
    mitre: "T1110.001",
    blurb: "One address fails the same SSH account eight times in a minute.",
    expect: ["AUTH-001"],
    raw: Array.from({ length: 8 }, (_, i) => sshFail(`03:41:${String(i).padStart(2, "0")}`, "root", HOSTILE, 51000 + i)).join("\n"),
  },
  {
    id: "spray",
    name: "Password spray",
    mitre: "T1110.003",
    blurb: "One address tries one password against six different accounts.",
    expect: ["AUTH-002"],
    raw: ["root", "admin", "ubuntu", "oracle", "guest", "test"]
      .map((user, i) => sshFail(`03:42:${String(i * 5).padStart(2, "0")}`, user, HOSTILE, 52000 + i))
      .join("\n"),
  },
  {
    id: "valid",
    name: "Login after failures",
    mitre: "T1078",
    blurb: "Five misses, then a success from an address on the lab intel list.",
    expect: ["AUTH-003", "AUTH-005"],
    raw: [
      ...Array.from({ length: 5 }, (_, i) => sshFail(`03:10:${String(i * 8).padStart(2, "0")}`, "j.okonkwo", HOSTILE, 53000 + i)),
      sshOk("03:12:00", "j.okonkwo", HOSTILE, 53020),
    ].join("\n"),
  },
  {
    id: "offhours",
    name: "Overnight privileged login",
    mitre: "T1078.003",
    blurb: "The backup service account signs in at 02:10 UTC.",
    expect: ["AUTH-004"],
    raw: sshOk("02:10:00", "svc-backup", OFFICE, 22),
  },
  {
    id: "powershell",
    name: "Encoded PowerShell",
    mitre: "T1059.001",
    blurb: "A finance workstation starts PowerShell with an encoded command.",
    expect: ["END-001"],
    raw: proc(
      "2027-01-12T04:01:00Z",
      "WS-FIN-14",
      "j.okonkwo",
      "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
      "powershell.exe -nop -w hidden -enc SQBFAFgA",
    ),
  },
  {
    id: "shadow",
    name: "Shadow copy deletion",
    mitre: "T1490",
    blurb: "vssadmin deletes every volume shadow copy on the workstation.",
    expect: ["END-002"],
    raw: proc(
      "2027-01-12T04:02:00Z",
      "WS-FIN-14",
      "j.okonkwo",
      "C:\\\\Windows\\\\System32\\\\vssadmin.exe",
      "vssadmin delete shadows /all /quiet",
    ),
  },
  {
    id: "encrypt",
    name: "Encryption-style filenames",
    mitre: "T1486",
    blurb: "Twelve documents are rewritten with a .locked extension in a few seconds.",
    expect: ["END-003"],
    raw: Array.from({ length: 12 }, (_, i) =>
      locked(`2027-01-12T04:03:${String(i).padStart(2, "0")}Z`, `C:\\\\Users\\\\j.okonkwo\\\\Documents\\\\file-${i}.locked`),
    ).join("\n"),
  },
  {
    id: "scan",
    name: "Port scan",
    mitre: "T1046",
    blurb: "An external address touches twelve ports on the web server.",
    expect: ["NET-001"],
    raw: [21, 22, 25, 80, 443, 445, 3306, 3389, 5432, 5900, 8080, 8443]
      .map((port, i) => zeek(`2027-01-12T04:10:${String(i * 2).padStart(2, "0")}Z`, SCAN, 40000 + i, WEB, port))
      .join("\n"),
  },
  {
    id: "beacon",
    name: "Timed callback",
    mitre: "T1071",
    blurb: "The finance workstation calls the same address every 60 seconds.",
    expect: ["NET-002"],
    raw: Array.from({ length: 6 }, (_, i) =>
      zeek(`2027-01-12T05:${String(i).padStart(2, "0")}:00Z`, FIN, 49000 + i, C2, 443),
    ).join("\n"),
  },
  {
    id: "traversal",
    name: "Path traversal",
    mitre: "T1190",
    blurb: "A request asks the site to read /etc/passwd through a file parameter.",
    expect: ["WEB-001"],
    raw: [
      "# host web-01",
      apache(SCAN, "12/Jan/2027:06:01:00 +0000", "GET", "/download?file=../../../../etc/passwd", 200, "Mozilla/5.0"),
    ].join("\n"),
  },
  {
    id: "scanner",
    name: "Web scanner",
    mitre: "T1595",
    blurb: "A request arrives with a Nikto user agent.",
    expect: ["WEB-002"],
    raw: ["# host web-01", apache(SCAN, "12/Jan/2027:06:02:00 +0000", "GET", "/robots.txt", 404, "Nikto/2.5.0")].join("\n"),
  },
  {
    id: "webshell",
    name: "Script upload",
    mitre: "T1505.003",
    blurb: "A POST writes shell.php under the upload path and the server accepts it.",
    expect: ["WEB-003"],
    raw: ["# host web-01", apache(SCAN, "12/Jan/2027:06:03:00 +0000", "POST", "/uploads/img/shell.php", 200, "Mozilla/5.0")].join(
      "\n",
    ),
  },
  {
    id: "dns",
    name: "Odd DNS labels",
    mitre: "T1071.004",
    blurb: "One laptop asks for eight unusually long names under the same zone.",
    expect: ["DNS-001"],
    raw: Array.from({ length: 8 }, (_, i) => {
      const label = `a8f3c1d09e7b4a6c8d2f1e0ab93c4${i}`;
      return dns(`2027-01-12T06:04:${String(i * 4).padStart(2, "0")}Z`, HR, `${label}.cdn-sync.example.net`);
    }).join("\n"),
  },
  {
    id: "benign",
    name: "Ordinary morning",
    mitre: "None",
    blurb: "Two normal sign-ins and a typo. This must stay quiet.",
    expect: [],
    raw: [
      sshOk("09:05:02", "a.khan", OFFICE, 52001, "14"),
      sshFail("09:14:01", "m.adebayo", OFFICE, 52010, "14"),
      sshOk("09:14:44", "m.adebayo", OFFICE, 52012, "14"),
    ].join("\n"),
  },
  {
    id: "chain",
    name: "Full intrusion chain",
    mitre: "Multi",
    blurb: "Guessing, a stolen login, endpoint impact, and a beacon, as one capture.",
    expect: ["AUTH-001", "AUTH-002", "AUTH-003", "AUTH-005", "END-001", "END-002", "END-003", "NET-002"],
    raw: chain?.raw ?? "",
  },
];
