export interface Scenario {
  id: string;
  name: string;
  kicker: string;
  blurb: string;
  raw: string;
}

function sshFail(hms: string, user: string, ip: string, port: number): string {
  return `Jan 12 ${hms} ssh-gw sshd[${2000 + port}]: Failed password for ${user} from ${ip} port ${port} ssh2`;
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

function locked(ts: string, host: string, user: string, file: string): string {
  return JSON.stringify({
    TimeCreated: ts,
    EventID: 11,
    Computer: host,
    User: `FINANCE\\${user}`,
    Image: "C:\\\\Windows\\\\System32\\\\cmd.exe",
    TargetFilename: file,
  });
}

function apache(ip: string, stamp: string, method: string, url: string, status: number, ua: string): string {
  return `${ip} - - [${stamp}] "${method} ${url} HTTP/1.1" ${status} 420 "-" "${ua}"`;
}

const ATTACK = "198.51.100.23";
const C2 = "198.51.100.77";
const SCAN = "203.0.113.50";
const SLOW = "203.0.113.90";
const OFFICE = "10.4.0.8";
const BASTION = "10.4.1.12";
const WEB = "10.4.8.20";
const FIN = "10.4.20.14";
const HR = "10.4.20.22";

const bastionUsers = ["root", "admin", "ubuntu", "oracle", "guest", "test", "backup", "j.okonkwo"];

const bastionFails = bastionUsers.map((user, i) =>
  sshFail(`03:${String(41 + Math.floor(i / 2)).padStart(2, "0")}:${String(5 + (i % 2) * 25).padStart(2, "0")}`, user, ATTACK, 51000 + i),
);

const lockedFiles = Array.from({ length: 14 }, (_, i) => {
  const second = String(i * 2).padStart(2, "0");
  return locked(
    `2027-01-12T03:54:${second}Z`,
    "WS-FIN-14",
    "j.okonkwo",
    `C:\\\\Users\\\\j.okonkwo\\\\Documents\\\\q1-pack-${i}.locked`,
  );
});

const beacon = Array.from({ length: 8 }, (_, i) =>
  zeek(`2027-01-12T03:${String(50 + i).padStart(2, "0")}:00Z`, FIN, 49000 + i, C2, 443),
);

const scanPorts = [21, 22, 25, 80, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200];
const scanLines = scanPorts.map((port, i) => {
  const second = String(i * 3).padStart(2, "0");
  return zeek(`2027-01-13T14:02:${second}Z`, SCAN, 40000 + i, WEB, port);
});

const slowBeacon = Array.from({ length: 8 }, (_, i) => {
  const minute = 2 + Math.floor((i * 45) / 60);
  const second = String((i * 45) % 60).padStart(2, "0");
  return zeek(`2027-01-14T11:${String(minute).padStart(2, "0")}:${second}Z`, HR, 47000 + i, SLOW, 443);
});

const tunnel = Array.from({ length: 8 }, (_, i) => {
  const label = `a8f3c1d09e7b4a6c${i}d2f1e0ab93c4d5e`;
  const second = String(i * 4).padStart(2, "0");
  return dns(`2027-01-14T11:04:${second}Z`, HR, `${label}.cdn-sync.example.net`);
});

const bastion = [
  "# Bastion night — synthetic lab capture",
  sshOk("03:05:11", "m.adebayo", OFFICE, 51200),
  ...bastionFails,
  sshOk("03:49:12", "j.okonkwo", ATTACK, 51402),
  zeek("2027-01-12T03:50:05Z", BASTION, 49122, FIN, 22),
  proc(
    "2027-01-12T03:51:18Z",
    "WS-FIN-14",
    "j.okonkwo",
    "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
    "powershell.exe -nop -w hidden -enc SQBFAFgA",
  ),
  dns("2027-01-12T03:52:02Z", FIN, "outlook.office.com"),
  proc(
    "2027-01-12T03:53:40Z",
    "WS-FIN-14",
    "j.okonkwo",
    "C:\\\\Windows\\\\System32\\\\vssadmin.exe",
    "vssadmin delete shadows /all /quiet",
  ),
  ...lockedFiles,
  ...beacon,
].join("\n");

const storefront = [
  "# Storefront probe — synthetic lab capture",
  "# host web-01",
  ...scanLines,
  apache(OFFICE, "13/Jan/2027:14:04:10 +0000", "GET", "/", 200, "Mozilla/5.0"),
  apache(SCAN, "13/Jan/2027:14:05:01 +0000", "GET", "/robots.txt", 404, "Nikto/2.5.0"),
  apache(SCAN, "13/Jan/2027:14:05:06 +0000", "GET", "/admin", 401, "Nikto/2.5.0"),
  apache(
    SCAN,
    "13/Jan/2027:14:05:22 +0000",
    "GET",
    "/admin/config.php?file=../../../../etc/passwd",
    200,
    "Nikto/2.5.0",
  ),
  apache(SCAN, "13/Jan/2027:14:06:02 +0000", "POST", "/uploads/img/shell.php", 200, "Mozilla/5.0"),
].join("\n");

const channel = [
  "# Slow channel — synthetic lab capture",
  ...slowBeacon,
  ...tunnel,
  dns("2027-01-14T11:06:00Z", HR, "intranet.example.net"),
].join("\n");

const quiet = [
  "# Quiet Monday — synthetic lab capture, should stay quiet",
  "# host web-01",
  sshOk("09:05:02", "a.khan", OFFICE, 52001, "14"),
  sshOk("09:12:18", "l.nunez", OFFICE, 52002, "14"),
  sshFail("09:14:01", "m.adebayo", OFFICE, 52010).replace("Jan 12", "Jan 14"),
  sshFail("09:14:20", "m.adebayo", OFFICE, 52011).replace("Jan 12", "Jan 14"),
  sshOk("09:14:44", "m.adebayo", OFFICE, 52012, "14"),
  apache(OFFICE, "14/Jan/2027:09:20:01 +0000", "GET", "/", 200, "Mozilla/5.0"),
  apache(OFFICE, "14/Jan/2027:09:21:40 +0000", "GET", "/finance", 200, "Mozilla/5.0"),
  apache(OFFICE, "14/Jan/2027:09:24:05 +0000", "GET", "/people", 200, "Mozilla/5.0"),
  dns("2027-01-14T09:15:00Z", FIN, "outlook.office.com"),
  dns("2027-01-14T09:16:12Z", HR, "intranet.example.net"),
  zeek("2027-01-14T09:18:00Z", FIN, 51500, WEB, 443),
  zeek("2027-01-14T09:18:11Z", FIN, 51501, WEB, 443),
  zeek("2027-01-14T09:22:40Z", FIN, 51502, WEB, 443),
  zeek("2027-01-14T09:31:05Z", FIN, 51503, WEB, 443),
].join("\n");

export const scenarios: Scenario[] = [
  {
    id: "bastion",
    name: "Bastion night",
    kicker: "Authentication + endpoint",
    blurb: "Guessed passwords, a login that sticks, then impact on a finance workstation.",
  raw: bastion,
  },
  {
    id: "storefront",
    name: "Storefront probe",
    kicker: "Web + network",
    blurb: "A scan, a traversal, and a script posted into the upload folder.",
    raw: storefront,
  },
  {
    id: "channel",
    name: "Slow channel",
    kicker: "DNS + beacon",
    blurb: "A steady callback and a run of oversized DNS labels from one laptop.",
    raw: channel,
  },
  {
    id: "quiet",
    name: "Quiet Monday",
    kicker: "True negative",
    blurb: "Ordinary sign-ins, a typo, and browsing. This capture should not page anyone.",
    raw: quiet,
  },
];

export const defaultScenario = scenarios[0];
