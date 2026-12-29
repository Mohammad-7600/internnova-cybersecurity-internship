const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function fmtTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
}

export function fmtStamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${fmtTime(iso)} UTC`;
}

export function kindLabel(kind: string): string {
  if (kind === "auth") return "Auth";
  if (kind === "endpoint") return "Endpoint";
  if (kind === "network") return "Network";
  if (kind === "web") return "Web";
  if (kind === "dns") return "DNS";
  return kind;
}
