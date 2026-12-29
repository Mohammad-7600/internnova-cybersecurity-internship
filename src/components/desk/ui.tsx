import type { ReactNode } from "react";
import type { Severity } from "@/lib/soc/types";

const TAG: Record<Severity, string> = {
  critical: "bg-signal text-surface",
  high: "bg-signal-soft text-signal",
  medium: "bg-amber-soft text-amber",
  low: "bg-ok-soft text-ok",
};

export function SeverityTag({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex items-center px-2 py-1 font-mono text-xs uppercase tracking-wider ${TAG[severity]}`}>
      {severity}
    </span>
  );
}

export function Panel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return <section className={`border border-line bg-surface ${className}`}>{children}</section>;
}

export function Meter({
  value,
  max,
  tone,
}: {
  value: number;
  max: number;
  tone: Severity;
}) {
  const width = `${max === 0 ? 0 : (value / max) * 100}%`;
  const bar =
    tone === "critical" || tone === "high" ? "bg-signal" : tone === "medium" ? "bg-amber" : "bg-ok";
  return (
    <div className="h-2 bg-line">
      <div className={`h-2 ${bar}`} style={{ width }} />
    </div>
  );
}
