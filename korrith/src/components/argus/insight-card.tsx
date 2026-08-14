import type { Insight } from "@prisma/client";
import { AlertTriangle, ShieldAlert, ArrowRight, Activity } from "lucide-react";

import { cn, relativeTime } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

const severityMeta: Record<
  string,
  { label: string; icon: typeof AlertTriangle; variant: "destructive" | "warning" | "default" | "success" }
> = {
  critical: { label: "Critical", icon: ShieldAlert, variant: "destructive" },
  high: { label: "High", icon: AlertTriangle, variant: "destructive" },
  medium: { label: "Watch", icon: AlertTriangle, variant: "warning" },
  low: { label: "Action", icon: ArrowRight, variant: "default" },
  info: { label: "Signal", icon: Activity, variant: "success" },
};

export function InsightCard({ insight, action }: { insight: Insight; action?: React.ReactNode }) {
  const meta = severityMeta[insight.severity] ?? severityMeta.medium;
  const Icon = meta.icon;

  return (
    <div className={cn("border bg-card p-4", insight.status === "resolved" && "opacity-60")}>
      <div className="flex items-center gap-2">
        <Badge variant={meta.variant} className="gap-1">
          <Icon className="h-3 w-3" />
          {meta.label}
        </Badge>
        <Badge variant="secondary" className="capitalize">
          {insight.status}
        </Badge>
        <span className="ml-auto font-mono text-xs text-muted-foreground">
          {insight.sourceAgent} · {relativeTime(insight.createdAt)}
        </span>
      </div>
      <h3 className="mt-2 text-sm font-medium">{insight.title}</h3>
      {insight.recommendation ? (
        <p className="mt-1 text-sm text-muted-foreground">{insight.recommendation}</p>
      ) : null}
      {action ? <div className="mt-3 flex items-center gap-2">{action}</div> : null}
    </div>
  );
}
