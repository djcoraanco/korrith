import type { VersionLogEntry } from "@prisma/client";
import { Bot, User, Workflow } from "lucide-react";

import { relativeTime } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

const changeVariant: Record<string, "default" | "secondary" | "outline"> = {
  major: "default",
  minor: "secondary",
  patch: "outline",
};

const authorIcon = {
  user: User,
  argus: Bot,
  automation: Workflow,
};

function AuthorBadge({ type, name }: { type: string; name: string | null }) {
  const Icon = authorIcon[type as keyof typeof authorIcon] ?? User;
  const label = name || (type === "argus" ? "Argus" : type);
  return (
    <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
      <Icon className="h-3.5 w-3.5" />
      {label}
    </span>
  );
}

export function VersionLogTimeline({
  entries,
  emptyLabel = "No entries yet.",
}: {
  entries: VersionLogEntry[];
  emptyLabel?: string;
}) {
  if (entries.length === 0) {
    return (
      <p className="py-8 text-center text-sm text-muted-foreground">
        {emptyLabel}
      </p>
    );
  }

  return (
    <ol className="relative space-y-6 border-l border-border pl-6">
      {entries.map((entry) => (
        <li key={entry.id} className="relative">
          <span className="absolute -left-[1.6rem] top-1.5 h-3 w-3 rounded-full border-2 border-background bg-primary" />
          <div className="flex flex-wrap items-center gap-2">
            <Badge
              variant={changeVariant[entry.changeType] ?? "secondary"}
              className="capitalize"
            >
              {entry.changeType}
            </Badge>
            <Badge variant="outline" className="capitalize">
              {entry.scope}
            </Badge>
            {entry.targetLabel ? (
              <span className="text-xs text-muted-foreground">
                {entry.targetLabel}
              </span>
            ) : null}
            <span className="ml-auto text-xs text-muted-foreground">
              {relativeTime(entry.createdAt)}
            </span>
          </div>
          <h3 className="mt-1.5 text-sm font-medium">{entry.title}</h3>
          {entry.description ? (
            <p className="mt-1 text-sm text-muted-foreground">
              {entry.description}
            </p>
          ) : null}
          <div className="mt-2">
            <AuthorBadge type={entry.authorType} name={entry.authorName} />
          </div>
        </li>
      ))}
    </ol>
  );
}
