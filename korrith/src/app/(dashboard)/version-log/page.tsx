import type { ChangeType, LogScope, TargetType } from "@prisma/client";

import { requireOperator } from "@/lib/tenant";
import { listVersionLogEntries } from "@/lib/version-log";
import { PageHeader } from "@/components/shell/page-header";
import { Card, CardContent } from "@/components/ui/card";
import { VersionLogTimeline } from "@/components/version-log/timeline";
import { VersionLogFilterBar } from "@/components/version-log/filter-bar";

const scopes: LogScope[] = ["platform", "module", "client", "website"];
const targets: TargetType[] = ["platform", "module", "client", "website"];
const types: ChangeType[] = ["major", "minor", "patch"];

function coerce<T extends string>(value: string | undefined, allowed: T[]): T | undefined {
  return value && allowed.includes(value as T) ? (value as T) : undefined;
}

export default async function VersionLogPage({
  searchParams,
}: {
  searchParams: Promise<{ scope?: string; target?: string; type?: string }>;
}) {
  const tenant = await requireOperator();
  const sp = await searchParams;

  const filters = {
    scope: coerce(sp.scope, scopes),
    targetType: coerce(sp.target, targets),
    changeType: coerce(sp.type, types),
  };

  const entries = await listVersionLogEntries(tenant.orgId, filters, 200);

  return (
    <div>
      <PageHeader
        title="Version Log"
        description="A platform wide changelog and audit trail. Every meaningful update anywhere in Korrith records an entry."
      />

      <Card>
        <CardContent className="space-y-6 p-6">
          <VersionLogFilterBar />
          <VersionLogTimeline
            entries={entries}
            emptyLabel="No entries match these filters."
          />
        </CardContent>
      </Card>
    </div>
  );
}
