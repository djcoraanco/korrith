import { getModule } from "@/lib/modules/registry";
import { PageHeader } from "@/components/shell/page-header";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

const capabilityLabels: Record<string, string> = {
  writesVersionLog: "Writes to the Version Log",
  emitsEvents: "Emits platform events",
  receivesEvents: "Reacts to platform events",
  surfacesToArgus: "Surfaces data to Argus",
};

// Stub modules render through here. They already follow the module contract:
// they read their definition from the central registry and declare their
// capabilities, so filling them in later is additive, not a rewrite.
export function ModulePlaceholder({ moduleId }: { moduleId: string }) {
  const mod = getModule(moduleId);
  if (!mod) return null;

  const Icon = mod.icon;
  const capabilities = Object.entries(mod.capabilities).filter(
    ([, on]) => on
  );

  return (
    <div>
      <PageHeader title={mod.label} description={mod.description}>
        <Badge variant="outline">On the roadmap</Badge>
      </PageHeader>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-md bg-accent text-accent-foreground">
                <Icon className="h-5 w-5" />
              </div>
              <div>
                <CardTitle>{mod.label} workspace</CardTitle>
                <CardDescription>
                  This module is registered and wired into the shell. Its
                  workspace is on the roadmap.
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground">
            <p>
              Until then it stays decoupled from every other module. It shares
              the platform data layer, the Version Log and the event bus, so the
              rest of the platform can already reference it.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Module contract</CardTitle>
            <CardDescription>What this module can do.</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="space-y-2 text-sm">
              {capabilities.map(([key]) => (
                <li key={key} className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-primary" />
                  {capabilityLabels[key] ?? key}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
