"use client";

import { useRouter, useSearchParams } from "next/navigation";

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Button } from "@/components/ui/button";

const scopeOptions = ["platform", "module", "client", "website"];
const targetOptions = ["platform", "module", "client", "website"];
const typeOptions = ["major", "minor", "patch"];

const ALL = "all";

// Filters the timeline by scope, target and type. State lives in the URL so the
// view is shareable and the server component can read it directly.
export function VersionLogFilterBar() {
  const router = useRouter();
  const params = useSearchParams();

  const scope = params.get("scope") ?? ALL;
  const target = params.get("target") ?? ALL;
  const type = params.get("type") ?? ALL;

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params.toString());
    if (value === ALL) {
      next.delete(key);
    } else {
      next.set(key, value);
    }
    router.push(`/version-log?${next.toString()}`);
  }

  const hasFilters = scope !== ALL || target !== ALL || type !== ALL;

  return (
    <div className="flex flex-wrap items-center gap-2">
      <FilterSelect
        label="Scope"
        value={scope}
        options={scopeOptions}
        onChange={(v) => setParam("scope", v)}
      />
      <FilterSelect
        label="Target"
        value={target}
        options={targetOptions}
        onChange={(v) => setParam("target", v)}
      />
      <FilterSelect
        label="Type"
        value={type}
        options={typeOptions}
        onChange={(v) => setParam("type", v)}
      />
      {hasFilters ? (
        <Button variant="ghost" size="sm" onClick={() => router.push("/version-log")}>
          Clear
        </Button>
      ) : null}
    </div>
  );
}

function FilterSelect({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: string[];
  onChange: (value: string) => void;
}) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger className="h-9 w-[150px] capitalize">
        <SelectValue placeholder={label} />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value={ALL}>{`All ${label.toLowerCase()}s`}</SelectItem>
        {options.map((o) => (
          <SelectItem key={o} value={o} className="capitalize">
            {o}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
