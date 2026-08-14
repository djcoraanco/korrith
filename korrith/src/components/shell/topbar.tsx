"use client";

import * as React from "react";
import { Search, Sun, Moon, ChevronsUpDown, LogOut, Check } from "lucide-react";
import { useTheme } from "next-themes";

import { initials } from "@/lib/utils";
import { signOutAction } from "@/lib/actions";
import { setProfileAction } from "@/app/(dashboard)/profile-actions";
import { useNavLoading } from "@/components/loader/nav-loading";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

type ProfileOption = { id: string; name: string; logo: string | null };

type TopBarProps = {
  profiles: ProfileOption[];
  activeProfileId: string;
  user: { name: string | null; email: string; role: string };
  build: string;
  meta: { region: string; uptime: string };
};

// Top bar: profile selector, meta strip, estate search, theme toggle, account
// menu. Every color resolves to a token.
export function TopBar({ profiles, activeProfileId, user, build, meta }: TopBarProps) {
  const { resolvedTheme, setTheme } = useTheme();
  const nav = useNavLoading();
  const [mounted, setMounted] = React.useState(false);
  React.useEffect(() => setMounted(true), []);
  const isDark = mounted ? resolvedTheme === "dark" : true;
  const display = user.name || user.email;

  const active = profiles.find((p) => p.id === activeProfileId) ?? profiles[0];

  const metaItems: [string, string][] = [
    ["uptime", meta.uptime],
    ["region", meta.region],
    ["build", build],
  ];

  return (
    <header
      className="flex items-center gap-3 px-5"
      style={{ height: 56, borderBottom: "1px solid var(--k-line)" }}
    >
      {/* Profile selector: switch the active white-label profile (the estate or
          a client). Selecting one sets the cookie via a server action and the
          shell re-renders with the matching brand mark. */}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            className="flex items-center gap-2 px-2.5 py-1.5"
            style={{ border: "1px solid var(--k-line)", background: "var(--k-panel)" }}
            aria-label="Switch profile"
          >
            <span style={{ width: 6, height: 6, background: "var(--k-blue)" }} />
            <span className="max-w-[160px] truncate" style={{ fontSize: 13, color: "var(--k-text)" }}>
              {active?.name ?? "estate"}
            </span>
            <ChevronsUpDown size={13} color="var(--k-faint)" />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-56">
          <DropdownMenuLabel>Switch profile</DropdownMenuLabel>
          <DropdownMenuSeparator />
          {profiles.map((p) => (
            <DropdownMenuItem key={p.id} asChild>
              <form action={setProfileAction}>
                <input type="hidden" name="profileId" value={p.id} />
                <button
                  type="submit"
                  className="flex w-full items-center gap-2"
                  // Show the loader immediately with the target profile's mark and
                  // name during the switch. It clears when the new profile commits.
                  onClick={() => {
                    if (p.id !== activeProfileId) {
                      nav?.show({
                        name: p.name,
                        markKind: p.logo ? "client" : "korrith",
                        logo: p.logo,
                        showListening: p.id === "estate",
                      });
                    }
                  }}
                >
                  <Check
                    className="h-3.5 w-3.5"
                    style={{ opacity: p.id === activeProfileId ? 1 : 0 }}
                  />
                  <span className="truncate">{p.name}</span>
                </button>
              </form>
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>

      <div className="hidden lg:flex items-center font-mono" style={{ marginLeft: 4 }}>
        {metaItems.map((x, i) => (
          <div
            key={x[0]}
            className="flex items-center gap-2 px-4"
            style={{ borderLeft: i === 0 ? "none" : "1px solid var(--k-line)" }}
          >
            <span style={{ fontSize: 10, color: "var(--k-faint)" }}>{x[0]}</span>
            <span style={{ fontSize: 12, color: "var(--k-text)" }}>{x[1]}</span>
          </div>
        ))}
      </div>

      <div className="ml-auto flex items-center gap-2">
        <div
          className="hidden sm:flex items-center gap-2 px-3 py-1.5"
          style={{ border: "1px solid var(--k-line)", background: "var(--k-panel)", width: 200 }}
        >
          <Search size={14} color="var(--k-faint)" />
          <input
            className="w-full bg-transparent outline-none"
            style={{ fontSize: 13, color: "var(--k-text)" }}
            placeholder="search the estate"
            aria-label="Search the estate"
          />
        </div>

        <button
          onClick={() => setTheme(isDark ? "light" : "dark")}
          className="flex items-center justify-center"
          style={{ width: 32, height: 32, border: "1px solid var(--k-line)", background: "var(--k-panel)" }}
          aria-label="Toggle theme"
        >
          {isDark ? (
            <Sun size={15} color="var(--k-sub)" />
          ) : (
            <Moon size={15} color="var(--k-sub)" />
          )}
        </button>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              className="flex items-center justify-center font-mono"
              style={{
                width: 30,
                height: 30,
                background: "var(--k-blue)",
                color: "var(--k-on-blue)",
                fontSize: 12,
              }}
              aria-label="Account menu"
            >
              {initials(display)}
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-56">
            <DropdownMenuLabel>
              <div className="flex flex-col">
                <span className="truncate text-sm font-medium">{display}</span>
                <span className="truncate font-mono text-xs text-muted-foreground">
                  {user.email}
                </span>
                <span className="mt-1 font-mono text-[10px] uppercase text-muted-foreground">
                  {user.role}
                </span>
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem asChild className="text-destructive focus:text-destructive">
              <form action={signOutAction}>
                <button type="submit" className="flex w-full items-center gap-2">
                  <LogOut className="h-4 w-4" />
                  Sign out
                </button>
              </form>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>
  );
}
