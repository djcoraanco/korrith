import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDateTime(date: Date | string) {
  const d = typeof date === "string" ? new Date(date) : date;
  return new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(d);
}

// Human label for a TLS certificate's expiry, from its notAfter date. Unlike
// relativeTime, which is for past events and reads a future date as "just now",
// this reports the real days to expiry, and an honest expired state for a past
// date. Matches the days-to-expiry the Transport card and the report show.
export function certExpiryLabel(date: Date | string): string {
  const d = typeof date === "string" ? new Date(date) : date;
  const days = Math.round((d.getTime() - Date.now()) / 86400000);
  if (days < 0) return `cert expired ${Math.abs(days)}d ago`;
  if (days === 0) return "cert expires today";
  return `cert expires in ${days}d`;
}

export function relativeTime(date: Date | string) {
  const d = typeof date === "string" ? new Date(date) : date;
  const diff = Date.now() - d.getTime();
  const minutes = Math.round(diff / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  return formatDateTime(d);
}

// A calendar-day relative label, UTC-based so it always agrees with a UTC date
// stamp (dateStamp uses toISOString). A finding first seen at any time on a given
// day reads the same "Nd ago" as its date, instead of rounding elapsed hours (which
// made two findings first seen on the same day read "1d ago" vs "2d ago" by their
// time-of-day). Used for the report "first seen" line.
export function relativeDayLabel(date: Date | string): string {
  const d = typeof date === "string" ? new Date(date) : date;
  const startUTC = (x: Date) => Date.UTC(x.getUTCFullYear(), x.getUTCMonth(), x.getUTCDate());
  const days = Math.floor((startUTC(new Date()) - startUTC(d)) / 86_400_000);
  if (days <= 0) return "today";
  if (days < 30) return `${days}d ago`;
  return formatDateTime(d);
}

export function initials(value: string) {
  return value
    .split(/[\s@.]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? "")
    .join("");
}
