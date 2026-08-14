"use client";

import * as React from "react";
import Link from "next/link";

import { useNavLoading } from "@/components/loader/nav-loading";

/*
 * A Link that triggers the same full-page branded loader the sidebar uses, so
 * in-page navigations (a Layer 1 card arrow into a finding, "back to
 * cybersecurity" from a finding, the estate roll-up rows) feel identical to a
 * sidebar move instead of a silent jump. The loader hides itself when the new
 * route commits (NavLoadingProvider watches the pathname).
 */
export function NavLink({
  href,
  children,
  className,
  style,
  onClick,
  ...rest
}: {
  href: string;
  children: React.ReactNode;
  className?: string;
  style?: React.CSSProperties;
  onClick?: () => void;
} & React.ComponentProps<typeof Link>) {
  const nav = useNavLoading();
  return (
    <Link
      {...rest}
      href={href}
      className={className}
      style={style}
      onClick={() => {
        nav?.show();
        onClick?.();
      }}
    >
      {children}
    </Link>
  );
}
