"use client";

import * as React from "react";
import { usePathname } from "next/navigation";

import { FullPageLoader } from "@/components/loader/full-page-loader";

/*
 * Instant navigation feedback. Shows the branded full-page loader the moment a
 * sidebar link or the profile selector is clicked, and hides it once the new
 * route or profile is committed. A minimum visible duration with a fade keeps
 * fast loads from flickering, and a safety timeout means it can never stick on.
 *
 * Commit detection: a route navigation changes the pathname; a profile switch
 * does not navigate (it revalidates), so the committed active profile id is
 * passed from the server and a change in it ends the loader. Pairs with
 * app/(dashboard)/loading.tsx, which covers slower server fetches.
 */

export type LoaderTarget = {
  name: string;
  markKind: "korrith" | "client";
  logo: string | null;
  showListening: boolean;
};

type NavLoadingApi = { show: (target?: LoaderTarget) => void };

const NavLoadingContext = React.createContext<NavLoadingApi | null>(null);

export function useNavLoading(): NavLoadingApi | null {
  return React.useContext(NavLoadingContext);
}

const MIN_VISIBLE_MS = 300;
const SAFETY_MS = 8000;
const FADE_MS = 260;

export function NavLoadingProvider({
  current,
  activeId,
  children,
}: {
  current: LoaderTarget;
  activeId: string;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const [mounted, setMounted] = React.useState(false);
  const [visible, setVisible] = React.useState(false);
  const [target, setTarget] = React.useState<LoaderTarget>(current);

  const onRef = React.useRef(false);
  const shownAtRef = React.useRef(0);
  const safetyRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const hideRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const unmountRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearTimers = React.useCallback(() => {
    if (safetyRef.current) clearTimeout(safetyRef.current);
    if (hideRef.current) clearTimeout(hideRef.current);
    if (unmountRef.current) clearTimeout(unmountRef.current);
  }, []);

  const hide = React.useCallback(() => {
    if (!onRef.current) return;
    const elapsed = Date.now() - shownAtRef.current;
    const wait = Math.max(0, MIN_VISIBLE_MS - elapsed);
    if (hideRef.current) clearTimeout(hideRef.current);
    hideRef.current = setTimeout(() => {
      onRef.current = false;
      setVisible(false);
      if (safetyRef.current) clearTimeout(safetyRef.current);
      if (unmountRef.current) clearTimeout(unmountRef.current);
      unmountRef.current = setTimeout(() => setMounted(false), FADE_MS);
    }, wait);
  }, []);

  const show = React.useCallback((next?: LoaderTarget) => {
    clearTimers();
    setTarget(next ?? current);
    onRef.current = true;
    shownAtRef.current = Date.now();
    setMounted(true);
    // Next paint flips opacity to 1 for the fade-in.
    requestAnimationFrame(() => setVisible(true));
    safetyRef.current = setTimeout(() => hide(), SAFETY_MS);
  }, [clearTimers, current, hide]);

  // Route committed: the pathname changed. Skip the initial mount.
  const firstPath = React.useRef(true);
  React.useEffect(() => {
    if (firstPath.current) {
      firstPath.current = false;
      return;
    }
    hide();
  }, [pathname, hide]);

  // Profile switch committed: the server-passed active id changed.
  const firstId = React.useRef(true);
  React.useEffect(() => {
    if (firstId.current) {
      firstId.current = false;
      return;
    }
    hide();
  }, [activeId, hide]);

  React.useEffect(() => () => clearTimers(), [clearTimers]);

  return (
    <NavLoadingContext.Provider value={{ show }}>
      {children}
      {mounted ? (
        <div
          data-nav-loader=""
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 9999,
            opacity: visible ? 1 : 0,
            transition: `opacity ${FADE_MS}ms ease`,
            pointerEvents: visible ? "auto" : "none",
          }}
        >
          <FullPageLoader
            name={target.name}
            markKind={target.markKind}
            logo={target.logo}
            showListening={target.showListening}
          />
        </div>
      ) : null}
    </NavLoadingContext.Provider>
  );
}
