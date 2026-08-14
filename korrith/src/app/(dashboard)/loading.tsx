import { FullPageLoader } from "@/components/loader/full-page-loader";

/*
 * Route-transition fallback. This must be synchronous and lightweight: an async
 * loading UI that awaits auth or the database makes the Suspense fallback itself
 * suspend, which thrashes the boundary and flickers the page. So it renders a
 * generic branded loader; the client overlay (NavLoadingProvider) already shows
 * the profile-specific mark instantly on click and stays up until the route
 * commits, so the profile branding is never lost.
 */
export default function DashboardLoading() {
  return <FullPageLoader name="" markKind="korrith" logo={null} showListening={false} />;
}
