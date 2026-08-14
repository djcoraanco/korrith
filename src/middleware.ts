import NextAuth from "next-auth";
import { authConfig } from "@/auth.config";

// The middleware enforces that every page sits behind an authenticated session.
// It uses the edge safe config only, so no database code runs here.
export default NextAuth(authConfig).auth;

export const config = {
  // Run on everything except Next internals and static assets.
  matcher: ["/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)"],
};
