import { redirect } from "next/navigation";

// The shell lives under /dashboard. The middleware guards it, so an
// unauthenticated visitor is bounced to /login from here.
export default function RootPage() {
  redirect("/dashboard");
}
