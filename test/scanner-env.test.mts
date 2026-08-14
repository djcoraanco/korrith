/*
 * Scanner env test (runs under tsx; no browser, no DB, no network).
 *
 * The prod regression that this guards: a scanner child process was spawned with an
 * environment that did not preserve PATH (so the binary read as "not installed") and
 * with HOME / cache pointing at a location the non-root app user could not write (so a
 * write raised "permission denied"). This asserts that EVERY scanner env the runners
 * build always extends the full process environment (PATH preserved) and points the
 * writable overrides (HOME, TMPDIR, the scanner state/cache) at a real per-run
 * directory, never the system root and never a bare custom env.
 */
import { scannerEnv, scannerWorkdir } from "@/lib/agents/scan-run";
import { semgrepEnv } from "@/lib/agents/sast";
import { trivyMisconfigEnv } from "@/lib/agents/config-posture";

const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

function main() {
  // Ensure PATH is set in this process so the preservation assertions are meaningful.
  if (!process.env.PATH) process.env.PATH = "/usr/bin:/bin";
  const realPath = process.env.PATH;

  // 1) scannerEnv ALWAYS extends process.env: PATH is preserved and the overrides land.
  const e = scannerEnv({ HOME: "/tmp/x", FOO: "bar" });
  check(e.PATH === realPath, `scannerEnv must preserve PATH (got ${e.PATH})`);
  check(e.HOME === "/tmp/x" && e.FOO === "bar", "scannerEnv must apply the overrides");
  check(Object.keys(e).length >= Object.keys(process.env).length, "scannerEnv must extend, not replace, the process env");

  // 1a) Even an override map that omits PATH still yields an env WITH PATH (the prod
  //     bug was a bare custom env that dropped PATH).
  const e2 = scannerEnv({ HOME: "/tmp/y" });
  check(typeof e2.PATH === "string" && e2.PATH.length > 0, "a scanner env must never lack PATH");

  // 2) The Semgrep env: PATH preserved, HOME and all Semgrep state under the writable
  //    per-run dir (never the system root), metrics off.
  const { dir: sdir, cleanup: sclean } = scannerWorkdir("semgrep-");
  const se = semgrepEnv(sdir);
  check(se.PATH === realPath, "semgrepEnv must preserve PATH");
  check(se.HOME === sdir && sdir.startsWith("/") && sdir !== "/", `semgrepEnv HOME must be the writable per-run dir, got ${se.HOME}`);
  check(typeof se.SEMGREP_SETTINGS_FILE === "string" && se.SEMGREP_SETTINGS_FILE!.startsWith(sdir), "semgrep settings file must be under the writable dir");
  check(se.SEMGREP_VERSION_CACHE_PATH != null && se.SEMGREP_VERSION_CACHE_PATH.startsWith(sdir), "semgrep version cache must be under the writable dir");
  check(se.TMPDIR === sdir, "semgrep TMPDIR must be the writable dir");
  check(se.SEMGREP_SEND_METRICS === "off", "semgrep metrics must be off");
  sclean();

  // 3) The Trivy misconfiguration env: PATH preserved, HOME/TMPDIR writable, and the
  //    cache dir is the inherited TRIVY_CACHE_DIR (as the working SBOM runner uses) or a
  //    writable fallback, never an unwritable path.
  const { dir: tdir, cleanup: tclean } = scannerWorkdir("trivy-misconfig-");
  const priorCache = process.env.TRIVY_CACHE_DIR;
  process.env.TRIVY_CACHE_DIR = "/tmp/trivy-cache";
  const te = trivyMisconfigEnv(tdir);
  check(te.PATH === realPath, "trivyMisconfigEnv must preserve PATH");
  check(te.HOME === tdir && te.TMPDIR === tdir, "trivy misconfig HOME/TMPDIR must be the writable per-run dir");
  check(te.TRIVY_CACHE_DIR === "/tmp/trivy-cache", "trivy misconfig must inherit the image TRIVY_CACHE_DIR (same as SBOM)");
  // With no inherited cache dir, it falls back to a writable path under the run dir.
  delete process.env.TRIVY_CACHE_DIR;
  const te2 = trivyMisconfigEnv(tdir);
  check(typeof te2.TRIVY_CACHE_DIR === "string" && te2.TRIVY_CACHE_DIR!.startsWith(tdir), "trivy misconfig cache must fall back to a writable per-run path");
  if (priorCache === undefined) delete process.env.TRIVY_CACHE_DIR; else process.env.TRIVY_CACHE_DIR = priorCache;
  tclean();

  if (problems.length) {
    console.error(`SCANNER-ENV FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Scanner-env OK: every scanner env extends the full process environment (PATH preserved, never a bare custom env), and HOME / TMPDIR / the scanner state and cache resolve to a writable per-run directory, never the system root.");
}

main();
