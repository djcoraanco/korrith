import fs from "node:fs";
import path from "node:path";

import { chromium } from "playwright-core";

/*
 * Print the report HTML to PDF with a headless Chromium. The browser is resolved
 * in a fixed order that works in every environment we run in: an explicit
 * PW_CHROMIUM (prod sets this to the system chromium; CI may point it at the
 * pre-installed build), a Playwright browsers directory, the sandbox's
 * /opt/pw-browsers, and finally a system chromium package (the production image
 * installs Alpine's chromium, since Playwright's glibc download cannot run on
 * musl). The HTML is set directly on the page (no self-HTTP, no auth round-trip)
 * and carries no external resources, so rendering needs no network.
 */

// A list of the candidate browser executables, in priority order. Exported so the
// smoke test can assert a browser is resolvable the same way the route resolves it.
export function chromiumCandidates(): string[] {
  const out: string[] = [];
  if (process.env.PW_CHROMIUM) out.push(process.env.PW_CHROMIUM);
  // Playwright browsers directories (the download approach), if one is present.
  for (const root of [process.env.PLAYWRIGHT_BROWSERS_PATH, "/opt/pw-browsers"]) {
    if (!root) continue;
    try {
      for (const dir of fs.readdirSync(root)) {
        if (!/^chromium(_headless_shell)?-\d/.test(dir)) continue;
        for (const rel of ["chrome-linux/chrome", "chrome-linux/headless_shell", "chrome-linux64/chrome"]) {
          out.push(path.join(root, dir, rel));
        }
      }
    } catch {
      // directory absent; ignore
    }
  }
  // System chromium (Alpine package installs /usr/bin/chromium-browser; Debian
  // and newer Alpine also expose /usr/bin/chromium).
  out.push("/usr/bin/chromium-browser", "/usr/bin/chromium", "/usr/lib/chromium/chrome", "/usr/bin/google-chrome");
  return out;
}

export function findChromium(): string | undefined {
  for (const candidate of chromiumCandidates()) {
    try {
      if (candidate && fs.existsSync(candidate)) return candidate;
    } catch {
      // unreadable path; try the next
    }
  }
  return undefined;
}

export async function htmlToPdf(html: string): Promise<Uint8Array> {
  const executablePath = findChromium();
  if (!executablePath) {
    throw new Error(
      "No Chromium executable found for the PDF export. Set PW_CHROMIUM to a chromium binary, or install the system 'chromium' package. Checked: " +
        chromiumCandidates().join(", ")
    );
  }
  const browser = await chromium.launch({ executablePath, args: ["--no-sandbox", "--disable-dev-shm-usage"] });
  try {
    const page = await browser.newPage();
    await page.setContent(html, { waitUntil: "load" });
    const pdf = await page.pdf({
      format: "A4",
      printBackground: true,
      margin: { top: "0", right: "0", bottom: "0", left: "0" },
    });
    // Copy into a plain ArrayBuffer-backed view so it satisfies BodyInit/BlobPart.
    const out = new Uint8Array(pdf.byteLength);
    out.set(pdf);
    return out;
  } finally {
    await browser.close();
  }
}
