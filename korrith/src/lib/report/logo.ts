import fs from "node:fs";
import path from "node:path";

/*
 * The real Korrith brand marks for the PDF report, base64-embedded so the
 * standalone document renders them with no network request. The light mark
 * (white) sits on the dark cover; the dark mark (full colour) sits on the light
 * body pages and footers, so the logo always contrasts the page it is on. These
 * are the same assets the app shell uses (public/brand), not a placeholder.
 * Read once and cached; an empty string when an asset is missing so the renderer
 * can fall back to the drawn mark.
 */

let cache: { light: string; dark: string } | null = null;
let logoCache: { light: string; dark: string } | null = null;

function dataUri(file: string): string {
  try {
    const p = path.join(process.cwd(), "public", "brand", file);
    const buf = fs.readFileSync(p);
    return `data:image/png;base64,${buf.toString("base64")}`;
  } catch {
    return "";
  }
}

// The compact square brand MARK (the K-shield symbol). Used for the small footer/inline marks where a wide
// wordmark would not fit. light = white mark (for the dark cover), dark = full-colour mark (for light pages).
export function brandMarks(): { light: string; dark: string } {
  if (!cache) cache = { light: dataUri("icon-white.png"), dark: dataUri("icon-color.png") };
  return cache;
}

// The full Korrith wordmark LOGO (the symbol plus the "Korrith" wordmark and tagline), the real brand
// asset in public/brand. The white variant (logo-white.png) is the COVER mark, light-on-dark; the colour
// variant (logo-color.png) is the BODY mark, dark-on-light. An empty string when the asset is missing so
// the renderer falls back to the compact mark.
export function brandLogos(): { light: string; dark: string } {
  if (!logoCache) logoCache = { light: dataUri("logo-white.png"), dark: dataUri("logo-color.png") };
  return logoCache;
}
