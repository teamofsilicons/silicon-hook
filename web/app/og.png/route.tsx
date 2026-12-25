/**
 * GET /og.png: the app's Open Graph image (1200 by 630): the mark and name, the landing page's headline (its second line
 * in blue) and the tagline, on the site's paper. Everything comes from lib/app.config.ts, so it is drawn once at build
 * time. The faces are read from assets/og (TrueType: next/og cannot read the site's WOFF2 files; Allo, SIL OFL 1.1).
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { ImageResponse } from "next/og";
import { appConfig } from "@/lib/app.config";
import { markSvg, svgDataUri } from "@/lib/brand-svg";

export const dynamic = "force-static";

const PAPER = "#FCFCFC";
const INK = "#1B1B1B";
const SECONDARY = "#505050";
const BLUE = "#3460F0";

const fonts = (async () => {
  const dir = join(process.cwd(), "assets", "og");
  const [regular, title] = await Promise.all(["Allo-Regular.ttf", "Allo-Title.ttf"].map(name => readFile(join(dir, name))));
  return [
    { name: "Allo", data: regular, weight: 400 as const, style: "normal" as const },
    { name: "Allo", data: title, weight: 600 as const, style: "normal" as const },
  ];
})();

const name = appConfig.brandPrefix ? `${appConfig.brandPrefix} ${appConfig.name}` : appConfig.name;

export async function GET() {
  const [first, second] = appConfig.landing.headline.split("\n");
  return new ImageResponse(
    (
      <div style={{ width: "100%", height: "100%", display: "flex", flexDirection: "column", justifyContent: "space-between", padding: "84px 96px", backgroundColor: PAPER, color: INK, fontFamily: "Allo" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 18, fontWeight: 600, fontSize: 34 }}>
          {/* eslint-disable-next-line @next/next/no-img-element -- next/og draws plain elements */}
          <img src={svgDataUri(markSvg())} width={56} height={56} alt="" style={{ borderRadius: 12 }} />
          <span>{name}</span>
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 28, maxWidth: 1000 }}>
          <div style={{ display: "flex", flexDirection: "column", fontWeight: 600, fontSize: 80, lineHeight: 1.08, letterSpacing: -3 }}><span>{first}</span><span style={{ color: BLUE }}>{second}</span></div>
          <div style={{ fontSize: 30, color: SECONDARY, lineHeight: 1.35 }}>{appConfig.tagline}</div>
        </div>
        <div style={{ display: "flex" }} />
      </div>
    ),
    { width: 1200, height: 630, fonts: await fonts, headers: { "Cache-Control": "public, max-age=3600, stale-while-revalidate=86400" } },
  );
}
