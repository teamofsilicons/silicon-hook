/** The app's mark (lib/app-logo.ts) in the text colour, and its full name. Plain SVG, shared by every page. */
import { appConfig } from "@/lib/app.config";
import { LOGO_MARK } from "@/lib/app-logo";

export function AppGlyph({ size = 22 }: { size?: number }) {
  return <svg viewBox={LOGO_MARK.viewBox} width={size} height={size} aria-hidden="true" focusable="false" dangerouslySetInnerHTML={{ __html: LOGO_MARK.body }} />;
}

export const BRAND_NAME = `${appConfig.brandPrefix} ${appConfig.name}`;
