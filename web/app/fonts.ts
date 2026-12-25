/**
 * Allo, the one face of every Silicon product (Josh Puckett, SIL OFL 1.1, assets/fonts/allo/OFL.txt). The full variable
 * font is 490 KB; these are cuts of it with roundness 20 (what Silicon UI draws), weights 400 to 600 and every optical
 * size. The main cut is preloaded; the extended one is fetched only when a name on the page needs its letters.
 * README.md has the recipe. A new cut gets a new file name.
 */
import localFont from "next/font/local";

const allo = localFont({
  src: "../assets/fonts/allo/allo-latin.woff2",
  weight: "400 600",
  variable: "--font-allo",
  display: "swap",
});

const alloExtended = localFont({
  src: "../assets/fonts/allo/allo-latin-ext.woff2",
  weight: "400 600",
  variable: "--font-allo-ext",
  display: "swap",
  preload: false,
  adjustFontFallback: false,
  declarations: [{ prop: "unicode-range", value: "U+0100-0130, U+0132-0151, U+0154-024F, U+1E00-1EFF" }],
});

export const fontVariables = `${allo.variable} ${alloExtended.variable}`;
