/**
 * A Silicon's pixel avatar, drawn from its permanent uuid exactly as Silicon Accounts draws it by default (its
 * web/lib/silicon-avatar.ts, MIT): one of eight creatures on a 16 by 16 grid, in one of fifteen palettes, with a few light
 * pixels around it and two eyes. A Silicon whose Carbon chose another picture there still shows this one here: apps are
 * not told about it. Keep the numbers as they are, or Silicons change face between the two sites.
 */
type Hsl = [number, number, number];
type Rgb = [number, number, number];

const SIZE = 16;
/** "#" body, "o" a paler pixel, "E" an eye. */
const FORMS: Record<string, string[]> = {
  walker: ["#.#######..", "#########..", "#########..", "###########", "#EE#EE#####", "##########.", "#########..", ".########..", ".##.##.##..", ".##.##.##..", ".##.##.###.", ".##.##..##."],
  cloud: ["..##.oooo...", ".#########..", "###########o", "#EE#EE#####o", "############", ".##########o", "..########o.", "...######...", "....###.....", ".....oo....."],
  spark: ["....o#o....", "....##o....", "..#######o.", ".########o.", "o#EE#EE###o", "o#########o", "o#########o", "o########o.", ".o######o..", "...o##o....", "....##.....", "....#o.....", "....o......"],
  ghost: ["...####...", ".########.", "##########", "##EE##EE##", "##########", "##########", "##########", "##########", "##.####.##", "#...##...#"],
  drop: ["....##....", "....##....", "...####...", "..######..", ".########.", "##########", "##EE##EE##", "##########", "##########", ".########.", "..######.."],
  sprout: ["....##.##...", ".....###....", "......#.....", "...######...", "..########..", ".##########.", ".##EE##EE##.", ".##########.", ".##########.", "..########..", "...######..."],
  crystal: ["...######...", "..########..", ".##########.", "############", "###EE##EE###", ".##########.", "..########..", "...######...", "....####....", ".....##....."],
  bot: ["....oo....", ".....#....", ".....#....", ".########.", ".########.", ".#EE##EE#.", ".########.", "##########", ".########.", ".########.", "..##..##..", "..##..##.."],
};

/** Stops are [h, s, l]; the angle is the gradient's direction (0 is left to right, 90 top to bottom). */
const PALETTES: Record<string, { angle: number; stops: Hsl[] }> = {
  bloom: { angle: 45, stops: [[80, 68, 50], [330, 80, 66], [205, 75, 62]] },
  reef: { angle: 30, stops: [[205, 72, 56], [82, 65, 52], [355, 80, 62], [330, 80, 74]] },
  ember: { angle: 30, stops: [[195, 65, 52], [78, 62, 50], [20, 85, 58], [355, 85, 60], [330, 80, 76]] },
  sunset: { angle: 315, stops: [[44, 92, 55], [26, 92, 55], [325, 75, 68], [158, 72, 50]] },
  aurora: { angle: 60, stops: [[168, 70, 48], [215, 75, 62], [278, 62, 66], [322, 75, 70]] },
  candy: { angle: 90, stops: [[330, 85, 74], [18, 90, 72], [52, 90, 64], [150, 58, 62]] },
  orange: { angle: 45, stops: [[42, 95, 58], [25, 92, 56], [12, 85, 58]] },
  blue: { angle: 45, stops: [[196, 80, 60], [214, 78, 58], [234, 68, 66]] },
  green: { angle: 45, stops: [[86, 66, 50], [118, 48, 52], [150, 55, 46]] },
  pink: { angle: 45, stops: [[348, 82, 72], [326, 75, 66], [304, 58, 66]] },
  violet: { angle: 45, stops: [[252, 70, 72], [272, 60, 64], [292, 55, 64]] },
  teal: { angle: 45, stops: [[166, 64, 48], [180, 60, 44], [196, 68, 52]] },
  yellow: { angle: 45, stops: [[56, 92, 60], [46, 96, 55], [36, 96, 55]] },
  red: { angle: 45, stops: [[12, 82, 60], [356, 78, 57], [342, 72, 56]] },
  mono: { angle: 45, stops: [[220, 8, 62], [220, 8, 46], [220, 10, 32]] },
};

const FORM_NAMES = Object.keys(FORMS), PALETTE_NAMES = Object.keys(PALETTES);

export interface SiliconLook { form: string; palette: string; eyes: "right" | "left" | "inward"; mirror: boolean; seed: number }
/** One moment of a moving avatar: the mosaic's shimmer, where the eyes look, and which pixels around it are lit. */
export interface SiliconMoment { phase?: number; look?: "left" | "right"; blinking?: boolean; twinkle?: number }
export interface SiliconPixel { row: number; column: number; color: string; halo: boolean }

const clamp = (value: number, low: number, high: number) => Math.max(low, Math.min(high, value));
function hash(r: number, c: number, s: number) { const x = Math.sin(r * 12.9898 + c * 78.233 + s * 37.719) * 43758.5453; return x - Math.floor(x); }
function hslToRgb(h: number, s: number, l: number): Rgb {
  h = ((h % 360) + 360) % 360; s /= 100; l /= 100;
  const k = (n: number) => (n + h / 30) % 12, a = s * Math.min(l, 1 - l);
  const f = (n: number) => l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)));
  return [f(0) * 255, f(8) * 255, f(4) * 255];
}
const toHex = (rgb: Rgb) => `#${rgb.map(v => Math.round(clamp(v, 0, 255)).toString(16).padStart(2, "0")).join("")}`;
const mix = (a: Rgb, b: Rgb, t: number): Rgb => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
const WHITE: Rgb = [255, 255, 255], INK: Rgb = [12, 12, 12];

function sampleStops(stops: Hsl[], t: number): Hsl {
  if (stops.length === 1) return [...stops[0]];
  const x = clamp(t, 0, 1) * (stops.length - 1), i = Math.min(Math.floor(x), stops.length - 2), f = x - i;
  const A = stops[i], B = stops[i + 1];
  const dh = ((B[0] - A[0] + 540) % 360) - 180;
  return [A[0] + dh * f, A[1] + (B[1] - A[1]) * f, A[2] + (B[2] - A[2]) * f];
}

/** A small seeded random source (mulberry32) from a string, so a uuid always gives the same look. */
function randomFrom(seed: string) {
  let state = 0;
  for (const char of seed) state = (Math.imul(state, 31) + char.charCodeAt(0)) >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function siliconLook(uuid: string): SiliconLook {
  const random = randomFrom(uuid);
  const pick = <T,>(list: readonly T[]) => list[Math.floor(random() * list.length)];
  return { form: pick(FORM_NAMES), palette: pick(PALETTE_NAMES), eyes: pick(["right", "left", "inward"] as const), mirror: random() < 0.3, seed: Math.round(random() * 999) + 1 };
}

/** Every pixel of the avatar on its grid. */
export function siliconPixels(choice: SiliconLook, moment: SiliconMoment = {}): SiliconPixel[] {
  const palette = PALETTES[choice.palette], sd = choice.seed;
  const mask = choice.mirror ? FORMS[choice.form].map(row => [...row].reverse().join("")) : FORMS[choice.form];
  const width = mask[0].length, height = mask.length, r0 = Math.floor((SIZE - height) / 2), c0 = Math.floor((SIZE - width) / 2);
  const at = (r: number, c: number) => mask[r]?.[c] ?? ".";
  const empty = (r: number, c: number) => at(r, c) === ".";
  const angle = (palette.angle * Math.PI) / 180, dx = Math.cos(angle), dy = Math.sin(angle);
  const project = (r: number, c: number) => (c + 0.5 - width / 2) * dx + (r + 0.5 - height / 2) * dy;
  const every: [number, number][] = [];
  for (let r = -1; r <= height; r++) for (let c = -1; c <= width; c++) every.push([r, c]);
  const reach = every.filter(([r, c]) => !empty(r, c)).map(([r, c]) => project(r, c));
  const low = Math.min(...reach), high = Math.max(...reach);
  const colourAt = (r: number, c: number): Rgb => {
    const [h, s, l] = sampleStops(palette.stops, (project(r, c) - low) / (high - low || 1) + (hash(r, c, sd + 1) - 0.5) * 0.24);
    const grain = moment.phase ? Math.sin(moment.phase + hash(r, c, sd + 3) * Math.PI * 2) * 0.5 : hash(r, c, sd + 3) - 0.5;
    return hslToRgb(h + (hash(r, c, sd + 7) - 0.5) * 8, s, clamp(l + grain * 20, 18, 90));
  };
  const pixels: SiliconPixel[] = [];
  const put = (r: number, c: number, rgb: Rgb, halo = false) => pixels.push({ row: r0 + r, column: c0 + c, color: toHex(rgb), halo });
  let eye = 0;
  for (const [r, c] of every) {
    const mark = at(r, c);
    if (mark === "E") {
      if (at(r, c - 1) === "E") continue; // Drawn with its left half.
      const lid = mix(colourAt(r, c), [0, 0, 0], 0.45);
      const right = moment.look ? moment.look === "right" : choice.eyes === "right" || (choice.eyes === "inward" && eye === 0);
      put(r, c, moment.blinking ? lid : right ? WHITE : INK);
      put(r, c + 1, moment.blinking ? lid : right ? INK : WHITE);
      eye++;
    } else if (mark !== ".") {
      const edge = empty(r - 1, c) || empty(r + 1, c) || empty(r, c - 1) || empty(r, c + 1);
      put(r, c, mix(colourAt(r, c), WHITE, mark === "o" ? 0.5 + 0.35 * hash(r, c, sd + 19) : edge ? 0.55 * (0.1 + 0.6 * hash(r, c, sd + 17)) : 0));
    } else {
      const touches = [[1, 0], [-1, 0], [0, 1], [0, -1]].some(([p, q]) => !empty(r + p, c + q) && at(r + p, c + q) !== "E");
      if (touches && hash(r, c, sd + 23 + (moment.twinkle ?? 0) * 0.37) < 0.1925) put(r, c, mix(colourAt(r, c), WHITE, 0.72 + 0.2 * hash(r, c, sd + 29)), true);
    }
  }
  return pixels;
}

/** The square round the creature and everywhere its light can fall, as a viewBox: the same in every moment. */
export function siliconBox(choice: SiliconLook): string {
  const mask = FORMS[choice.form];
  const width = mask[0].length, height = mask.length, size = Math.max(width, height) + 2;
  return [Math.floor((SIZE - width) / 2) - 1 - (size - width - 2) / 2, Math.floor((SIZE - height) / 2) - 1 - (size - height - 2) / 2, size, size].join(" ");
}

/** The first, middle and last colour of its palette, for the card it stands on. */
export function siliconColours(choice: SiliconLook): [string, string, string] {
  const { stops } = PALETTES[choice.palette];
  return [stops[0], stops[Math.floor(stops.length / 2)], stops[stops.length - 1]].map(([h, s, l]) => `hsl(${h} ${s}% ${l}%)`) as [string, string, string];
}
