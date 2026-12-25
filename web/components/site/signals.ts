/**
 * The landing page's picture, in the style of Silicon Accounts' Duet: signals stream in from outside as coral dots, meet
 * at a flower, and a blue bird of squares, the Silicon, takes them in. The whole picture is one small image with one
 * pixel per mark (public/signals.webp, DESIGN.md); this enlarges it and cuts the dots and squares out of it, so it is
 * sharp on any screen. It blooms outwards from the flower as the page scrolls, then waves of light travel in along the
 * streams, and marks near the pointer trade colours.
 */

const COLS = 240, ROWS = 96;
const FLOWER = [109, 48.5];
/** Marks left of here are the signals; from the bird's beak on, the Silicon. */
const SIGNALS_END = 103, BIRD_START = 134;
type Rgb = [number, number, number];
const CREAM: Rgb = [255, 246, 214];
const BLUES: Rgb[] = [[69, 214, 255], [21, 73, 239]], CORALS: Rgb[] = [[255, 186, 38], [255, 80, 33]];

interface Mark { at: number; x: number; y: number; round: boolean; ink: Rgb; trade: Rgb | null; delay: number; distance: number; lane: number; heat: number }

function read(image: HTMLImageElement): Mark[] {
  const canvas = document.createElement("canvas");
  canvas.width = COLS;
  canvas.height = ROWS;
  const pen = canvas.getContext("2d")!;
  pen.drawImage(image, 0, 0);
  const { data } = pen.getImageData(0, 0, COLS, ROWS);
  let seed = 917;
  const random = () => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 4294967296;
  const marks: Mark[] = [];
  for (let at = 0; at < data.length; at += 4) {
    if (!data[at + 3]) continue;
    const x = at / 4 % COLS, y = Math.floor(at / 4 / COLS), grain = random(), shade = random();
    const signal = x < SIGNALS_END, bird = x >= BIRD_START && y > 14;
    const [dx, dy] = [x - FLOWER[0], y - FLOWER[1]];
    marks.push({
      at, x, y, heat: 0,
      round: signal || (!bird && grain > .55),
      ink: [data[at], data[at + 1], data[at + 2]],
      trade: grain > .42 ? null : (signal || (!bird && shade < .5) ? BLUES : CORALS)[shade > .73 ? 0 : 1],
      delay: Math.hypot((x - COLS / 2) * 4.6, (y - 46) * 5) / 530 + .16 * grain,
      distance: signal ? Math.hypot(dx, dy) : bird ? -Math.hypot(dx, dy) : 0,
      lane: Math.round(Math.atan2(dy, dx) * 2.4) * .37,
    });
  }
  return marks;
}

/** Draws into `canvas`; the returned function takes the bloom, 0 to 1, or -1 while the picture is out of sight. */
export function bindSignals(canvas: HTMLCanvasElement, reduced: MediaQueryList, signal: AbortSignal) {
  const ctx = canvas.getContext("2d")!;
  const small = document.createElement("canvas"), stencil = document.createElement("canvas");
  small.width = COLS;
  small.height = ROWS;
  const pen = small.getContext("2d")!;
  const pixels = pen.createImageData(COLS, ROWS);
  let marks: Mark[] = [];
  let bloom = -1, last = 0, frame = 0, timer = 0;
  let pointer: [number, number] | null = null;

  function draw(now: number) {
    frame = 0;
    if (!marks.length || bloom < 0 || !canvas.width) return;
    const still = reduced.matches, live = bloom >= 1 && !still;
    const step = Math.min(65, now - last), seconds = now / 1000;
    last = now;
    let changing = false;
    const edge = .06 + bloom * 1.5;
    for (const mark of marks) {
      const lit = still ? 1 : (1 - Math.max(0, 1 - Math.max(0, edge - mark.delay) / .27) ** 3) ** 2;
      let [r, g, b] = mark.ink;
      const towards = (to: Rgb, much: number) => { r += (to[0] - r) * much; g += (to[1] - g) * much; b += (to[2] - b) * much; };
      if (live) {
        if (mark.distance) {
          const wave = (mark.distance / 46 + seconds * .34 + (mark.distance > 0 ? mark.lane : 0)) % 1;
          const phase = (wave + 1) % 1;
          if (phase < .2) towards(CREAM, Math.sin(phase * Math.PI / .2) * (mark.distance > 0 ? .62 : .26));
        }
        if (mark.trade) {
          const target = pointer ? Math.max(0, 1 - ((mark.x - pointer[0]) ** 2 + (mark.y - pointer[1]) ** 2) / 17 ** 2) ** 2 : 0;
          mark.heat += (target - mark.heat) * (1 - Math.exp(-step / (target > mark.heat ? 63 : 292)));
          if (Math.abs(target - mark.heat) > .006) changing = true;
          towards(mark.trade, Math.min(1, mark.heat * 1.32));
        }
      }
      pixels.data[mark.at] = r;
      pixels.data[mark.at + 1] = g;
      pixels.data[mark.at + 2] = b;
      pixels.data[mark.at + 3] = lit * 255;
    }
    pen.putImageData(pixels, 0, 0);
    const cell = canvas.width / COLS;
    ctx.globalCompositeOperation = "copy";
    ctx.imageSmoothingEnabled = false;
    ctx.drawImage(small, -cell / 2, -cell / 2, canvas.width, canvas.height);
    ctx.globalCompositeOperation = "destination-in";
    ctx.drawImage(stencil, 0, 0);
    // The waves need few frames; the pointer needs all of them.
    if (!live || document.hidden) return;
    if (changing) queue();
    else timer = window.setTimeout(queue, 60);
  }

  function queue() {
    clearTimeout(timer);
    if (!frame && !signal.aborted) frame = requestAnimationFrame(draw);
  }

  function fit() {
    const width = Math.min(2 * COLS * 10, Math.round(canvas.clientWidth * window.devicePixelRatio));
    if (!marks.length || !width || (stencil.width === width && canvas.width === width)) return;
    const cell = width / COLS;
    canvas.width = stencil.width = width;
    canvas.height = stencil.height = Math.round(cell * ROWS);
    const cut = stencil.getContext("2d")!;
    cut.beginPath();
    for (const { x, y, round } of marks) {
      if (round) {
        cut.moveTo((x + .46) * cell, y * cell);
        cut.arc(x * cell, y * cell, .46 * cell, 0, 2 * Math.PI);
      } else cut.rect((x - .45) * cell, (y - .45) * cell, .9 * cell, .9 * cell);
    }
    cut.fill();
    queue();
  }

  const image = new Image();
  image.src = "/signals.webp";
  image.decode().then(() => {
    if (signal.aborted) return;
    marks = read(image);
    fit();
  }, () => undefined);
  const resize = new ResizeObserver(fit);
  resize.observe(canvas);
  const move = (event: PointerEvent) => {
    pointer = [event.offsetX * COLS / canvas.clientWidth, event.offsetY * ROWS / canvas.clientHeight];
    queue();
  };
  const leave = () => { pointer = null; };
  canvas.addEventListener("pointermove", move, { signal });
  canvas.addEventListener("pointerdown", move, { signal });
  for (const type of ["pointerleave", "pointercancel", "pointerup"] as const) canvas.addEventListener(type, leave, { signal });
  signal.addEventListener("abort", () => {
    resize.disconnect();
    clearTimeout(timer);
    cancelAnimationFrame(frame);
  });

  return (value: number) => {
    if (value === bloom && value < 1) return;
    const resumed = value !== bloom;
    bloom = value;
    if (value < 0) clearTimeout(timer);
    else if (resumed) queue();
  };
}

