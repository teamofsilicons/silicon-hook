/**
 * The landing page's motion that runs outside React, as on Silicon Accounts: the ribbons that part over the picture, and
 * the small reactions of the pictures inside the text. Each reaction has its own length; its beats are parts of it.
 */
const progress = (t: number, start: number, end: number) => Math.max(0, Math.min(1, (t - start) / (end - start)));

export function smooth(t: number, start: number, end: number) {
  const x = progress(t, start, end);
  return x * x * (3 - 2 * x);
}
const beat = (t: number, start: number, peak: number, end: number) => smooth(t, start, peak) * (1 - smooth(t, peak, end));
const pop = (t: number, start: number, peak: number, hold: number, end: number) => (1 - (1 - progress(t, start, peak)) ** 3) * (1 - smooth(t, hold, end));

/** The mark stretches, bows out at the waist, then parts. Returns the opening's outline; `bands` get their own. */
export function silkSplit(bands: NodeListOf<SVGPathElement>, width: number, height: number, cy: number, t: number) {
  const dot = Math.max(7.2, Math.min(10.6, width * .0108));
  const stretch = smooth(t, 0, .478);
  const open = smooth(t, .233, .923);
  const length = dot * 1.08 + height * .82 * stretch ** 1.8;
  const thickness = Math.min(length - dot * .2, dot * .74 + width * .206 * smooth(t, .014, .526) ** 1.53);
  const cap = dot * .15 + width * .52 * open ** 2;
  const bow = width * .227 * smooth(t, .201, .726);
  const tilt = Math.sin(Math.PI * open) * width * .048;
  // One closed outline per colour keeps both halves joined at every size.
  const contour = (u: number) => {
    const radius = thickness * u + dot * .19;
    const half = length - (1 - u) * thickness * (1 - stretch);
    const bend = bow * (1 - .31 * u);
    const side = (sign: number) => {
      const r = sign * radius, y = sign * (half - radius), x = sign * bend;
      return `c${r * .77} 0 ${r} ${r * .23} ${r} ${r}c0 ${y * .44} ${x - sign * tilt} ${y * .47} ${x} ${y}s${-x} ${y * .56} ${-x} ${y}c0 ${r * .77} ${-r * .23} ${r} ${-r} ${r}h${-2 * sign * cap}`;
    };
    return `M${width / 2 + cap} ${cy - half}${side(1)}${side(-1)}Z`;
  };
  bands.forEach((band, index) => band.setAttribute("d", contour(1 - index / bands.length)));
  return contour(0);
}

type Picture = HTMLElement | SVGSVGElement;
type Prepare = (effect: SVGSVGElement, picture: Picture) => (t: number) => void;

const orbit: Prepare = effect => {
  const comet = effect.querySelector<SVGGElement>("[data-comet]")!;
  const trail = effect.querySelector<SVGPathElement>("[data-trail]")!;
  // The star and its trail share one tilted ellipse.
  const point = (angle: number) => `${50 + 25 * Math.cos(angle) + 7 * Math.sin(angle)} ${50 - 18 * Math.cos(angle) + 14 * Math.sin(angle)}`;
  return t => {
    const angle = (-171 + 385 * smooth(t, 0, 1)) * Math.PI / 180;
    const size = pop(t, .03, .26, .72, .99);
    effect.style.zIndex = Math.sin(angle) < -.25 ? "-1" : "1";
    comet.setAttribute("transform", `translate(${point(angle)}) rotate(${angle * 25}) scale(${.85 * size})`);
    trail.setAttribute("d", `M${Array.from({ length: 13 }, (_, i) => point(angle - 1.48 * size * (1 - i / 12))).join(" ")}`);
    trail.style.opacity = String(size);
  };
};

const highFive: Prepare = (effect, picture) => {
  const [left, right] = picture.querySelectorAll<SVGPathElement>("[data-hand]");
  const rays = effect.querySelector<SVGGElement>("[data-rays]")!;
  const flash = effect.querySelector<SVGGElement>("[data-flash]")!;
  return t => {
    const pull = beat(t, 0, .12, .27), touch = beat(t, .12, .253, .395), rebound = beat(t, .25, .44, .88);
    const x = -6 * pull + 7 * touch - 5.3 * rebound, angle = 13 * touch - 5 * rebound;
    left.style.translate = `${x}px ${5.8 * touch - 3 * rebound}px`;
    right.style.translate = `${-x}px ${-7.5 * touch + 1.4 * rebound}px`;
    left.style.rotate = `${angle}deg`;
    right.style.rotate = `${-angle}deg`;
    const burst = progress(t, .207, .721);
    rays.setAttribute("transform", `translate(50 33) scale(${1 - .72 * (1 - burst) ** 3}) translate(-50 -33)`);
    rays.style.opacity = String(Math.sin(Math.PI * burst));
    flash.style.scale = String(beat(t, .185, .27, .57));
  };
};

const fan: Prepare = (effect, picture) => {
  const cards = effect.querySelectorAll<SVGGElement>("[data-card]");
  return t => {
    const open = pop(t, .05, .4, .52, .945);
    effect.style.opacity = String(Math.min(1, open * 4));
    cards.forEach((card, i) => {
      const side = i ? open : -open;
      card.setAttribute("transform", `translate(${50 + 7 * side} ${48 - 7 * open}) rotate(${24 * side}) scale(.94)`);
    });
    picture.style.rotate = `${-7 * open}deg`;
    picture.style.translate = `0 ${11 * open}%`;
  };
};

const liftOff: Prepare = (effect, picture) => {
  const arrow = effect.parentElement!.querySelector<HTMLElement>("[data-arrow]")!;
  return t => {
    const launch = beat(t, .04, .33, .81), lift = beat(t, .07, .36, .79);
    const streak = String(pop(t, .14, .26, .38, .69));
    arrow.style.translate = `${32 * launch}% ${-32 * launch}%`;
    arrow.style.scale = String(1 + .12 * launch);
    picture.style.rotate = `${-5 * lift}deg`;
    picture.style.translate = `0 ${-5 * lift}%`;
    effect.style.opacity = streak;
    effect.style.scale = streak;
  };
};

const REACTIONS: Record<string, { duration: number; prepare: Prepare }> = {
  orbit: { duration: 880, prepare: orbit },
  "high-five": { duration: 680, prepare: highFive },
  fan: { duration: 760, prepare: fan },
  "lift-off": { duration: 720, prepare: liftOff },
};

/** Plays a picture's reaction when it is clicked. Frames run only while one plays. */
export function bindReactions(section: HTMLElement, reduced: MediaQueryList, signal: AbortSignal) {
  for (const element of section.querySelectorAll<HTMLElement>("[data-reaction]")) {
    let playing = false;
    element.addEventListener("click", () => {
      if (playing || reduced.matches) return;
      playing = true;
      const { duration, prepare } = REACTIONS[element.dataset.reaction!];
      const picture = element.querySelector<Picture>("[data-picture]")!;
      const render = prepare(element.querySelector<SVGSVGElement>("[data-effect]")!, picture);
      const start = performance.now();
      element.setAttribute("data-playing", "");
      const frame = (now: number) => {
        // A click that also left the page resumes at its end, so nothing stays half open.
        const t = signal.aborted || reduced.matches ? 1 : progress(now - start, 0, duration);
        picture.style.scale = String(1 - .125 * beat(t, 0, .093, .25) + .098 * beat(t, .087, .292, .57) - .022 * beat(t, .43, .6, .73) + .012 * beat(t, .59, .755, .97));
        render(t);
        if (t < 1) return void requestAnimationFrame(frame);
        element.removeAttribute("data-playing");
        playing = false;
      };
      frame(start);
    }, { signal });
  }
}
