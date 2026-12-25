"use client";

/**
 * Scrolls the landing page's opening, as on Silicon Accounts: the words take their colour as they are read, then the
 * small mark under them opens into two ribbons that part over the picture and the headline. Scrolling back undoes it.
 * Without script, or with reduced motion, everything is simply there.
 */
import { useEffect, useRef, type ReactNode } from "react";
import { bindSignals } from "./signals";
import { bindReactions, silkSplit, smooth } from "./story-motion";

const clamp = (value: number) => Math.max(0, Math.min(1, value));
/** How many words are taking their colour at once. */
const BLEND = 4;

export function Story({ children }: { children: ReactNode }) {
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const section = root.current!;
    const words = section.querySelectorAll<HTMLElement>("[data-word]");
    const portal = section.querySelector<HTMLElement>("[data-portal]")!;
    const story = portal.previousElementSibling as HTMLElement;
    const stage = portal.firstElementChild as HTMLElement;
    const bands = portal.querySelectorAll<SVGPathElement>("svg path");
    const hero = portal.querySelector("section")!;
    const content = hero.firstElementChild as HTMLElement;
    const art = hero.querySelector<HTMLElement>("[data-art]")!;
    const [first, second, caption] = hero.querySelectorAll<HTMLElement>("h1 > span, h1 + p");
    const still = window.matchMedia("(prefers-reduced-motion: reduce), print");
    const controller = new AbortController();
    const { signal } = controller;
    bindReactions(section, still, signal);
    const paintArt = bindSignals(art.querySelector("canvas")!, still, signal);
    let frame = 0, lastCursor = 0, lastEntry = -1, lift = 0;

    function reveal(entry: number, split: number, offset: number) {
      const clear = split >= .84; // Both ribbons are past the corners.
      if (clear) hero.style.clipPath = "";
      else {
        // Match the text's speed where the stage sticks, then settle in the middle.
        const travel = Math.min(1, entry / .2), height = stage.clientHeight;
        const cy = height / 2 + (height * .2 + offset) * (1 - travel) ** 2 * (1 + .2 * travel);
        hero.style.clipPath = `path("${silkSplit(bands, stage.clientWidth, height, cy, split)}")`;
      }
      portal.toggleAttribute("data-split", clear);
      story.style.opacity = entry === 1 ? "" : String(1 - smooth(entry, .157, .306));
      const cover = smooth(entry, .211, .349) - smooth(entry, .822, .968);
      stage.style.backgroundColor = cover ? `color-mix(in srgb, var(--surface) ${cover * 100}%, transparent)` : "";
      portal.toggleAttribute("data-cover", cover >= .5);
      portal.toggleAttribute("data-open", entry >= .968);
      const raised = 1 - smooth(entry, .495, .853);
      art.style.transform = raised ? `translateY(${-lift * raised}px) scale(${1 + .19 * raised})` : "";
      first.style.setProperty("--show", String(smooth(entry, .646, .849)));
      second.style.setProperty("--show", String(smooth(entry, .681, .881)));
      caption.style.setProperty("--show", String(smooth(entry, .822, .96)));
    }

    function paint() {
      frame = 0;
      const { top, height } = portal.getBoundingClientRect();
      const viewport = window.innerHeight;
      // On a screen tall enough for the whole story, still start with the closed mark.
      const origin = top + window.scrollY, offset = Math.min(0, origin);
      const entry = still.matches ? 1 : clamp((offset - top) / Math.max(1, height - viewport + offset));
      const split = clamp((entry - .043) / .784);
      if (entry !== lastEntry) reveal(entry, split, offset);
      lastEntry = entry;
      paintArt(top + height <= 0 || document.hidden ? -1 : still.matches ? 1 : clamp((split - .2) / .62));

      // Only the words crossed since the last frame.
      const distance = origin - viewport * .12;
      const cursor = (still.matches || distance <= 0 ? 1 : clamp(window.scrollY / distance)) * (words.length + BLEND);
      if (cursor === lastCursor) return;
      const to = Math.min(words.length, Math.max(cursor, lastCursor));
      for (let i = Math.max(0, Math.floor(Math.min(cursor, lastCursor)) - BLEND); i < to; i++) {
        words[i].style.setProperty("--ink", smooth(cursor, i, i + BLEND).toFixed(3));
      }
      lastCursor = cursor;
    }
    const schedule = () => { frame ||= requestAnimationFrame(paint); };

    // The picture opens in the middle of the screen; its resting place is measured only when sizes change.
    const resize = new ResizeObserver(() => {
      lift = (content.offsetHeight - art.offsetHeight) / 2 - parseFloat(getComputedStyle(content).paddingBottom);
      lastEntry = -1;
      schedule();
    });
    resize.observe(section);
    resize.observe(content);
    still.addEventListener("change", schedule, { signal });
    document.addEventListener("visibilitychange", schedule, { signal });
    window.addEventListener("scroll", schedule, { passive: true, signal });
    window.addEventListener("resize", schedule, { signal });
    paint();
    return () => {
      controller.abort();
      resize.disconnect();
      cancelAnimationFrame(frame);
    };
  }, []);
  return <div ref={root}>{children}</div>;
}
