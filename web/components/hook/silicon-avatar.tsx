"use client";

/**
 * A Silicon's pixel avatar (lib/silicon-avatar.ts). With `alive` it moves as on Silicon Accounts: the mosaic shimmers, the
 * eyes glance and blink, and the light around it twinkles; not off screen, in a hidden tab or with reduced motion.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { siliconBox, siliconLook, siliconPixels, type SiliconMoment } from "@/lib/silicon-avatar";
import styles from "./home.module.css";

export function SiliconAvatar({ uuid, alive = false, className }: { uuid: string; alive?: boolean; className?: string }) {
  const element = useRef<SVGSVGElement>(null);
  const look = useMemo(() => siliconLook(uuid), [uuid]);
  const [moment, setMoment] = useState<SiliconMoment>({});

  useEffect(() => {
    if (!alive || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let onScreen = false, beat = 0, blink = 6 + Math.random() * 8, glance = 6 + Math.random() * 6;
    const observer = new IntersectionObserver(([entry]) => { onScreen = entry.isIntersecting; });
    observer.observe(element.current!);
    const timer = window.setInterval(() => {
      if (!onScreen || document.hidden) return;
      beat += 1;
      if (beat > blink) blink = beat + 6 + Math.random() * 8;
      if (beat > glance + 3) glance = beat + 6 + Math.random() * 6;
      const blinking = beat + 1 > blink;
      if (blinking) window.setTimeout(() => setMoment(before => ({ ...before, blinking: false })), 150);
      setMoment(({ look: before }) => ({
        phase: beat * 0.45,
        twinkle: Math.floor(beat / 3),
        blinking,
        look: beat < glance ? undefined : before ?? (Math.random() < 0.5 ? "left" : "right"),
      }));
    }, 420);
    return () => {
      observer.disconnect();
      window.clearInterval(timer);
    };
  }, [alive]);

  return (
    <svg ref={element} className={className} viewBox={siliconBox(look)} shapeRendering="crispEdges" aria-hidden="true">
      {siliconPixels(look, moment).map(({ row, column, color, halo }) => <rect key={`${row},${column}`} x={column} y={row} width={1.02} height={1.02} fill={color} className={halo && alive ? styles.halo : undefined} />)}
    </svg>
  );
}
