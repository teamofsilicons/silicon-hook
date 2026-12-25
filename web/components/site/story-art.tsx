/** The small pictures inside the landing page's opening text, from Silicon Accounts. Decorative; a click plays each one. */
import type { CSSProperties, ReactNode } from "react";
import { ArrowUpRight } from "lucide-react";
import styles from "./story.module.css";

function Spark({ x = 0, y = 0, size, color }: { x?: number; y?: number; size: number; color: string }) {
  return <path transform={`translate(${x} ${y}) scale(${size / 10})`} fill={color} d="M0-10C1-3 3-1 10 0C3 1 1 3 0 10C-1 3-3 1-10 0C-3-1-1-3 0-10Z" />;
}

function Art({ className, reaction, children }: { className: string; reaction: string; children: ReactNode }) {
  return <span className={`${styles.art} ${className}`} data-reaction={reaction} aria-hidden="true">{children}</span>;
}

/** Each meridian is the front half of a great circle, seen along the globe's tilted axis. */
export function Globe() {
  return (
    <Art className={styles.globe} reaction="orbit">
      <svg data-picture="" viewBox="0 0 64 64" fill="none">
        <defs>
          <radialGradient id="globe-ocean" cx="30%" cy="18%" r="85%"><stop stopColor="#70ddff" /><stop offset=".44" stopColor="#368bff" /><stop offset=".8" stopColor="#1e55ed" /><stop offset="1" stopColor="#1737ce" /></radialGradient>
          <linearGradient id="globe-wire" x1="22" y1="3" x2="44" y2="63" gradientUnits="userSpaceOnUse"><stop stopColor="white" /><stop offset=".5" stopColor="#ceefff" /><stop offset="1" stopColor="#89baff" /></linearGradient>
          <radialGradient id="globe-rim" cx=".5" cy=".5" r=".5"><stop offset=".78" stopColor="white" stopOpacity="0" /><stop offset=".96" stopColor="#91caff" stopOpacity=".36" /><stop offset="1" stopColor="white" stopOpacity="0" /></radialGradient>
          <linearGradient id="globe-shine" x1="22" y1="1" x2="30" y2="26" gradientUnits="userSpaceOnUse"><stop stopColor="white" stopOpacity=".85" /><stop offset="1" stopColor="white" stopOpacity="0" /></linearGradient>
        </defs>
        <circle cx="32" cy="32" r="31" fill="url(#globe-ocean)" />
        <g stroke="url(#globe-wire)" transform="rotate(23 32 32)">
          <path d="M5.8 16.3Q32 29 58.2 16.3M1.7 31.8Q32 41.4 62.3 31.8M6.1 48Q32 55.8 57.9 48M13 8.3q19 9.5 38 0" strokeWidth="1.7" />
          {/* Not quite 0: scaleX(0) would hide the middle one. */}
          {[-60, -30, .1, 30, 60].map(longitude => <path key={longitude} className={styles.meridian} style={{ "--longitude": `${longitude}deg` } as CSSProperties} d="M32 1.6a30.4 30.4 0 0 1 0 60.8" vectorEffect="non-scaling-stroke" />)}
        </g>
        <circle cx="32" cy="32" r="31" fill="url(#globe-rim)" />
        <ellipse cx="29" cy="17" rx="22" ry="13" fill="url(#globe-shine)" transform="rotate(-14 29 17)" />
      </svg>
      <svg data-effect="" className={styles.effect} viewBox="0 0 100 100">
        <linearGradient id="orbit-gold" x2=".5" y2="1"><stop stopColor="#ffeb8b" /><stop offset="1" stopColor="#ff9e13" /></linearGradient>
        <path data-trail="" stroke="#ffc34b" strokeWidth="2" strokeLinecap="round" fill="none" />
        <g data-comet=""><Spark size={9} color="url(#orbit-gold)" /><Spark x={6} y={-10} size={3} color="#ffbe36" /><Spark x={-5} y={7} size={2} color="#fff1a4" /></g>
      </svg>
    </Art>
  );
}

export function Cursors() {
  return (
    <Art className={styles.cursors} reaction="high-five">
      <svg data-picture="" viewBox="0 0 88 60" fill="none">
        <defs>
          <linearGradient id="cursor-blue" x2=".2" y2="1"><stop stopColor="#6ebcff" /><stop offset="1" stopColor="#2841ed" /></linearGradient>
          <linearGradient id="cursor-orange" x2=".65" y2="1"><stop stopColor="#ffb052" /><stop offset="1" stopColor="#ff562f" /></linearGradient>
        </defs>
        <g stroke="white" strokeLinejoin="round" strokeWidth="3.5">
          <path data-hand="" className={styles.orange} d="M42 6 5 23Q1 25 6 27L19 31 10 42 17 48 28 37 33 49Q35 53 36 48L45 9Q46 5 42 6Z" fill="url(#cursor-orange)" />
          <path data-hand="" className={styles.blueCursor} d="M46 16 83 29Q87 31 82 33L70 38 80 48 73 55 62 44 57 56Q55 60 54 55L43 19Q42 15 46 16Z" fill="url(#cursor-blue)" />
        </g>
      </svg>
      <svg data-effect="" className={styles.effect} viewBox="0 0 100 100">
        <g data-rays="" strokeWidth="2.5" strokeLinecap="round">
          {["#4470ff", "#ff924b", "#6fcaff", "#ffbd39", "#9475ff"].map((color, i) => <path key={color} transform={`rotate(${(i - 2) * 38} 50 33)`} d={i % 2 ? "M50 22v-6" : "M50 18v-7"} stroke={color} />)}
        </g>
        <g data-flash=""><Spark x={50} y={32} size={6.4} color="#ffb428" /></g>
      </svg>
    </Art>
  );
}

export function IdentityCard() {
  return (
    <Art className={styles.identity} reaction="fan">
      <svg data-effect="" className={styles.effect} viewBox="0 0 100 100">
        {["#ffc577", "#9ab4ff"].map(color => (
          <g key={color} data-card="">
            <rect x="-29" y="-21" width="58" height="42" rx="6" fill={color} stroke="white" strokeWidth="1.5" />
            <path d="M-20-13h10" stroke="white" strokeWidth="3" strokeLinecap="round" />
            <circle cx="19" cy="-12" r="3" fill="white" />
          </g>
        ))}
      </svg>
      <svg data-picture="" viewBox="0 0 80 58" fill="none">
        <defs>
          <linearGradient id="card-paper" x2=".4" y2="1"><stop stopColor="#fff" /><stop offset="1" stopColor="#e3ebff" /></linearGradient>
          <linearGradient id="card-band" y1=".1" x2="1" y2=".1"><stop stopColor="#58a1ff" /><stop offset="1" stopColor="#2a51f7" /></linearGradient>
        </defs>
        <rect x="1" y="3" width="78" height="54" rx="9" fill="#aab3d0" />
        <rect x="1" y="1" width="78" height="54" rx="9" stroke="#ced7e7" fill="url(#card-paper)" />
        <path fill="url(#card-band)" d="M1 10a9 9 0 0 1 9-9h60a9 9 0 0 1 9 9v5H1z" />
        <path stroke="#fff" strokeWidth="4" strokeLinecap="round" d="M34 8h12" />
        <circle cx="22" cy="29" r="6.5" fill="#5d85fa" />
        <path fill="#5077ee" d="M10 45c0-11 24-11 24 0a1.5 1.5 0 0 1-1.5 1.5h-21A1.5 1.5 0 0 1 10 45Z" />
        <path d="M44 26h17" stroke="#526987" strokeLinecap="round" strokeWidth="4" />
        <path d="M44 35h25M44 43h20" stroke="#adbedd" strokeLinecap="round" strokeWidth="3.5" />
      </svg>
    </Art>
  );
}

export function TeamMark() {
  return (
    <svg viewBox="0 0 284 284" fill="currentColor">
      <path d="M49 117.9h47.7v47.7H49zM70.2 70.2h47.7v47.7H70.2zM70.2 165.6h47.7v47.7H70.2zM90 141.75l51.5-51.5 51.5 51.5-51.5 51.5zM117.9 49h47.7v47.7h-47.7zM117.9 186.8h47.7v47.7h-47.7zM186.8 117.9h47.7v47.7h-47.7zM165.6 70.2h47.7v47.7h-47.7zM165.6 165.6h47.7v47.7h-47.7z" />
    </svg>
  );
}

/** A tile that opens a site in a new tab. */
export function TileLink({ href, label, warm = false, children }: { href: string; label: string; warm?: boolean; children: ReactNode }) {
  return (
    <a className={styles.source} data-warm={warm || undefined} href={href} target="_blank" rel="noopener" aria-label={`${label} (opens in a new tab)`} data-reaction="lift-off">
      <span className={styles.tile} data-picture="" aria-hidden="true">{children}</span>
      <svg data-effect="" aria-hidden="true" className={styles.effect} viewBox="0 0 100 100" strokeLinecap="round">
        <path stroke="var(--flare-soft)" strokeWidth="2" d="M70 28l10-10M78 36l10-10" />
        <path stroke="var(--flare)" strokeWidth="2" d="M74 32l10-10" />
        <Spark x={67} y={17} size={4} color="var(--flare-soft)" />
        <Spark x={89} y={34} size={4} color="var(--flare)" />
      </svg>
      <span className={styles.arrow} data-arrow="" aria-hidden="true"><ArrowUpRight size="100%" strokeWidth={2.8} /></span>
    </a>
  );
}
