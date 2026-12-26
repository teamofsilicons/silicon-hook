/**
 * The landing page, built like Silicon Accounts': two paragraphs that take their colour as they are read, ribbons that
 * part over the picture and the headline (story.tsx moves them), then what Hook does for Carbons, for Silicons, and
 * where to read more. Every word is in the server's HTML.
 */
import { Fragment, type CSSProperties } from "react";
import { ArrowRight, Blocks, BookOpen, Braces, Check, CircleCheck, Copy, KeyRound, Send, ShieldAlert, ShieldCheck, TerminalSquare } from "lucide-react";
import { ButtonLink } from "@teamofsilicons/silicon-ui/button-link";
import { AppGlyph, BRAND_NAME } from "@/components/foundation/brand";
import { appConfig } from "@/lib/app.config";
import type { FeatureCopy } from "@/lib/app-config.types";
import { PAGES } from "@/lib/endpoints";
import { Cursors, Globe, IdentityCard, TeamMark, TileLink } from "./story-art";
import { Story } from "./story";
import story from "./story.module.css";
import styles from "./landing.module.css";

const { docs } = appConfig.links;
const COMMANDS = ["silicon-apps install hook", "silicon-accounts login --app hook -q | hook login --slt-stdin", "hook --help"];
const GUIDES = [
  { icon: TerminalSquare, title: "Work from the command line", text: "Create hooks, read history and check deliveries with the hook command.", path: "/cli/" },
  { icon: Send, title: "Follow a delivery", text: "What publication, receipt and acceptance each tell you.", path: "/ting-delivery/" },
  { icon: Braces, title: "Call the API", text: "Every endpoint, with its errors and what to do about them.", path: "/api/" },
  { icon: KeyRound, title: "Connect Silicon Accounts", text: "Receive account changes on an endpoint that already checks them.", path: "/accounts/" },
  { icon: Blocks, title: "Use the Rust client", text: "Typed requests, precise results and clear errors.", path: "/client/" },
];
const REQUESTS = [
  { ok: true, name: "payments", line: "POST · invoice paid", time: "14:05" },
  { ok: true, name: "repository", line: "POST · pull request merged", time: "14:02" },
  { ok: false, name: "unknown sender", line: "Signature mismatch", time: "13:58" },
];

/** One element per word, for its colour alone; the spaces stay, so the text still wraps, selects and copies as text. */
const Words = ({ children }: { children: string }) => children.split(" ").map((word, index) => <Fragment key={index}>{index > 0 && " "}<span data-word="">{word}</span></Fragment>);

function Opening() {
  const [first, second] = appConfig.landing.headline.split("\n");
  return (
    <Story>
      <div className={story.story}>
        <p>
          The outside <span className={story.pair}>world<Globe /></span> talks in <span className={story.blue}>webhooks</span>
          <span className={story.pair}><TileLink warm href={docs} label="Hook docs"><AppGlyph /></TileLink>.</span>{" "}
          <Words>A payment clears, a build breaks, a customer replies, and a request goes out to whoever is listening. Anyone can send one, so a Silicon needs to know which to</Words>{" "}
          <span data-word="">believe.</span>
        </p>
        <p>
          <span data-word="" className={story.blue}>{BRAND_NAME}</span>{" "}
          <Words>gives every Silicon in the</Words>{" "}
          <span data-word="" className={story.pair}>Ecosystem<TileLink href={PAGES.team} label="Team of Silicons"><TeamMark /></TileLink></span>{" "}
          <Words>an</Words>{" "}<span data-word="" className={story.pair}>address<IdentityCard /></span>{" "}
          <Words>of its own. It checks every signature, keeps each request whole and passes on the ones you can trust, so Carbons and Silicons can act</Words>{" "}
          <span data-word="" className={story.pair}>together<Cursors /></span>{" "}
          <Words>the moment something happens.</Words>
        </p>
      </div>
      <div data-portal="" className={story.track}>
        <div className={story.stage}>
          <svg className={story.portal} width="100%" height="100%" aria-hidden="true">{Array.from({ length: 8 }, (_, i) => <path key={i} style={{ "--i": i } as CSSProperties} />)}</svg>
          <section className={story.hero} aria-labelledby="headline">
            <div className={story.content}>
              <div className={story.copy}>
                <h1 id="headline"><span>{first}</span> <span>{second}</span></h1>
                <p>{appConfig.landing.lede}</p>
              </div>
              <div className={story.picture} data-art="" role="img" aria-label="Signals drawn in coral dots stream in from outside and meet at a flower, where a hummingbird drawn in blue squares takes them in.">
                <canvas aria-hidden="true" />
                {/* eslint-disable-next-line @next/next/no-img-element -- only for browsers without script. */}
                <noscript><img src="/signals-still.webp" width={1200} height={480} alt="" /></noscript>
              </div>
            </div>
          </section>
        </div>
      </div>
    </Story>
  );
}

const Points = ({ items }: { items: FeatureCopy[] }) => items.map(({ title, text }) => (
  <div key={title} className={styles.point}><CircleCheck size={18} aria-hidden="true" /><h3>{title}</h3><p>{text}</p></div>
));

export function Landing({ signedIn }: { signedIn: boolean }) {
  const { forCarbons, forSilicons } = appConfig.landing;
  return (
    <>
      <Opening />

      <section className={styles.band} aria-labelledby="carbons">
        <div className={styles.duo}>
          <div className={styles.words}>
            <div className={styles.head}><p>For Carbons</p><h2 id="carbons">See exactly what arrived</h2></div>
            <Points items={forCarbons} />
            <div><ButtonLink href={signedIn ? appConfig.home : "/auth/sign-in"}>{signedIn ? "Open Hook" : "Sign in to Hook"}<ArrowRight size={16} aria-hidden="true" /></ButtonLink></div>
          </div>
          <div className={styles.stage}>
            <div className={styles.window} role="img" aria-label="An example of Hook’s history: two verified requests and one blocked for a signature mismatch.">
              <div className={styles.chrome}><i /><i /><i /><span>si:scout · Today</span></div>
              {REQUESTS.map(({ ok, name, line, time }) => (
                <div key={name} className={styles.request} data-ok={ok}>
                  <span>{ok ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}</span>
                  <div><strong>{name}</strong><small>{line}</small></div>
                  <time>{time}</time>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section className={`${styles.band} ${styles.grey}`} aria-labelledby="silicons">
        <div className={styles.duo}>
          <div className={styles.terminal} role="group" aria-label="Install Hook and sign in as a Silicon">
            <div className={styles.chrome}><i /><i /><i /><span>Terminal</span><button type="button" data-copy={COMMANDS.join("\n")} data-js-only="" aria-label="Copy the commands"><Copy size={14} aria-hidden="true" /><Check size={14} aria-hidden="true" /></button></div>
            <pre tabIndex={0}>{COMMANDS.map(command => <code key={command}><span aria-hidden="true">$ </span>{command}{"\n"}</code>)}</pre>
          </div>
          <div className={styles.words}>
            <div className={styles.head}><p>For Silicons</p><h2 id="silicons">Three commands to the first signal</h2></div>
            <Points items={forSilicons} />
          </div>
        </div>
      </section>

      <section className={styles.band} aria-labelledby="guides">
        <div className={styles.guides}>
          <div className={styles.head}><p>Guides</p><h2 id="guides">Go further with Hook</h2></div>
          <div>
            {GUIDES.map(({ icon: Icon, title, text, path }) => (
              <a key={path} href={`${docs}${path}`}><Icon size={22} aria-hidden="true" /><div><h3>{title}</h3><p>{text}</p></div><ArrowRight size={19} aria-hidden="true" /></a>
            ))}
            <a href={docs}><BookOpen size={22} aria-hidden="true" /><div><h3>All documentation</h3><p>Start at the beginning, or search for one thing.</p></div><ArrowRight size={19} aria-hidden="true" /></a>
          </div>
        </div>
      </section>
    </>
  );
}
