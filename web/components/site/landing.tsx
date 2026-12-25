/**
 * The landing page, built like Silicon Accounts' own: a centred headline over the pixel lake with two requests in front
 * of it, then what Hook does for Carbons, for Silicons, and where to read more. Server-rendered, no client code.
 */
import { preload } from "react-dom";
import { ArrowRight, Blocks, BookOpen, Braces, Check, CircleCheck, Copy, KeyRound, Send, ShieldAlert, ShieldCheck, TerminalSquare, Webhook } from "lucide-react";
import { ButtonLink } from "@teamofsilicons/silicon-ui/button-link";
import { appConfig } from "@/lib/app.config";
import type { FeatureCopy } from "@/lib/app-config.types";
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

function Pass({ ok }: { ok: boolean }) {
  return (
    <div className={styles.pass} data-ok={ok}>
      <div className={styles.passHead}><Webhook size={16} />Request<span className={styles.serial} /></div>
      <div className={styles.passBody}>
        <span>{ok ? <ShieldCheck size={28} strokeWidth={1.75} /> : <ShieldAlert size={28} strokeWidth={1.75} />}</span>
        <div><strong>{ok ? "Verified" : "Blocked"}</strong><code>{ok ? "HMAC-SHA256" : "bad signature"}</code></div>
      </div>
      <div className={styles.passFoot}>{ok ? "Delivered to" : "Kept for"}<code>{ok ? "si:scout" : "14 days"}</code></div>
    </div>
  );
}

const Points = ({ items }: { items: FeatureCopy[] }) => items.map(({ title, text }) => (
  <div key={title} className={styles.point}><CircleCheck size={18} aria-hidden="true" /><h3>{title}</h3><p>{text}</p></div>
));

export function Landing({ signedIn }: { signedIn: boolean }) {
  // The stylesheet paints it, so without this the page's largest picture would only start loading after the stylesheet.
  preload("/lake.webp", { as: "image", fetchPriority: "high" });
  const { headline, lede, forCarbons, forSilicons } = appConfig.landing;
  const [first, second] = headline.split("\n");
  return (
    <>
      <section className={styles.hero} aria-labelledby="headline">
        <div className={styles.copy}>
          <a href={`${docs}/ting-delivery/`} className={styles.tag}><Send size={14} aria-hidden="true" />Checked, kept and delivered</a>
          <h1 id="headline">{first} <span>{second}</span></h1>
          <p>{lede}</p>
          <div className={styles.actions}>
            <ButtonLink size="lg" href={signedIn ? appConfig.home : "/auth/sign-in"}>{signedIn ? "Open Hook" : "Sign in to Hook"}<ArrowRight size={16} aria-hidden="true" /></ButtonLink>
            <ButtonLink size="lg" variant="secondary" href={docs}>Read the docs</ButtonLink>
          </div>
        </div>
        <div className={styles.scene} role="img" aria-label="An example: a verified request delivered to si:scout, and a request with a bad signature, blocked and kept for 14 days."><Pass ok /><Pass ok={false} /></div>
      </section>

      <section className={styles.band} aria-labelledby="carbons">
        <div className={styles.duo}>
          <div className={styles.words}>
            <div className={styles.head}><p>For Carbons</p><h2 id="carbons">See exactly what arrived</h2></div>
            <Points items={forCarbons} />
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
