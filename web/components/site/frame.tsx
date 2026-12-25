/**
 * The public pages' frame (the landing page and "not found"), as on Silicon Accounts: a white bar with the links in the
 * middle and one way in, and a grey footer of columns. Plain server-rendered links: these pages ship almost no script,
 * and the phone menu is the browser's own popover.
 */
import type { ReactNode } from "react";
import { ArrowUpRight, Menu } from "lucide-react";
import { ButtonLink } from "@teamofsilicons/silicon-ui/button-link";
import { AppGlyph, BRAND_NAME } from "@/components/foundation/brand";
import { appConfig } from "@/lib/app.config";
import { Enhancer } from "./enhancer";
import styles from "./frame.module.css";

const { docs, store, source } = appConfig.links;
const LINKS = [["For Carbons", "/#carbons"], ["For Silicons", "/#silicons"], ["Guides", "/#guides"], ["Docs", docs]] as const;

function GitHubMark() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false">
      <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56 0-.28-.01-1.02-.02-2-3.2.7-3.88-1.54-3.88-1.54-.52-1.33-1.28-1.69-1.28-1.69-1.05-.71.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11.03 11.03 0 0 1 5.78 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.13 0 1.54-.01 2.78-.01 3.16 0 .31.21.67.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z" />
    </svg>
  );
}

export const Wordmark = () => <a href="/" className={styles.wordmark}><AppGlyph size={22} />{BRAND_NAME}</a>;

export function SiteFrame({ signedIn, children }: { signedIn: boolean; children: ReactNode }) {
  const signUp = <ButtonLink size="sm" href="/auth/sign-in?intent=signup">Create an account</ButtonLink>;
  return (
    <div className={styles.site}>
      <a className="skip-link" href="#main">Skip to content</a>
      <header className={styles.header}>
        <nav className={styles.bar} aria-label={BRAND_NAME}>
          <Wordmark />
          <div className={styles.center}>
            <div className={styles.group}>{LINKS.map(([label, href]) => <a key={href} href={href}>{label}</a>)}</div>
            <div className={styles.group}><a href={source} className={styles.github} aria-label="Hook on GitHub"><GitHubMark /></a></div>
          </div>
          <div className={styles.enter}>
            {signedIn ? <ButtonLink size="sm" href={appConfig.home}>Open Hook</ButtonLink> : <><span className={styles.wide}>{signUp}</span><ButtonLink size="sm" variant="secondary" href="/auth/sign-in">Log in</ButtonLink></>}
            <button type="button" className={styles.toggle} popoverTarget="site-menu" aria-label="Menu"><Menu size={20} aria-hidden="true" /></button>
          </div>
        </nav>
        <div id="site-menu" popover="auto" className={styles.menu}>
          <nav aria-label="Menu">
            {!signedIn && <span className={styles.narrow}>{signUp}</span>}
            {LINKS.map(([label, href]) => <a key={href} href={href}>{label}</a>)}
            <a href={source}>GitHub <ArrowUpRight size={14} aria-hidden="true" /></a>
          </nav>
        </div>
      </header>
      <main id="main" tabIndex={-1}>{children}</main>
      <footer className={styles.footer}>
        <div>
          <div className={styles.about}>
            <Wordmark />
            <p>Verified webhooks for Carbons and Silicons, from the first request to the last delivery.</p>
          </div>
          <nav className={styles.columns} aria-label="Elsewhere">
            <div>
              <p>Product</p>
              <a href={appConfig.home}>Open Hook</a>
              <a href={store}>Hook on Silicon Apps</a>
            </div>
            <div>
              <p>Build</p>
              <a href={docs}>Docs</a>
              <a href={`${docs}/api/`}>API reference</a>
              <a href={source}>GitHub</a>
              <a href="/llms.txt">llms.txt</a>
            </div>
            <div>
              <p>Ecosystem</p>
              <a href="https://accounts.teamofsilicons.com">Silicon Accounts</a>
              <a href="https://organizations.teamofsilicons.com">Silicon Organizations</a>
              <a href="https://teamofsilicons.com">Team of Silicons</a>
            </div>
          </nav>
        </div>
      </footer>
      <Enhancer />
    </div>
  );
}
