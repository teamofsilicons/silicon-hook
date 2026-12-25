"use client";

/** /home, as on Silicon Accounts: who is signed in, then their Silicons as cards. A card opens that Silicon's hooks. */
import type { CSSProperties } from "react";
import { useQuery } from "@tanstack/react-query";
import { Avatar } from "@teamofsilicons/silicon-ui/avatar";
import { Badge } from "@teamofsilicons/silicon-ui/badge";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { useCopyFeedback } from "@teamofsilicons/silicon-ui/lib/use-copy-feedback";
import { SiliconLink } from "@teamofsilicons/silicon-ui/provider";
import { LocalTime } from "@/components/foundation/local-time";
import { Page, Section } from "@/components/foundation/rows";
import type { SessionAccount } from "@/lib/account";
import { kindNoun } from "@/lib/format";
import { hooksQuery } from "@/lib/hook/queries";
import { nameOf, type SiliconEntry } from "@/lib/hook/api";
import { siliconColours, siliconLook } from "@/lib/silicon-avatar";
import { accessNoun, SiliconsState, useHookScope } from "./scope";
import { SiliconAvatar } from "./silicon-avatar";
import styles from "./home.module.css";

/** shortcut: only the first cards count their hooks, one request each; ask the API for counts if lists get longer. */
const COUNTED = 12;

function Welcome({ account }: { account: SessionAccount }) {
  const { state, copy } = useCopyFeedback();
  const label = state === "copied" ? "Copied" : state === "error" ? "Couldn’t copy" : account.id;
  return (
    <section className={styles.welcome} aria-label="Your profile">
      <span className={styles.ring}><Avatar className={styles.picture} name={account.display_name} src={account.pfp_url ?? undefined} size="xl" /></span>
      <div>
        <h1>Welcome, {account.display_name.trim().split(/\s+/)[0]}</h1>
        <Button variant="soft" size="xs" className={styles.chip} aria-label={state === "idle" ? `Copy your ${kindNoun(account.kind)} id, ${account.id}` : label} onClick={() => void copy(account.id)}>{label}</Button>
      </div>
    </section>
  );
}

function SiliconCard({ entry: { silicon, access }, counted }: { entry: SiliconEntry; counted: boolean }) {
  const { choose } = useHookScope();
  const { data } = useQuery({ ...hooksQuery(silicon.uuid), enabled: counted });
  const hooks = data?.items.filter(hook => hook.status !== "deleted");
  const last = hooks?.flatMap(hook => hook.last_received_at ?? []).sort().at(-1);
  const [first, middle, end] = siliconColours(siliconLook(silicon.uuid));
  const pick = () => choose(silicon.uuid);
  return (
    <SiliconLink href="/hooks" className={styles.card} style={{ "--avatar-1": first, "--avatar-2": middle, "--avatar-3": end } as CSSProperties} onClick={pick} onAuxClick={pick}>
      <span className={styles.art}><SiliconAvatar uuid={silicon.uuid} alive /></span>
      <span className={styles.words}>
        <span className={styles.name}><span>{nameOf(silicon)}</span>{access === "manage" || access === "view" ? <Badge size="sm">{accessNoun(access)}</Badge> : null}</span>
        {counted ? (
          <span className={styles.detail}>
            {!hooks ? "\u00a0" : !hooks.length ? "No hooks yet" : <>{hooks.length} {hooks.length === 1 ? "hook" : "hooks"}{last ? <> · <LocalTime value={last} relative /></> : null}</>}
          </span>
        ) : null}
      </span>
    </SiliconLink>
  );
}

export function Home({ account }: { account: SessionAccount }) {
  const { items } = useHookScope();
  return (
    <Page>
      <Welcome account={account} />
      <SiliconsState />
      {items.length ? (
        <Section title="Your Silicons">
          <ul role="list" className={styles.cards}>{items.map((entry, index) => <li key={entry.silicon.uuid}><SiliconCard entry={entry} counted={index < COUNTED} /></li>)}</ul>
        </Section>
      ) : null}
    </Page>
  );
}
