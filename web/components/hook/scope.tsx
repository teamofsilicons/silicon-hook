"use client";

/**
 * Which Silicon the workspace is looking at. The choice is kept in a cookie, so the next page load starts with it. Every
 * page about one Silicon is a ScopedPage: the page bar with the picker, then the page, its skeleton, or why there is none.
 */
import { createContext, useContext, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronsUpDown, Cpu } from "lucide-react";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { DropdownMenuContent, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuRoot, DropdownMenuTrigger } from "@teamofsilicons/silicon-ui/dropdown-menu";
import { EmptyState } from "@teamofsilicons/silicon-ui/empty-state";
import { PageBar } from "@teamofsilicons/silicon-ui/page-bar";
import { ErrorAlert } from "@/components/foundation/error-alert";
import { Lead, Page, RowsSkeleton } from "@/components/foundation/rows";
import { api } from "@/lib/client/api";
import type { ApiError } from "@/lib/errors";
import { keys, nameOf, SILICON_COOKIE, SILICONS, type SiliconEntry } from "@/lib/hook/api";
import { SiliconAvatar } from "./silicon-avatar";
import styles from "./hook.module.css";

interface Scope {
  selected?: SiliconEntry;
  items: SiliconEntry[];
  choose: (uuid: string) => void;
  loading: boolean;
  error: ApiError | null;
  retry: () => void;
}
const Context = createContext<Scope | null>(null);

export function useHookScope(): Scope {
  const scope = useContext(Context);
  if (!scope) throw new Error("useHookScope needs <HookScope> around it.");
  return scope;
}

/** Set only in the browser. Changing section remounts everything under the shell, so the choice has to outlive this component. */
let chosen: string | undefined;

export function HookScope({ remembered, children }: { remembered?: string; children: ReactNode }) {
  const [uuid, setUuid] = useState(chosen ?? remembered);
  const query = useQuery({ queryKey: keys.silicons, queryFn: ({ signal }) => api.get<{ items: SiliconEntry[] }>(SILICONS, { signal }), refetchInterval: 30_000 });
  const items = query.data?.items ?? [];
  const choose = (next: string) => {
    chosen = next;
    setUuid(next);
    document.cookie = `${SILICON_COOKIE}=${encodeURIComponent(next)}; Path=/; Max-Age=31536000; SameSite=Lax${location.protocol === "https:" ? "; Secure" : ""}`;
  };
  const selected = items.find(item => item.silicon.uuid === uuid) ?? items[0];
  return <Context value={{ selected, items, choose, loading: query.isPending, error: query.error, retry: () => void query.refetch() }}>{children}</Context>;
}

export const accessNoun = (access: SiliconEntry["access"]) => (access === "custodian" ? "Your Silicon" : access === "self" ? "You" : `Can ${access}`);

function SiliconPicker() {
  const { selected, items, choose } = useHookScope();
  if (!selected) return null;
  return (
    <DropdownMenuRoot>
      <DropdownMenuTrigger asChild>
        <Button variant="soft" size="sm" aria-label={`${nameOf(selected.silicon)}, change Silicon`}>
          <SiliconAvatar uuid={selected.silicon.uuid} className={styles.face} />
          <span className={styles.pickerName}>{nameOf(selected.silicon)}</span>
          <ChevronsUpDown size={14} strokeWidth={2} aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent className={styles.pickerMenu}>
        <DropdownMenuLabel>Viewing Silicon</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={selected.silicon.uuid} onValueChange={choose}>
          {items.map(({ silicon, access }) => (
            <DropdownMenuRadioItem key={silicon.uuid} value={silicon.uuid}><SiliconAvatar uuid={silicon.uuid} className={styles.face} />{nameOf(silicon)} <span className={styles.muted}>{accessNoun(access)}</span></DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenuRoot>
  );
}

/** What stands in for the Silicons while there are none to show: the failure, the loading rows, or how to get one. */
export function SiliconsState() {
  const { selected, loading, error, retry } = useHookScope();
  if (error) return <ErrorAlert error={error} title="Your Silicons did not load" action={<Button variant="secondary" size="sm" onClick={retry}>Try again</Button>} />;
  if (selected) return null;
  if (loading) return <RowsSkeleton label="Loading your Silicons" />;
  return <EmptyState icon={<Cpu size={20} strokeWidth={2} />} title="No Silicons yet" description="Silicons you look after, or that share their hooks with you, appear here." />;
}

export function ScopedPage({ title, lead, actions, picker = true, children }: { title: string; lead: string; actions?: (selected: SiliconEntry) => ReactNode; picker?: boolean; children: (selected: SiliconEntry) => ReactNode }) {
  const { selected } = useHookScope();
  return (
    <>
      <PageBar title={title} actions={<>{picker ? <SiliconPicker /> : null}{selected ? actions?.(selected) : null}</>} />
      <Page>
        <Lead>{lead}</Lead>
        <SiliconsState />
        {selected ? children(selected) : null}
      </Page>
    </>
  );
}
