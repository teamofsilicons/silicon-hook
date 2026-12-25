"use client";

/** /hooks: a Silicon's endpoints. Find one, copy it, switch it on or off (several at once too), open it, or add one. */
import dynamic from "next/dynamic";
import { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, Link2, MoreHorizontal, Pencil, Plus, Power, RotateCw, Webhook } from "lucide-react";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { Checkbox } from "@teamofsilicons/silicon-ui/checkbox";
import { CopyButton } from "@teamofsilicons/silicon-ui/copy-button";
import { DropdownMenuContent, DropdownMenuItem, DropdownMenuRoot, DropdownMenuTrigger } from "@teamofsilicons/silicon-ui/dropdown-menu";
import { EmptyState } from "@teamofsilicons/silicon-ui/empty-state";
import { SearchField } from "@teamofsilicons/silicon-ui/search-field";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@teamofsilicons/silicon-ui/tabs";
import { ErrorAlert } from "@/components/foundation/error-alert";
import { LocalTime } from "@/components/foundation/local-time";
import { Row, Rows, RowsSkeleton, Section, Tile } from "@/components/foundation/rows";
import { api, newIdempotencyKey, seg } from "@/lib/client/api";
import { keys, scope, type Hook, type PageResult } from "@/lib/hook/api";
import { Status } from "./parts";
import type { Reveal } from "./hook-dialogs";
import { ScopedPage } from "./scope";
import styles from "./hook.module.css";

// The dialogs load when first needed; pointing at a button that opens one starts it early.
const loadDialogs = () => import("./hook-dialogs");
const HookEditor = dynamic(() => loadDialogs().then(module => module.HookEditor));
const HookDetails = dynamic(() => loadDialogs().then(module => module.HookDetails));
const Connection = dynamic(() => loadDialogs().then(module => module.Connection));

const STATUSES = ["all", "active", "disabled", "deleted"] as const;
const LABELS = { all: "All", active: "Active", disabled: "Disabled", deleted: "Deleted" };
type HookAction = "enable" | "disable" | "delete" | "restore" | "secret" | "endpoint";

export function HooksPage() {
  const [editing, setEditing] = useState<Hook | "new" | null>(null);
  return (
    <ScopedPage
      title="Hooks"
      lead="A verified endpoint for every signal your Silicon receives."
      actions={({ access }) => access === "view" ? null : <Button size="sm" onClick={() => setEditing("new")} onPointerEnter={() => void loadDialogs()}><Plus className={styles.plus} size={16} strokeWidth={2} aria-hidden="true" />New hook</Button>}
    >
      {({ silicon, access }) => <Hooks key={silicon.uuid} uuid={silicon.uuid} manage={access !== "view"} editing={editing} setEditing={setEditing} />}
    </ScopedPage>
  );
}

function Hooks({ uuid, manage, editing, setEditing }: { uuid: string; manage: boolean; editing: Hook | "new" | null; setEditing: (hook: Hook | "new" | null) => void }) {
  const client = useQueryClient();
  // One Idempotency-Key per action until it succeeds, so trying again never does it twice.
  const operations = useRef(new Map<string, string>());
  const once = async <T,>(operation: string, run: (options: { idempotencyKey: string }) => Promise<T>) => {
    const idempotencyKey = operations.current.get(operation) ?? newIdempotencyKey();
    operations.current.set(operation, idempotencyKey);
    const result = await run({ idempotencyKey });
    operations.current.delete(operation);
    return result;
  };
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<(typeof STATUSES)[number]>("all");
  const [checked, setChecked] = useState<string[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [reveal, setReveal] = useState<Reveal | null>(null);

  const query = useQuery({ queryKey: keys.hooks(uuid), queryFn: ({ signal }) => api.get<PageResult<Hook>>(scope(uuid, "/hooks"), { query: { include_deleted: true }, signal }) });
  const refresh = () => client.invalidateQueries({ queryKey: keys.hooks(uuid) });

  const change = useMutation({
    meta: { errorTitle: "The hook did not change" },
    mutationFn: async ({ hook, action }: { hook: Hook; action: HookAction }) => {
      const path = scope(uuid, `/hooks/${seg(hook.id)}`);
      await once(`${hook.id}:${action}`, async options => {
        if (action === "delete") await api.delete(path);
        else if (action === "restore") await api.post(`${path}/restore`, undefined, options);
        else if (action === "secret") setReveal({ endpoint: hook.endpoint_url, secret: (await api.post<{ signing_secret: string }>(`${path}/secret/rotate`, undefined, options)).signing_secret });
        else if (action === "endpoint") setReveal({ endpoint: (await api.post<Hook>(`${path}/endpoint/rotate`, undefined, options)).endpoint_url });
        else await api.patch(path, { enabled: action === "enable" });
      });
      setOpen(null);
      await refresh();
    },
  });
  const bulk = useMutation({
    meta: { errorTitle: "The hooks did not change" },
    mutationFn: async (enabled: boolean) => {
      await api.patch(scope(uuid, "/hooks"), { hook_ids: checked, enabled });
      setChecked([]);
      await refresh();
    },
  });
  const connect = useMutation({
    meta: { errorTitle: "Silicon Accounts did not connect" },
    mutationFn: async () => {
      const { hook, next_steps } = await once("accounts", options => api.post<{ hook: Hook; next_steps: { set_webhook: string; store_secret: string; explanation: string } }>(scope(uuid, "/hooks/accounts"), undefined, options));
      setReveal({ endpoint: hook.endpoint_url, secret: hook.signing_secret, instructions: Object.values(next_steps) });
      await refresh();
    },
  });

  const all = query.data?.items ?? [];
  const wanted = search.trim().toLowerCase();
  const shown = all.filter(hook => (status === "all" || hook.status === status) && `${hook.name} ${hook.description ?? ""} ${hook.endpoint_url}`.toLowerCase().includes(wanted));
  const editable = shown.filter(hook => hook.status !== "deleted");
  const detail = all.find(hook => hook.id === open);
  const count = (value: (typeof STATUSES)[number]) => (value === "all" ? all.length : all.filter(hook => hook.status === value).length);

  const list = (
    <Rows>
      {shown.map(hook => (
        <Row
          key={hook.id}
          wide
          lead={
            <>
              {manage && editable.length > 0 ? (
                <span className={styles.check}><Checkbox aria-label={`Select ${hook.name}`} disabled={hook.status === "deleted"} checked={checked.includes(hook.id)} onCheckedChange={on => setChecked(on === true ? [...checked, hook.id] : checked.filter(id => id !== hook.id))} /></span>
              ) : null}
              <Tile><Webhook size={16} strokeWidth={2} /></Tile>
            </>
          }
          title={<button type="button" className={styles.name} onClick={() => setOpen(hook.id)} onPointerEnter={() => void loadDialogs()}>{hook.name}</button>}
          detail={
            <>
              <code className={styles.line} title={hook.endpoint_url}>{hook.endpoint_url.replace(/^https?:\/\//, "")}</code>
              <span className={styles.line}>{hook.signature.required ? hook.signature.algorithm : "Signature optional"} · {hook.last_received_at ? <>Last received <LocalTime value={hook.last_received_at} relative /></> : "Waiting for the first request"}</span>
            </>
          }
        >
          <Status value={hook.status} />
          {hook.status === "deleted" ? (
            manage ? <Button variant="secondary" size="sm" disabled={change.isPending} onClick={() => change.mutate({ hook, action: "restore" })}>Restore</Button> : null
          ) : (
            <CopyButton value={hook.endpoint_url} label={`Copy the endpoint of ${hook.name}`} iconOnly variant="plain" />
          )}
          <DropdownMenuRoot>
            <DropdownMenuTrigger asChild><Button variant="ghost" size="sm" aria-label={`More for ${hook.name}`} onPointerEnter={() => void loadDialogs()}><MoreHorizontal size={16} strokeWidth={2} aria-hidden="true" /></Button></DropdownMenuTrigger>
            <DropdownMenuContent>
              <DropdownMenuItem icon={<Eye size={16} strokeWidth={2} />} onSelect={() => setOpen(hook.id)}>View details</DropdownMenuItem>
              {manage && hook.status !== "deleted" ? (
                <>
                  <DropdownMenuItem icon={<Pencil size={16} strokeWidth={2} />} onSelect={() => setEditing(hook)}>Edit</DropdownMenuItem>
                  <DropdownMenuItem icon={<Power size={16} strokeWidth={2} />} disabled={change.isPending} onSelect={() => change.mutate({ hook, action: hook.status === "active" ? "disable" : "enable" })}>{hook.status === "active" ? "Disable" : "Enable"}</DropdownMenuItem>
                </>
              ) : null}
            </DropdownMenuContent>
          </DropdownMenuRoot>
        </Row>
      ))}
    </Rows>
  );

  return (
    <>
      <Tabs value={status} onValueChange={value => setStatus(value as typeof status)}>
        <TabsList aria-label="Show">
          {STATUSES.map(value => <TabsTrigger key={value} value={value}>{LABELS[value]}{query.data ? ` ${count(value)}` : ""}</TabsTrigger>)}
        </TabsList>
        <TabsContent value={status}>
          <div className={styles.stack}>
            <div className={styles.filters}>
              <SearchField label="Search hooks" hideLabel placeholder="Name, description or endpoint" value={search} onValueChange={setSearch} />
              <Button variant="soft" aria-label="Refresh hooks" loading={query.isRefetching} onClick={() => void query.refetch()}><RotateCw size={16} strokeWidth={2} aria-hidden="true" /></Button>
            </div>
            {query.error ? <ErrorAlert error={query.error} title="The hooks did not load" /> : null}
            {manage && editable.length > 1 ? (
              <div className={styles.bulk}>
                <Checkbox label={checked.length ? `${checked.length} selected` : "Select visible hooks"} aria-label="Select visible hooks" checked={editable.every(hook => checked.includes(hook.id)) || (checked.length > 0 && "indeterminate")} onCheckedChange={on => setChecked(on === true ? editable.map(hook => hook.id) : [])} />
                {checked.length ? (
                  <div className={styles.actions}>
                    <Button variant="secondary" size="sm" disabled={bulk.isPending} onClick={() => bulk.mutate(true)}>Enable selected</Button>
                    <Button variant="secondary" size="sm" disabled={bulk.isPending} onClick={() => bulk.mutate(false)}>Disable selected</Button>
                  </div>
                ) : null}
              </div>
            ) : null}
            {query.isPending ? <RowsSkeleton label="Loading hooks" /> : shown.length ? list : query.data ? (
              all.length
                ? <EmptyState title="No matching hooks" description="Try another search or status." />
                : <EmptyState icon={<Webhook size={20} strokeWidth={2} />} title="Your next signal starts here" description="Create a hook, then add its endpoint and signing secret to your provider." action={manage ? <Button size="sm" onClick={() => setEditing("new")}>Create your first hook</Button> : undefined} />
            ) : null}
          </div>
        </TabsContent>
      </Tabs>

      {manage ? (
        <Section title="Connect an app">
          <Rows>
            <Row wide lead={<Tile><Link2 size={16} strokeWidth={2} /></Tile>} title="Silicon Accounts" detail="Makes a hook that already knows how Accounts signs its messages.">
              <Button variant="secondary" size="sm" loading={connect.isPending} onClick={() => connect.mutate()}>Connect Accounts</Button>
            </Row>
          </Rows>
        </Section>
      ) : null}

      {editing ? <HookEditor uuid={uuid} hook={editing === "new" ? undefined : editing} close={() => setEditing(null)} saved={async hook => { setEditing(null); if (hook.signing_secret) setReveal({ endpoint: hook.endpoint_url, secret: hook.signing_secret }); await refresh(); }} /> : null}
      {detail ? <HookDetails hook={detail} manage={manage} close={() => setOpen(null)} change={action => change.mutateAsync({ hook: detail, action })} /> : null}
      {reveal ? <Connection {...reveal} close={() => setReveal(null)} /> : null}
    </>
  );
}
