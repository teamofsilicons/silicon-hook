"use client";

/** /access: which Carbons and Silicons can use this Silicon's hooks, and who else may be given access. */
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Cpu, UserRound } from "lucide-react";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { ConfirmMorph } from "@teamofsilicons/silicon-ui/confirm-morph";
import { DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuRoot, DropdownMenuTrigger } from "@teamofsilicons/silicon-ui/dropdown-menu";
import { Input } from "@teamofsilicons/silicon-ui/input";
import { Select } from "@teamofsilicons/silicon-ui/select";
import { ErrorAlert } from "@/components/foundation/error-alert";
import { Row, Rows, RowsSkeleton, Section, Tile } from "@/components/foundation/rows";
import { api, seg } from "@/lib/client/api";
import { keys, nameOf, scope, words, type Access, type Account, type AllowList } from "@/lib/hook/api";
import { Status } from "./parts";
import { ScopedPage } from "./scope";
import styles from "./hook.module.css";

const LEVELS = [{ value: "view", label: "View" }, { value: "manage", label: "Manage" }];
type Change = { group: "access" | "allow-list"; id: string; level?: string; remove?: boolean };

export function AccessPage() {
  return (
    <ScopedPage title="Access" lead="Choose exactly which Carbons and Silicons can use this Silicon’s hooks.">
      {({ silicon }) => <AccessEditor key={silicon.uuid} uuid={silicon.uuid} />}
    </ScopedPage>
  );
}

const AccountTile = ({ account }: { account: Account }) => <Tile>{account.id?.startsWith("si:") || account.kind === "silicon" ? <Cpu size={16} strokeWidth={2} /> : <UserRound size={16} strokeWidth={2} />}</Tile>;

function AccessEditor({ uuid }: { uuid: string }) {
  const client = useQueryClient();
  const [account, setAccount] = useState("");
  const [allowed, setAllowed] = useState("");
  const [level, setLevel] = useState("view");
  const access = useQuery({ queryKey: ["access", uuid], queryFn: ({ signal }) => api.get<Access>(scope(uuid, "/access"), { signal }) });
  const list = useQuery({ queryKey: ["allow-list", uuid], queryFn: ({ signal }) => api.get<AllowList>(scope(uuid, "/allow-list"), { signal }) });
  const you = access.data?.you;
  const owner = you?.access === "custodian" || you?.access === "self";
  const change = useMutation({
    meta: { toast: false },
    mutationFn: async ({ group, id, level: next, remove }: Change) => {
      const path = scope(uuid, `/${group}/${seg(id.trim())}`);
      if (remove) await api.delete(path);
      else await api.put(path, group === "access" ? { level: next } : undefined);
      if (group === "access") setAccount("");
      else setAllowed("");
      await Promise.all([client.invalidateQueries({ queryKey: [group, uuid] }), client.invalidateQueries({ queryKey: keys.silicons })]);
    },
  });
  const failedIn = (group: Change["group"]) => (change.error && change.variables?.group === group ? <ErrorAlert error={change.error} title="Access did not change" /> : null);
  const adding = (group: Change["group"]) => change.isPending && change.variables?.group === group && !change.variables.remove;

  return (
    <>
      <Section title="Shared access" description="View reads hooks, requests and deliveries. Manage also creates and changes hooks.">
        {access.error ? <ErrorAlert error={access.error} /> : null}
        {failedIn("access")}
        {access.isPending ? <RowsSkeleton label="Loading access" rows={2} /> : access.data ? (
          <Rows>
            {owner ? (
              <li>
                <form className={styles.form} onSubmit={event => { event.preventDefault(); change.mutate({ group: "access", id: account, level }); }}>
                  <Input label="Carbon or Silicon ID" placeholder="c:ada or si:scout" autoCapitalize="none" spellCheck={false} value={account} onChange={event => setAccount(event.target.value)} required />
                  <div className={styles.fixed}><Select label="Access level" value={level} onValueChange={setLevel} options={LEVELS} /></div>
                  <Button type="submit" loading={adding("access")}>Grant access</Button>
                </form>
              </li>
            ) : null}
            {access.data.custodian ? <Row lead={<AccountTile account={access.data.custodian} />} title={nameOf(access.data.custodian)} detail="Looks after this Silicon"><Status value="custodian" /></Row> : null}
            {access.data.grants.map(({ account: other, level: current, granted_by }) => (
              <Row key={other.uuid} wide lead={<AccountTile account={other} />} title={nameOf(other)} detail={`Granted by ${nameOf(granted_by)}`}>
                {owner ? (
                  <DropdownMenuRoot>
                    <DropdownMenuTrigger asChild><Button variant="secondary" size="sm" disabled={change.isPending} aria-label={`${words(current)}, access for ${nameOf(other)}`}>{words(current)}<ChevronDown size={14} strokeWidth={2} aria-hidden="true" /></Button></DropdownMenuTrigger>
                    <DropdownMenuContent><DropdownMenuRadioGroup value={current} onValueChange={next => change.mutate({ group: "access", id: other.uuid, level: next })}>{LEVELS.map(item => <DropdownMenuRadioItem key={item.value} value={item.value}>{item.label}</DropdownMenuRadioItem>)}</DropdownMenuRadioGroup></DropdownMenuContent>
                  </DropdownMenuRoot>
                ) : <Status value={current} />}
                {owner || other.uuid === you?.account.uuid ? <ConfirmMorph label={owner ? "Revoke" : "Leave"} prompt={owner ? "End access?" : "Leave now?"} confirmLabel={owner ? "Revoke" : "Leave"} pendingLabel="Ending" doneLabel="Ended" disabled={change.isPending} onConfirm={() => change.mutateAsync({ group: "access", id: other.uuid, remove: true })} /> : null}
              </Row>
            ))}
            {access.data.grants.length ? null : <Row title="Not shared" detail={owner ? "Only the Silicon and its custodian can use these hooks." : "Only the Silicon and its custodian can change who has access."} />}
          </Rows>
        ) : null}
      </Section>

      <Section title="Allow-list" description="Accounts outside the custodian circle that may be given access to this Silicon.">
        {list.error ? <ErrorAlert error={list.error} /> : null}
        {failedIn("allow-list")}
        {list.isPending ? <RowsSkeleton label="Loading the allow-list" rows={2} /> : list.data ? (
          <Rows>
            {owner ? (
              <li>
                <form className={styles.form} onSubmit={event => { event.preventDefault(); change.mutate({ group: "allow-list", id: allowed }); }}>
                  <Input label="Allow Carbon or Silicon" placeholder="c:ada or si:scout" autoCapitalize="none" spellCheck={false} value={allowed} onChange={event => setAllowed(event.target.value)} required />
                  <Button type="submit" loading={adding("allow-list")}>Allow account</Button>
                </form>
              </li>
            ) : null}
            {list.data.items.map(({ account: other, created_by }) => (
              <Row key={other.uuid} wide lead={<AccountTile account={other} />} title={nameOf(other)} detail={`Allowed by ${nameOf(created_by)}`}>
                {owner ? <ConfirmMorph label="Remove" prompt="Remove it?" confirmLabel="Remove" pendingLabel="Removing" doneLabel="Removed" disabled={change.isPending} onConfirm={() => change.mutateAsync({ group: "allow-list", id: other.uuid, remove: true })} /> : null}
              </Row>
            ))}
            {list.data.items.length ? null : <Row title="Nobody else is allowed" detail="Accounts outside the circle cannot be given access." />}
          </Rows>
        ) : null}
      </Section>
    </>
  );
}
