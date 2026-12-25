"use client";

/** /live: the newest verified requests of the chosen Silicons, asked for every few seconds while the page is open. */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Radio } from "lucide-react";
import { PageBar } from "@teamofsilicons/silicon-ui/page-bar";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { Checkbox } from "@teamofsilicons/silicon-ui/checkbox";
import { EmptyState } from "@teamofsilicons/silicon-ui/empty-state";
import { ErrorAlert } from "@/components/foundation/error-alert";
import { Lead, Page, Row, Rows, RowsSkeleton, Section } from "@/components/foundation/rows";
import { api } from "@/lib/client/api";
import { nameOf, scope, type HookEvent, type PageResult } from "@/lib/hook/api";
import { EventDays, EventInspector } from "./events";
import { Status } from "./parts";
import { useHookScope } from "./scope";
import styles from "./hook.module.css";

const KEEP = 32;

export function LivePage() {
  const { items, selected, loading, error } = useHookScope();
  const [uuids, setUuids] = useState<string[]>([]);
  const [running, setRunning] = useState(false);
  const [auto, setAuto] = useState(true);
  const [events, setEvents] = useState<HookEvent[]>([]);
  const [inspecting, setInspecting] = useState<HookEvent | null>(null);
  const chosen = uuids.length ? uuids : selected ? [selected.silicon.uuid] : [];

  const query = useQuery({
    queryKey: ["live", ...chosen],
    enabled: running && chosen.length > 0,
    queryFn: async ({ signal }) => {
      const pages = await Promise.all(chosen.map(uuid => api.get<PageResult<HookEvent>>(scope(uuid, "/events"), { query: { limit: KEEP }, signal })));
      const fresh = pages.flatMap(page => page.items);
      setEvents(previous => [...new Map([...previous, ...fresh].map(event => [event.id, event])).values()].sort((a, b) => b.received_at.localeCompare(a.received_at) || (b.delivery_sequence ?? 0) - (a.delivery_sequence ?? 0)).slice(0, KEEP));
      return true;
    },
    retry: auto ? 3 : false,
    retryDelay: attempt => Math.min(30_000, 1000 * 2 ** attempt),
    refetchInterval: ({ state }) => (state.error ? (auto ? 30_000 : false) : 2_500),
    refetchIntervalInBackground: false,
  });
  const state = !running ? "disconnected" : query.error ? "reconnecting" : query.isFetching && !query.data ? "connecting" : "connected";
  const toggle = () => {
    if (!running) setEvents([]);
    setRunning(!running);
  };

  return (
    <>
      <PageBar title="Live stream" actions={<><Status value={state} /><Button size="sm" variant={running ? "secondary" : "primary"} disabled={!chosen.length} onClick={toggle}>{running ? "Disconnect" : "Connect"}</Button></>} />
      <Page>
        <Lead>Watch the {KEEP} newest verified requests while this page is open. Watching never acknowledges or completes work; History has everything that is kept.</Lead>
        {error ? <ErrorAlert error={error} title="Your Silicons did not load" /> : null}
        {items.length ? (
          <Section title="Silicons to watch">
            <Rows>
              {items.map(({ silicon }) => (
                <li key={silicon.uuid}><Checkbox label={nameOf(silicon)} disabled={running} checked={chosen.includes(silicon.uuid)} onCheckedChange={on => setUuids(on === true ? [...new Set([...chosen, silicon.uuid])] : chosen.filter(uuid => uuid !== silicon.uuid))} /></li>
              ))}
              <Row title="Reconnect automatically" detail="Keeps trying when the connection drops."><Checkbox aria-label="Reconnect automatically" checked={auto} onCheckedChange={on => setAuto(on === true)} /></Row>
            </Rows>
          </Section>
        ) : loading ? <RowsSkeleton label="Loading your Silicons" /> : null}
        {query.error ? <ErrorAlert error={query.error} action={<Button variant="secondary" size="sm" onClick={() => void query.refetch()}>Retry now</Button>} /> : null}
        <div className={styles.day} aria-live="polite">
          {events.length ? <EventDays events={events} silicon={chosen.length > 1} open={setInspecting} /> : (
            <EmptyState icon={<Radio size={20} strokeWidth={2} />} title={running ? "Listening for requests" : "Ready when you are"} description={running ? "Verified requests appear as providers send them." : "Choose Silicons and connect to watch their requests."} />
          )}
        </div>
        {inspecting ? <EventInspector event={inspecting} close={() => setInspecting(null)} /> : null}
      </Page>
    </>
  );
}
