"use client";

/** /history, /blocked and /deliveries: a Silicon's requests, a section per day, newest first. A row opens the request. */
import dynamic from "next/dynamic";
import { useState } from "react";
import { useInfiniteQuery, useMutation, useQuery } from "@tanstack/react-query";
import { Bell, Download, RotateCw, Send, ShieldAlert, ShieldCheck } from "lucide-react";
import { Badge } from "@teamofsilicons/silicon-ui/badge";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { EmptyState } from "@teamofsilicons/silicon-ui/empty-state";
import { SearchField } from "@teamofsilicons/silicon-ui/search-field";
import { Select } from "@teamofsilicons/silicon-ui/select";
import { ErrorAlert } from "@/components/foundation/error-alert";
import { useHydrated } from "@/components/foundation/local-time";
import { ButtonRow, Row, Rows, RowsSkeleton, Section, Tile } from "@/components/foundation/rows";
import { api } from "@/lib/client/api";
import { formatDay, formatTime } from "@/lib/format";
import { keys, nameOf, scope, words, type Hook, type HookEvent, type PageResult } from "@/lib/hook/api";
import { downloadJson } from "./parts";
import { ScopedPage } from "./scope";
import styles from "./hook.module.css";

const loadDialogs = () => import("./event-dialogs");
export const EventInspector = dynamic(() => loadDialogs().then(module => module.EventInspector));
const EventDelivery = dynamic(() => loadDialogs().then(module => module.EventDelivery));

/** Requests grouped by the reader's own days. `silicon` names whose request it is (the live stream mixes several). */
export function EventDays({ events, icon: Icon, silicon, open }: { events: HookEvent[]; icon?: typeof Send; silicon?: boolean; open: (event: HookEvent) => void }) {
  const zone = useHydrated() ? undefined : "UTC";
  const days = new Map<string, HookEvent[]>();
  for (const event of events) {
    const day = formatDay(event.received_at, zone);
    days.set(day, [...(days.get(day) ?? []), event]);
  }
  return (
    <div className={styles.day} onPointerEnter={() => void loadDialogs()}>
      {[...days].map(([day, items]) => (
        <Section key={day} title={day}>
          <Rows>
            {items.map(event => {
              const Mark = Icon ?? (event.reason_code ? ShieldAlert : ShieldCheck);
              return (
                <ButtonRow
                  key={event.id}
                  lead={<Tile><Mark size={16} strokeWidth={2} /></Tile>}
                  title={event.provider}
                  detail={<>{silicon ? `${nameOf(event.silicon)} · ` : ""}{event.reason_detail || event.summary || `${event.request.method} ${event.request.path}`}</>}
                  end={<>{event.reason_code ? <Badge className={styles.reason} size="sm" tone="warning">{words(event.reason_code)}</Badge> : null}<time dateTime={event.received_at}>{formatTime(event.received_at, zone)}</time></>}
                  onClick={() => open(event)}
                />
              );
            })}
          </Rows>
        </Section>
      ))}
    </div>
  );
}

type Kind = "verified" | "blocked" | "deliveries";
const COPY: Record<Kind, { title: string; lead: string; empty: string }> = {
  verified: { title: "History", lead: "Every verified request, newest first, kept for 14 days.", empty: "Verified provider requests appear here as they arrive." },
  blocked: { title: "Blocked requests", lead: "Requests that failed their signature check, with the original body and headers, kept for 14 days.", empty: "Requests that fail signature verification appear here." },
  deliveries: { title: "Deliveries", lead: "Follow each event from publication to destination receipt.", empty: "Events appear here once a provider sends a verified request." },
};

export function EventsPage({ kind }: { kind: Kind }) {
  return (
    <ScopedPage title={COPY[kind].title} lead={COPY[kind].lead}>
      {({ silicon }) => (
        <div key={silicon.uuid} className={styles.day}>
          {kind === "deliveries" ? <DeliveryPreferences uuid={silicon.uuid} /> : null}
          <Events uuid={silicon.uuid} kind={kind} />
        </div>
      )}
    </ScopedPage>
  );
}

function Events({ uuid, kind }: { uuid: string; kind: Kind }) {
  const [hook, setHook] = useState("all");
  const [provider, setProvider] = useState("");
  const [inspecting, setInspecting] = useState<HookEvent | null>(null);
  const [following, setFollowing] = useState<HookEvent | null>(null);
  const hooks = useQuery({ queryKey: keys.hooks(uuid), queryFn: ({ signal }) => api.get<PageResult<Hook>>(scope(uuid, "/hooks"), { query: { include_deleted: true }, signal }) });
  const source = kind === "blocked" ? "/blocked-requests" : "/events";
  const query = useInfiniteQuery({
    queryKey: ["events", uuid, source, hook],
    queryFn: ({ pageParam, signal }) => api.get<PageResult<HookEvent>>(scope(uuid, source), { query: { hook_id: hook === "all" ? undefined : hook, limit: 50, cursor: pageParam }, signal }),
    initialPageParam: "",
    getNextPageParam: page => page.next_cursor || undefined,
    // Coming back to the tab asks for every loaded page again, one after another: only worth it while there are few.
    refetchOnWindowFocus: ({ state }) => (state.data?.pages.length ?? 0) < 3,
  });
  const loaded = query.data?.pages.flatMap(page => page.items) ?? [];
  const wanted = provider.trim().toLowerCase();
  const events = loaded.filter(event => event.provider.toLowerCase().includes(wanted));

  return (
    <div className={styles.day}>
      <div className={styles.filters}>
        <SearchField label="Provider" placeholder="Filter this list" value={provider} onValueChange={setProvider} />
        <div className={styles.fixed}><Select label="Hook" value={hook} onValueChange={setHook} options={[{ value: "all", label: "All hooks" }, ...(hooks.data?.items ?? []).map(item => ({ value: item.id, label: item.name }))]} /></div>
        <div className={styles.icons}>
          <Button variant="soft" aria-label="Refresh requests" loading={query.isRefetching && !query.isFetchingNextPage} onClick={() => void query.refetch()}><RotateCw size={16} strokeWidth={2} aria-hidden="true" /></Button>
          <Button variant="soft" aria-label="Export these requests as JSON" disabled={!events.length} onClick={() => downloadJson(events, kind === "blocked" ? "blocked-requests.json" : "verified-events.json")}><Download size={16} strokeWidth={2} aria-hidden="true" /></Button>
        </div>
      </div>
      {query.error ? <ErrorAlert error={query.error} title="The requests did not load" action={<Button variant="secondary" size="sm" onClick={() => void query.refetch()}>Try again</Button>} /> : null}
      {query.isPending ? <RowsSkeleton label="Loading requests" /> : events.length ? (
        <EventDays events={events} icon={kind === "deliveries" ? Send : undefined} open={kind === "deliveries" ? setFollowing : setInspecting} />
      ) : query.data ? (
        wanted && loaded.length
          ? <EmptyState title="No requests from this provider" description={query.hasNextPage ? `Not in the ${loaded.length} newest. Show older requests to look further back.` : "Try another name."} />
          : <EmptyState icon={kind === "blocked" ? <ShieldCheck size={20} strokeWidth={2} /> : <Send size={20} strokeWidth={2} />} title={kind === "blocked" ? "Nothing blocked" : "No requests yet"} description={COPY[kind].empty} />
      ) : null}
      {query.hasNextPage ? <div className={styles.more}><Button variant="secondary" size="sm" loading={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>Show older requests</Button></div> : null}
      {following ? <EventDelivery event={following} close={() => setFollowing(null)} inspect={() => { setInspecting(following); setFollowing(null); }} /> : null}
      {inspecting ? <EventInspector event={inspecting} close={() => setInspecting(null)} /> : null}
    </div>
  );
}

function DeliveryPreferences({ uuid }: { uuid: string }) {
  const service = useQuery({ queryKey: ["delivery"], queryFn: () => api.get<{ enabled: boolean; reason?: string }>("/api/v3/delivery") });
  const subscription = useQuery({ queryKey: ["subscription", uuid], queryFn: () => api.get<{ receiving: boolean; subscription: unknown }>(scope(uuid, "/delivery/subscription")) });
  const subscribed = Boolean(subscription.data?.subscription);
  const toggle = useMutation({
    meta: { toast: false },
    mutationFn: async () => {
      if (subscribed) await api.delete(scope(uuid, "/delivery/subscription"));
      else {
        await api.post("/api/v3/delivery/recipient");
        await api.post(scope(uuid, "/delivery/subscription"));
      }
      await subscription.refetch();
    },
  });
  const off = service.data?.enabled === false;
  return (
    <Section title="Your event copies">
      {[service.error, subscription.error, toggle.error].map((error, index) => (error ? <ErrorAlert key={index} error={error} /> : null))}
      <Rows>
        <Row
          wide
          lead={<Tile><Bell size={16} strokeWidth={2} /></Tile>}
          title={off ? "Delivery is off" : subscription.data?.receiving ? "Receiving future events" : "Get a copy of each new event"}
          detail={off ? `${service.data?.reason ?? "Turned off for this service"}. Requests stay in History.` : "Sent to your notification destination. Earlier events are not sent."}
        >
          <Button variant="secondary" size="sm" loading={toggle.isPending} disabled={subscription.isPending || (!service.data?.enabled && !subscribed)} onClick={() => toggle.mutate()}>{subscribed ? "Stop receiving copies" : "Receive event copies"}</Button>
        </Row>
      </Rows>
    </Section>
  );
}
