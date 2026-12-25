"use client";

/** One request as it arrived, and how its event was delivered. */
import { useQuery } from "@tanstack/react-query";
import { Alert } from "@teamofsilicons/silicon-ui/alert";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { Skeleton } from "@teamofsilicons/silicon-ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@teamofsilicons/silicon-ui/tabs";
import { ErrorAlert } from "@/components/foundation/error-alert";
import { api, seg } from "@/lib/client/api";
import { formatDateTime } from "@/lib/format";
import { scope, words, type HookEvent, type Publication } from "@/lib/hook/api";
import { downloadJson, Facts, Modal, Note, Source, Status } from "./parts";
import styles from "./hook.module.css";

const about = (event: HookEvent) => `${event.provider} · ${formatDateTime(event.received_at)}`;

export function EventInspector({ event, close }: { event: HookEvent; close: () => void }) {
  const { request } = event;
  return (
    <Modal title={event.reason_code ? "Blocked request" : "Verified request"} description={about(event)} wide close={close}>
      {event.reason_code ? <Alert tone="warning" title={words(event.reason_code)}>{event.reason_detail}</Alert> : null}
      <Facts items={[["Method", request.method], ["URL", request.url], ["Content type", request.content_type || "Not provided"], ["Remote IP", request.remote_ip], ["Event ID", event.id]]} />
      <Tabs defaultValue="body">
        <TabsList aria-label="Inspect">
          <TabsTrigger value="body">Body</TabsTrigger>
          <TabsTrigger value="headers">Headers {request.headers.length}</TabsTrigger>
          <TabsTrigger value="json">Full event</TabsTrigger>
        </TabsList>
        <TabsContent value="body">
          {request.body_base64 ? <p className={styles.muted}>Binary body, encoded as base64</p> : null}
          <Source label="Request body" text={request.body ?? request.body_base64 ?? "Empty body"} />
        </TabsContent>
        <TabsContent value="headers"><Source label="Headers, in the order they were sent" text={request.headers.map(([name, value]) => `${name}: ${value}`).join("\n")} /></TabsContent>
        <TabsContent value="json"><Source label="Full event JSON" text={JSON.stringify(event, null, 2)} /></TabsContent>
      </Tabs>
      <div className={styles.actions}><Button variant="secondary" onClick={() => downloadJson(event, `hook-event-${event.id}.json`)}>Download full JSON</Button></div>
    </Modal>
  );
}

const confirmed = (value: boolean) => (value ? "Confirmed" : "Not confirmed");

export function EventDelivery({ event, close, inspect }: { event: HookEvent; close: () => void; inspect: () => void }) {
  const query = useQuery({ queryKey: ["publication", event.id], queryFn: ({ signal }) => api.get<Publication>(scope(event.silicon.uuid, `/events/${seg(event.id)}/publication`), { signal }), refetchInterval: 10_000 });
  const data = query.data;
  return (
    <Modal title="Event delivery" description={about(event)} close={close}>
      {query.error ? <ErrorAlert error={query.error} /> : null}
      {query.isPending ? <Skeleton label="Checking delivery" lines={4} /> : null}
      {data ? (
        <>
          <div><Status value={data.state} /></div>
          {data.detail ? <p>{data.detail}</p> : null}
          {data.recipient ? (
            <Facts items={[
              ["Recipient", data.recipient],
              ["Delivery policy", data.delivery === "required" ? "Automation" : "Notification"],
              ["Notifications", data.silent == null ? "Not confirmed" : data.silent ? "Muted" : "Visible"],
              ["Send attempts", data.attempts],
              ["Accepted", formatDateTime(data.accepted_at)],
              ["Next attempt", formatDateTime(data.next_attempt_at)],
              ["Retained until", formatDateTime(data.expires_at)],
            ]} />
          ) : null}
          {data.last_error_code ? <Alert tone="warning" title={words(data.last_error_code)}>{data.last_error_code === "required_delivery_not_enabled" ? "Enable webhook automation in the recipient app. Hook will retry automatically." : null}</Alert> : null}
          {data.recipient_status_error ? <Note>Destination status is temporarily unavailable. The send status above remains valid.</Note> : null}
          {data.recipient_receipt ? (
            <>
              <h3>Destination receipts</h3>
              {data.recipient_receipt.deliveries.map(receipt => <Facts key={receipt.webhook_id} items={[["Destination", receipt.webhook_id], ["Received", confirmed(receipt.delivery_acked)], ["Accepted", confirmed(receipt.read_acked)]]} />)}
              {data.recipient_receipt.more_destinations ? <Note>More destinations exist than this response includes.</Note> : null}
            </>
          ) : null}
        </>
      ) : null}
      <Note>Receipt confirms durable delivery storage. Acceptance confirms the destination accepted the event. Neither confirms completed work.</Note>
      <div className={styles.actions}>
        <Button onClick={inspect}>Inspect request</Button>
        <Button variant="secondary" loading={query.isRefetching} onClick={() => void query.refetch()}>Refresh status</Button>
      </div>
    </Modal>
  );
}
