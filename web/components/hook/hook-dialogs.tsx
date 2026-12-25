"use client";

/** The dialogs of /hooks: writing a hook, its details, and the endpoint and secret to hand to a provider. */
import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { Checkbox } from "@teamofsilicons/silicon-ui/checkbox";
import { ConfirmMorph } from "@teamofsilicons/silicon-ui/confirm-morph";
import { Input } from "@teamofsilicons/silicon-ui/input";
import { Select } from "@teamofsilicons/silicon-ui/select";
import { Textarea } from "@teamofsilicons/silicon-ui/textarea";
import { ErrorAlert } from "@/components/foundation/error-alert";
import { LocalTime } from "@/components/foundation/local-time";
import { Row, Rows } from "@/components/foundation/rows";
import { api, newIdempotencyKey, seg } from "@/lib/client/api";
import { nameOf, scope, type Hook, type Signature } from "@/lib/hook/api";
import { CopyRow, downloadJson, Facts, Modal, Source, Status } from "./parts";
import styles from "./hook.module.css";

export interface Reveal {
  endpoint?: string;
  secret?: string | null;
  instructions?: string[];
}

export function Connection({ close, ...reveal }: Reveal & { close: () => void }) {
  return (
    <Modal title={reveal.secret ? "Save your signing secret" : "Endpoint ready"} description={reveal.secret ? "The secret is shown once. Copy it to your provider before closing." : "Use this endpoint in your provider configuration."} close={close}>
      {reveal.endpoint ? <CopyRow label="Endpoint" value={reveal.endpoint} /> : null}
      {reveal.secret ? <CopyRow label="Signing secret" value={reveal.secret} /> : null}
      {reveal.instructions?.map(line => <p key={line}>{line}</p>)}
      <div className={styles.actions}>
        <Button onClick={close}>Done</Button>
        <Button variant="secondary" onClick={() => downloadJson(reveal, "hook-connection.json")}>Download connection details</Button>
      </div>
    </Modal>
  );
}

export function HookDetails({ hook, manage, close, change }: { hook: Hook; manage: boolean; close: () => void; change: (action: "secret" | "endpoint" | "delete") => Promise<unknown> }) {
  return (
    <Modal title={hook.name} description={hook.description ?? undefined} close={close}>
      <div><Status value={hook.status} /></div>
      <CopyRow label="Endpoint" value={hook.endpoint_url} />
      <Facts items={[
        ["Signature", hook.signature.required ? hook.signature.algorithm : "Optional"],
        ["Last received", hook.last_received_at ? <LocalTime key="received" value={hook.last_received_at} /> : "Nothing yet"],
        hook.last_blocked_at && ["Last blocked", <LocalTime key="blocked" value={hook.last_blocked_at} />],
        ["Time zone", hook.time_zone],
        ["Created", <LocalTime key="created" value={hook.created_at} />],
        ["Created by", nameOf(hook.created_by)],
        hook.recoverable_until && ["Recoverable until", <LocalTime key="until" value={hook.recoverable_until} />],
      ]} />
      <details className={styles.expressions}><summary>Signature expressions</summary><Source label="Signature expressions" text={JSON.stringify(hook.signature, null, 2)} /></details>
      {manage && hook.status !== "deleted" ? (
        <Rows>
          <Row wide title="Signing secret" detail="Update your provider after you replace it."><ConfirmMorph label="Rotate secret" prompt="Replace it?" confirmLabel="Rotate" pendingLabel="Rotating" doneLabel="Rotated" tone="neutral" onConfirm={() => change("secret")} /></Row>
          <Row wide title="Endpoint URL" detail="The current URL stops working."><ConfirmMorph label="Rotate URL" prompt="Replace it?" confirmLabel="Rotate" pendingLabel="Rotating" doneLabel="Rotated" tone="neutral" onConfirm={() => change("endpoint")} /></Row>
          <Row wide title="Delete this hook" detail="It can be restored for 45 days."><ConfirmMorph label="Delete hook" prompt="Delete it?" confirmLabel="Delete" pendingLabel="Deleting" doneLabel="Deleted" onConfirm={() => change("delete")} /></Row>
        </Rows>
      ) : null}
    </Modal>
  );
}

const ALGORITHMS = ["HMAC-SHA1", "HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512", "SHA1", "SHA256", "SHA384", "SHA512", "Ed25519", "ECDSA-SHA256", "RSA-SHA1", "RSA-SHA256"];
const options = (values: string[]) => values.map(value => ({ value, label: value }));
/** Standard Webhooks. */
const DEFAULTS: Signature = { required: true, algorithm: "HMAC-SHA256", payload: 'concat(request.headers["webhook-id"], ".", request.headers["webhook-timestamp"], ".", request.raw_body)', signature: 'request.headers["webhook-signature"]', signature_encoding: "base64", secret_encoding: "utf8", public_key: null };

export function HookEditor({ uuid, hook, close, saved }: { uuid: string; hook?: Hook; close: () => void; saved: (hook: Hook) => Promise<void> }) {
  const [createKey] = useState(newIdempotencyKey);
  const [name, setName] = useState(hook?.name ?? "");
  const [description, setDescription] = useState(hook?.description ?? "");
  const [zone, setZone] = useState(hook?.time_zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone);
  const [signature, setSignature] = useState<Signature>(hook?.signature ?? DEFAULTS);
  const [secret, setSecret] = useState("");
  const set = <K extends keyof Signature>(key: K, value: Signature[K]) => setSignature(old => ({ ...old, [key]: value }));
  const save = useMutation({
    meta: { toast: false },
    mutationFn: async () => {
      const { required, algorithm, payload, signature: expression, signature_encoding, secret_encoding, public_key } = signature;
      const body = { name, description: description || null, time_zone: zone, signature: { required, algorithm, payload, signature: expression, signature_encoding, secret_encoding, public_key: public_key || null, ...(secret ? { secret } : {}) } };
      await saved(hook ? await api.patch<Hook>(scope(uuid, `/hooks/${seg(hook.id)}`), body) : await api.post<Hook>(scope(uuid, "/hooks"), body, { idempotencyKey: createKey }));
    },
  });
  const shared = /^(HMAC|SHA)/.test(signature.algorithm);

  return (
    <Modal title={hook ? "Edit hook" : "Create a hook"} description="Start with Standard Webhooks, or match your provider’s signing convention." wide close={close}>
      <form className={styles.stack} onSubmit={event => { event.preventDefault(); save.mutate(); }}>
        <div className={styles.grid}>
          <Input label="Name" required maxLength={200} value={name} onChange={event => setName(event.target.value)} autoFocus />
          <Input label="Time zone" required value={zone} onChange={event => setZone(event.target.value)} />
        </div>
        <Textarea className={styles.short} label="Description" rows={2} value={description} onChange={event => setDescription(event.target.value)} />
        <Checkbox label="Require a valid signature" description="Unsigned or invalid requests are kept in Blocked requests." checked={signature.required} onCheckedChange={on => set("required", on === true)} />
        <Select label="Signature algorithm" value={signature.algorithm} onValueChange={value => set("algorithm", value)} options={options(ALGORITHMS)} />
        {shared ? (
          <Input label={hook ? "Replace signing secret (optional)" : "Your signing secret (optional)"} type="password" autoComplete="new-password" value={secret} onChange={event => setSecret(event.target.value)} description={hook ? "Leave empty to keep the current secret." : "Leave empty for a generated secret."} />
        ) : (
          <Textarea label="Public key (PEM)" value={signature.public_key ?? ""} onChange={event => set("public_key", event.target.value)} />
        )}
        <Textarea className={styles.short} label="Signed payload expression" required rows={2} value={signature.payload} onChange={event => set("payload", event.target.value)} />
        <Textarea className={styles.short} label="Signature expression" required rows={2} value={signature.signature} onChange={event => set("signature", event.target.value)} />
        <div className={styles.grid}>
          <Select label="Signature encoding" value={signature.signature_encoding} onValueChange={value => set("signature_encoding", value)} options={options(["hex", "base64", "base64url", "raw"])} />
          <Select label="Secret encoding" value={signature.secret_encoding} onValueChange={value => set("secret_encoding", value)} options={options(["utf8", "ascii", "hex", "base64", "base64url", "raw"])} />
        </div>
        {save.error ? <ErrorAlert error={save.error} /> : null}
        <div className={styles.actions}>
          <Button type="submit" loading={save.isPending}>{hook ? "Save changes" : "Create hook"}</Button>
          <Button variant="secondary" type="button" onClick={close}>Cancel</Button>
        </div>
      </form>
    </Modal>
  );
}
