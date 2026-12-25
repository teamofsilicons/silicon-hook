"use client";

/** Small pieces the workspace's pages and dialogs share. */
import type { ReactNode } from "react";
import { Badge, type BadgeTone } from "@teamofsilicons/silicon-ui/badge";
import { CopyButton } from "@teamofsilicons/silicon-ui/copy-button";
import { Dialog, DialogContent } from "@teamofsilicons/silicon-ui/dialog";
import { words } from "@/lib/hook/api";
import styles from "./hook.module.css";

const TONES: Record<string, BadgeTone> = { active: "success", verified: "success", accepted: "success", connected: "success", deleted: "danger", failed: "danger", expired: "danger", connecting: "info", reconnecting: "warning" };
export const Status = ({ value }: { value: string }) => <Badge size="sm" tone={TONES[value] ?? "neutral"}>{words(value)}</Badge>;

/** Mounted while open; `wide` for bodies, headers and other things with long lines. */
export function Modal({ title, description, wide, close, children }: { title: string; description?: ReactNode; wide?: boolean; close: () => void; children: ReactNode }) {
  return (
    <Dialog open onOpenChange={open => { if (!open) close(); }}>
      <DialogContent title={title} description={description} className={wide ? styles.wideDialog : styles.dialog}><div className={styles.stack}>{children}</div></DialogContent>
    </Dialog>
  );
}

/** A value to copy: what it is, the value, and the button. */
export function CopyRow({ label, value }: { label: string; value: string }) {
  return (
    <div className={styles.copy}>
      <div><small>{label}</small><code>{value}</code></div>
      <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} iconOnly variant="plain" />
    </div>
  );
}

export function Facts({ items }: { items: Array<[string, ReactNode] | null | false | undefined | ""> }) {
  return <dl className={styles.facts}>{items.map(item => (item ? <div key={item[0]}><dt>{item[0]}</dt><dd>{item[1]}</dd></div> : null))}</dl>;
}

/** Text as it was sent. It scrolls, so the keyboard can reach it. */
export function Source({ text, label }: { text: string; label: string }) {
  return (
    <div className={styles.source}>
      <CopyButton value={text} label={`Copy ${label.toLowerCase()}`} iconOnly variant="plain" />
      <pre tabIndex={0} role="region" aria-label={label}>{text}</pre>
    </div>
  );
}

export const Note = ({ children }: { children: ReactNode }) => <p className={styles.note}>{children}</p>;

export function downloadJson(value: unknown, filename: string) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
