/**
 * A failure shown where it happened, in the service's own words: what went wrong (message) and what to do (hint), with
 * the request id to quote.
 */
import type { ReactNode } from "react";
import { Alert } from "@teamofsilicons/silicon-ui/alert";
import type { ApiErrorInit } from "@/lib/errors";
import { readableTimes } from "@/lib/format";
import styles from "./problem.module.css";

export function ErrorAlert({ error, title, action }: { error: Pick<ApiErrorInit, "message" | "hint" | "requestId" | "status">; title?: string; action?: ReactNode }) {
  return (
    <Alert tone="danger" title={title ?? (error.status === 0 ? "The service could not be reached" : "That did not work")}>
      {readableTimes([error.message, error.hint].filter(Boolean).join(" "))}
      {error.requestId ? <span className={styles.request}>Request {error.requestId}</span> : null}
      {action ? <span className={styles.alertAction}>{action}</span> : null}
    </Alert>
  );
}
