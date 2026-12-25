/**
 * One calm message in the middle of the page, for "nothing lives here", "this page stopped working" and "you cancelled
 * signing in": an icon, a title that says what happened, a sentence that says what to do, and at most two actions.
 */
import type { ReactNode } from "react";
import styles from "./problem.module.css";

export function Problem({ icon, title, children, actions, reference }: { icon: ReactNode; title: string; children: ReactNode; actions: ReactNode; reference?: string }) {
  return (
    <div className={styles.problem}>
      <span className={styles.icon} aria-hidden="true">{icon}</span>
      <h1>{title}</h1>
      <p>{children}</p>
      <div className={styles.actions}>{actions}</div>
      {reference ? <small>Reference {reference}</small> : null}
    </div>
  );
}
