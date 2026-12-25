/**
 * The page column and its sections, as Silicon Accounts draws them: an h2 over one white boxed list, rows with a lead
 * (a 28px tile), the title over one detail line, and the row's controls at its end.
 */
import type { ReactNode } from "react";
import { ChevronRight } from "lucide-react";
import styles from "./rows.module.css";

export const Page = ({ children }: { children: ReactNode }) => <div className={styles.page}>{children}</div>;
export const Lead = ({ children }: { children: ReactNode }) => <p className={styles.lead}>{children}</p>;

export function Section({ title, description, label, action, children }: { title?: string; description?: ReactNode; label?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className={styles.section} aria-label={title ?? label}>
      {title ? (
        <div className={styles.head}>
          <div>
            <h2>{title}</h2>
            {description ? <p>{description}</p> : null}
          </div>
          {action}
        </div>
      ) : null}
      {children}
    </section>
  );
}

export const Rows = ({ children }: { children: ReactNode }) => <ul role="list" className={styles.rows}>{children}</ul>;

/** `wide` lets several controls go under the words on a phone; a single one stays at the end. */
export function Row({ lead, title, detail, wide, children }: { lead?: ReactNode; title: ReactNode; detail?: ReactNode; wide?: boolean; children?: ReactNode }) {
  return (
    <li className={styles.row} data-wide={wide || undefined}>
      {lead}
      <div className={styles.text}>
        <div className={styles.title}>{title}</div>
        {detail ? <div className={styles.detail}>{detail}</div> : null}
      </div>
      {children ? <div className={styles.actions}>{children}</div> : null}
    </li>
  );
}

/** A row that is one button: the whole of it opens something. */
export function ButtonRow({ lead, title, detail, end, onClick }: { lead: ReactNode; title: ReactNode; detail?: ReactNode; end?: ReactNode; onClick: () => void }) {
  return (
    <li>
      <button type="button" className={styles.button} onClick={onClick}>
        {lead}
        <span className={styles.text}>
          <span className={styles.title}>{title}</span>
          {detail ? <span className={styles.detail}>{detail}</span> : null}
        </span>
        {end ? <span className={styles.end}>{end}</span> : null}
        <ChevronRight className={styles.chevron} size={16} strokeWidth={2} aria-hidden="true" />
      </button>
    </li>
  );
}

export const Tile = ({ children }: { children: ReactNode }) => <span className={styles.tile} aria-hidden="true">{children}</span>;

/** Rows in their final place while they load. */
export function RowsSkeleton({ label = "Loading", rows = 4 }: { label?: string; rows?: number }) {
  return (
    <div role="status">
      <span className="sr-only">{label}</span>
      <div className={styles.rows} aria-hidden="true">
        {Array.from({ length: rows }, (_, index) => (
          <div key={index} className={styles.row}>
            <span className={styles.tile} />
            <span className={styles.text}><i className={styles.bone} /><i className={styles.bone} /></span>
          </div>
        ))}
      </div>
    </div>
  );
}
