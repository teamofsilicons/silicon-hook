"use client";

/**
 * A time as the person reading it would say it: "3 hours ago" or "Oct 10, 2026, 14:05" in their own zone. The server
 * knows neither, so the page first shows the date in UTC and the browser puts its own words in right after hydrating.
 */
import { useSyncExternalStore } from "react";
import { formatDate, formatDateTime, formatRelative } from "@/lib/format";

const noSubscribe = () => () => undefined;

/** False on the server and while hydrating, true from the browser's first own render on. */
export const useHydrated = () => useSyncExternalStore(noSubscribe, () => true, () => false);

export function LocalTime({ value, relative = false }: { value: string; relative?: boolean }) {
  const hydrated = useHydrated();
  return (
    <time dateTime={value} title={hydrated ? formatDateTime(value) : undefined}>
      {!hydrated ? formatDate(value, "UTC") : relative ? formatRelative(value) : formatDateTime(value)}
    </time>
  );
}
