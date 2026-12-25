/** The browser's queries that more than one page reads, so they share one cache entry and one way to ask. */
import { queryOptions } from "@tanstack/react-query";
import { api } from "@/lib/client/api";
import { keys, scope, type Hook, type PageResult } from "./api";

export const hooksQuery = (uuid: string) => queryOptions({ queryKey: keys.hooks(uuid), queryFn: ({ signal }) => api.get<PageResult<Hook>>(scope(uuid, "/hooks"), { query: { include_deleted: true }, signal }) });
