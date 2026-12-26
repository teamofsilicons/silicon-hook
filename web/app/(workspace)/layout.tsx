/**
 * The signed-in workspace around every page under it. The session is checked here (no session: the hosted sign-in, coming
 * back to this page) and the frame is sent at once; the Silicons and their hooks are fetched on the server meanwhile and
 * stream in, so the browser never waits for its script before asking for them.
 */
import { Suspense, type ReactNode } from "react";
import { cookies, headers } from "next/headers";
import { dehydrate, HydrationBoundary, QueryClient } from "@tanstack/react-query";
import { PageSkeleton } from "@/components/foundation/page-skeleton";
import { Providers } from "@/components/foundation/providers";
import { Shell } from "@/components/foundation/shell";
import { HookScope } from "@/components/hook/scope";
import { keys, scope, SILICON_COOKIE, SILICONS, type Hook, type PageResult, type SiliconEntry } from "@/lib/hook/api";
import { apiFetch, requireSession } from "@/lib/server/rsc";
import { accountsOrigin } from "@/lib/server/site";

/** Past this the page goes out without the data and the browser asks for it. */
const WAIT_MS = 2_500;

async function Scoped({ children }: { children: ReactNode }) {
  const [jar, head] = await Promise.all([cookies(), headers()]);
  const cookie = jar.get(SILICON_COOKIE)?.value ?? "";
  const remembered = /^[A-Za-z0-9-]{1,64}$/.test(cookie) ? cookie : undefined;
  const listsHooks = /^\/(hooks|history|blocked|deliveries)\b/.test(head.get("x-kit-path") ?? "");
  const client = new QueryClient();
  const signal = AbortSignal.timeout(WAIT_MS);
  // prefetchQuery never throws: what fails here is fetched, and explained, by the page itself.
  const hooks = (uuid: string) => client.prefetchQuery({ queryKey: keys.hooks(uuid), queryFn: () => apiFetch<PageResult<Hook>>(scope(uuid, "/hooks"), { query: { include_deleted: true }, signal }) });
  await Promise.all([
    client.prefetchQuery({ queryKey: keys.silicons, queryFn: () => apiFetch<{ items: SiliconEntry[] }>(SILICONS, { signal }) }),
    listsHooks && remembered ? hooks(remembered) : null,
  ]);
  const items = client.getQueryData<{ items: SiliconEntry[] }>(keys.silicons)?.items ?? [];
  const selected = items.find(item => item.silicon.uuid === remembered) ?? items[0];
  if (listsHooks && selected && selected.silicon.uuid !== remembered) await hooks(selected.silicon.uuid);
  return <HydrationBoundary state={dehydrate(client)}><HookScope remembered={remembered}>{children}</HookScope></HydrationBoundary>;
}

export default async function WorkspaceLayout({ children }: { children: ReactNode }) {
  const session = await requireSession();
  return (
    <Providers session={{ signedIn: true, account: session.account, expiresAt: session.expiresAt }}>
      <Shell account={session.account} accountsUrl={await accountsOrigin()}>
        <Suspense fallback={<PageSkeleton />}><Scoped>{children}</Scoped></Suspense>
      </Shell>
    </Providers>
  );
}
