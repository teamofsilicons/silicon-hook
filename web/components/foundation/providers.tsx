"use client";

/**
 * Everything the signed-in workspace shares, mounted once by its layout: the TanStack Query client (failed changes toast
 * with message and hint; a 401 ends the session), Silicon UI's toasts and links, and the session keeper started with what
 * the server rendered. The public pages mount none of this.
 */
import { useEffect, useState, type ReactNode } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { QueryClientProvider } from "@tanstack/react-query";
import { SiliconProvider, type SiliconLinkProps } from "@teamofsilicons/silicon-ui/provider";
import { ToastStack, ToastStackProvider, useToastStack } from "@teamofsilicons/silicon-ui/toast-stack";
import type { SessionView } from "@/lib/account";
import { createQueryClient } from "@/lib/client/query";
import { startSessionKeeper } from "@/lib/client/session";
import { navigationType } from "@/lib/navigation";
import { connectToasts } from "@/lib/notify";

/** Hands the mounted toast stack to lib/notify, so toasts can be raised from anywhere. */
function ToastBridge() {
  const { toast, update, dismiss } = useToastStack();
  useEffect(() => connectToasts({ toast, update, dismiss }), [toast, update, dismiss]);
  return null;
}

/** Silicon UI's links: whole pages are fetched ahead of the click, and page changes slide along the sidebar. */
function AppLink(props: SiliconLinkProps) {
  const pathname = usePathname();
  return <Link prefetch transitionTypes={[navigationType(pathname, props.href)]} {...props} />;
}

export function Providers({ session, children }: { session: SessionView; children: ReactNode }) {
  const [client] = useState(createQueryClient);
  useEffect(() => startSessionKeeper(session), [session]);
  return (
    <QueryClientProvider client={client}>
      <SiliconProvider link={AppLink}>
        <ToastStackProvider>
          {children}
          <ToastBridge />
          <ToastStack label="Notifications" />
        </ToastStackProvider>
      </SiliconProvider>
    </QueryClientProvider>
  );
}
