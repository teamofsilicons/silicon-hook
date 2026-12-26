/**
 * This site's public addresses for metadata and the public files (robots.txt, the sitemap, llms.txt, the social image).
 * They never throw: a server without its environment still answers its public files (the boot check and proxy.ts
 * report the missing settings), with this machine's address in place of its own.
 */
import { PAGES } from "../endpoints";
import { accountsPages } from "./accounts";
import { serverEnv } from "./env";

export function publicOrigin(): string {
  try {
    return serverEnv().publicUrl;
  } catch {
    return `http://localhost:${process.env.PORT || "4260"}`;
  }
}

/** The origin of the Silicon Accounts pages (where a Carbon manages their account). */
export async function accountsOrigin(): Promise<string> {
  try {
    return (await accountsPages()).origin;
  } catch {
    return PAGES.accounts;
  }
}
