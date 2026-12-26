/**
 * Where a Carbon signs in: the pages of the Silicon Accounts whose backend this site calls. They are known for the
 * hosted Accounts and when SILICON_ACCOUNTS_URL names them; for any other Accounts its backend says so itself, in
 * `/.well-known/openid-configuration`, so running your own takes one setting.
 */
import { LOOPBACK, serverEnv, type ServerEnv } from "./env";

export interface AccountsPages {
  /** The pages' origin (no trailing slash). */
  origin: string;
  /** The page that starts a sign-in. */
  authorize: string;
}

/** How long a failed answer stands before the backend is asked again, so a broken one does not slow every page. */
const RETRY_MS = 10_000;

let asked: { backend: string; answer: Promise<AccountsPages>; retryAt: number } | null = null;

export async function accountsPages(env: ServerEnv = serverEnv()): Promise<AccountsPages> {
  if (env.accountsUrl) return { origin: env.accountsUrl, authorize: `${env.accountsUrl}/authorize` };
  const backend = env.accountsBackendUrl;
  if (!asked || asked.backend !== backend || Date.now() > asked.retryAt) {
    const question = { backend, answer: ask(backend), retryAt: Infinity };
    question.answer.catch(() => {
      question.retryAt = Date.now() + RETRY_MS;
    });
    asked = question;
  }
  return asked.answer;
}

async function ask(backend: string): Promise<AccountsPages> {
  const response = await fetch(`${backend}/.well-known/openid-configuration`, { headers: { Accept: "application/json" }, cache: "no-store", signal: AbortSignal.timeout(5_000) });
  if (!response.ok) throw new Error(`${backend} answered HTTP ${response.status} for its OpenID configuration.`);
  const { authorization_endpoint: authorize } = (await response.json()) as { authorization_endpoint?: unknown };
  const page = typeof authorize === "string" && URL.canParse(authorize) ? new URL(authorize) : null;
  if (!page || !(page.protocol === "https:" || (page.protocol === "http:" && LOOPBACK.has(page.hostname)))) {
    throw new Error(`The OpenID configuration of ${backend} names no usable authorization_endpoint.`);
  }
  return { origin: page.origin, authorize: page.href };
}

/** For tests: forget what a backend answered. */
export function forgetAccountsPages(): void {
  asked = null;
}
