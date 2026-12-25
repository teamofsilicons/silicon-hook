/**
 * Hook's API as the pages use it: its types, paths and query keys. Free of client code, so the workspace layout can
 * fetch the same queries on the server that the pages read in the browser.
 */
export type Account = { uuid: string; id: string | null; kind?: "carbon" | "silicon" };
export type SiliconEntry = { silicon: Account; access: "self" | "custodian" | "manage" | "view"; custodian: string | null };
export type PageResult<T> = { items: T[]; next_cursor?: string | null };
export type Signature = { required: boolean; algorithm: string; payload: string; signature: string; signature_encoding: string; secret_encoding: string; public_key: string | null; has_secret?: boolean };
export type Hook = { id: string; silicon: Account; name: string; description: string | null; endpoint_url: string; endpoint_key: string; status: "active" | "disabled" | "deleted"; signature: Signature; time_zone: string; created_by: Account; created_at: string; last_received_at: string | null; last_blocked_at: string | null; deleted_at: string | null; recoverable_until: string | null; signing_secret?: string | null };
export type CapturedRequest = { method: string; url: string; path: string; query_string: string; headers: [string, string][]; content_type: string | null; body: string | null; body_base64: string | null; remote_ip: string };
export type HookEvent = { id: string; silicon: Account; hook_id: string; provider: string; received_at: string; summary?: string; delivery_sequence?: number; reason_code?: string; reason_detail?: string; request: CapturedRequest };
export type Grant = { account: Account; level: "view" | "manage"; granted_by: Account; created_at: string };
export type Access = { silicon: Account; you: { account: Account; access: string }; custodian: Account | null; grants: Grant[] };
export type AllowList = { silicon: Account; items: { account: Account; created_by: Account; created_at: string }[] };
export type Publication = { event_id: string; state: string; detail?: string; recipient?: string; delivery?: string; silent?: boolean | null; attempts?: number; accepted_at?: string | null; next_attempt_at?: string; expires_at?: string; last_error_code?: string | null; recipient_status_error?: string | null; recipient_receipt?: { deliveries: { webhook_id: string; delivery_acked: boolean; read_acked: boolean }[]; read: boolean; more_destinations: boolean } | null };

export const SILICONS = "/api/v3/silicons";
export const scope = (uuid: string, suffix = "") => `${SILICONS}/${encodeURIComponent(uuid)}${suffix}`;

export const keys = {
  silicons: ["silicons"] as const,
  hooks: (uuid: string) => ["hooks", uuid] as const,
};

/** The Silicon this browser looked at last, so the server can fetch its hooks with the page. Only an id: no secret. */
export const SILICON_COOKIE = "hook_silicon";

/** What to call an account: its id, or its permanent uuid when it has none. */
export const nameOf = (account: Account) => account.id || account.uuid;

/** "signature_mismatch" → "Signature mismatch". */
export function words(value: string): string {
  const text = value.replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}
