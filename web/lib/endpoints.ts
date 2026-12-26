/**
 * Every teamofsilicons.com address this site uses, in one place.
 *
 * An app has two addresses: its pages at `<app>.teamofsilicons.com`, which people open, and its backend at
 * `backend.<app>.teamofsilicons.com`, which this site's server calls. The settings in lib/server/env.ts replace the
 * backends and this site's own address without a new build.
 */
export const PAGES = {
  team: "https://teamofsilicons.com",
  accounts: "https://accounts.teamofsilicons.com",
  organizations: "https://organizations.teamofsilicons.com",
  store: "https://apps.teamofsilicons.com/apps/hook",
  docs: "https://docs.hook.teamofsilicons.com",
} as const;

export const BACKENDS = {
  hook: "https://backend.hook.teamofsilicons.com",
  accounts: "https://backend.accounts.teamofsilicons.com",
} as const;

/** Where Iris serves profile photos: the address in photo URLs handed out so far, and its backend. */
export const PHOTO_ORIGINS = ["https://iris.teamofsilicons.com", "https://backend.iris.teamofsilicons.com"] as const;
