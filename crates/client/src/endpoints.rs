//! Every teamofsilicons.com address this client and the `hook` CLI use.
//!
//! Each app has two addresses: its backend at `backend.<app>.teamofsilicons.com`,
//! which programs call, and its pages at `<app>.teamofsilicons.com`, which people
//! open. [`Client::new`](crate::Client::new) and
//! [`SignIn::new`](crate::signin::SignIn::new) take any other backend.

/// The Hook backend: the API and the webhook URLs.
pub const HOOK_BACKEND: &str = "https://backend.hook.teamofsilicons.com";
/// Where the backend was until December 2026. Nothing calls it: it tells a saved
/// default apart from an address somebody chose.
pub const RETIRED_HOOK_BACKEND: &str = "https://api.hook.teamofsilicons.com";
/// Hook's web console.
pub const HOOK_PAGES: &str = "https://hook.teamofsilicons.com";
/// Hook's documentation.
pub const HOOK_DOCS: &str = "https://docs.hook.teamofsilicons.com";
/// The Silicon Accounts backend: sign-in, refresh and sign-out calls. It names
/// the page a Carbon opens to approve a sign-in.
pub const ACCOUNTS_BACKEND: &str = "https://backend.accounts.teamofsilicons.com";
