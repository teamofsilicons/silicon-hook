//! Every teamofsilicons.com address Hook's server uses, in one place.
//!
//! Each app has two addresses: its backend at `backend.<app>.teamofsilicons.com`,
//! which programs call, and its pages at `<app>.teamofsilicons.com`, which people
//! open. Settings (see [`crate::config`]) can replace every address the server
//! calls, without a new build.

/// The hosted Hook backend: the API, and every webhook URL Hook gives out.
pub const HOOK_BACKEND: &str = "https://backend.hook.teamofsilicons.com";

/// The hosted Silicon Accounts backend: tokens, lookups and signing keys.
pub const ACCOUNTS_BACKEND: &str = "https://backend.accounts.teamofsilicons.com";

/// The `iss` of every token of the hosted Silicon Accounts, which is also the
/// address of its pages. Tokens keep this name wherever its backend is.
pub const ACCOUNTS_ISSUER: &str = "https://accounts.teamofsilicons.com";

/// The API reference.
pub const API_GUIDE: &str = "https://docs.hook.teamofsilicons.com/api/";
/// How a web page signs in to Hook and calls it.
pub const INTERFACES_GUIDE: &str = "https://docs.hook.teamofsilicons.com/interfaces/";
/// What each API version accepts and how long it is served.
pub const CONTRACTS_GUIDE: &str = "https://docs.hook.teamofsilicons.com/contracts/";
/// How hosted Silicon Accounts tells a Silicon about its own account.
pub const SILICON_NOTIFICATIONS_GUIDE: &str =
    "https://developers.teamofsilicons.com/docs/accounts/start/silicon-notifications";
