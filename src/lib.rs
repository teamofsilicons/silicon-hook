//! Silicon Hook backend library.
//!
//! The crate is a modular monolith. Domain policy is isolated from transports,
//! persistence, and providers; API and worker binaries are composition roots.

#![forbid(unsafe_code)]
#![deny(clippy::dbg_macro)]
#![deny(clippy::expect_used)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unwrap_used)]

pub mod api;
pub mod application;
pub mod config;
pub mod delivery;
pub mod domain;
pub mod endpoints;
pub mod error;
pub mod health;
pub mod infrastructure;
pub mod logging;
pub mod request_context;
pub mod runtime;
pub mod shutdown;
pub mod worker;

#[cfg(test)]
#[path = "../tests/support/postgres.rs"]
pub(crate) mod test_postgres;

#[cfg(test)]
#[path = "../tests/support/accounts.rs"]
pub(crate) mod test_accounts;
