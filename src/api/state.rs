//! Cloneable dependencies shared by HTTP handlers.

use std::sync::Arc;

use super::pages::Pages;
use crate::{application::HookApplication, config::TrustedProxies, health::Readiness};

/// Fully initialized API dependency graph.
#[derive(Clone, Debug)]
pub(super) struct ApiState {
    pub(super) application: HookApplication,
    pub(super) trusted_proxies: TrustedProxies,
    pub(super) readiness: Readiness,
    pub(super) pages: Arc<Pages>,
}
