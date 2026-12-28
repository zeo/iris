//! the plugin subsystem. it hosts the compiled-in enrichment registry and the
//! first-party enrichers, and the out-of-process runtime: a restricted-token
//! child speaking a separate pipe presents through the same
//! [`registry::EnrichmentRegistry`] via a proxy, so the registry's callers never
//! learn whether an enricher is built in or a plugin.

pub mod builtin;
#[cfg(has_platform)]
pub mod egress;
pub mod manifest;
pub mod proxy;
pub mod registry;
pub mod supervisor;

use crate::engine::Engine;
use iris_store::Store;
use proxy::OutOfProcEnricher;
use registry::EnrichmentRegistry;
use std::sync::{Arc, Mutex};
use supervisor::{PluginRuntime, Supervisor};

/// the plugins this engine started, for the requests that reach one: a panel
/// fetch, and a change to what the user lets it do
pub struct PluginHub {
    runtimes: Vec<Arc<PluginRuntime>>,
}

impl PluginHub {
    /// blocking (a plugin round-trip); run on a blocking thread
    pub fn panel(&self, id: &str) -> Result<iris_core::Panel, String> {
        let runtime = self
            .runtimes
            .iter()
            .find(|runtime| runtime.id == id && runtime.panel_granted() && !runtime.is_revoked())
            .ok_or_else(|| "no panel for that plugin".to_string())?;
        runtime
            .link
            .panel()
            .ok_or_else(|| "the plugin has no panel right now".to_string())
    }

    /// stop `id` if the consent on file no longer covers what it runs with
    pub fn follow_consent(&self, id: &str, store: &Mutex<Store>) {
        let consent = store.lock().unwrap_or_else(|e| e.into_inner()).plugin_grant(id);
        for runtime in self.runtimes.iter().filter(|runtime| runtime.id == id) {
            runtime.follow(consent.as_ref());
        }
    }
}

/// build the enrichment registry (first-party enrichers plus a proxy for every
/// enabled out-of-process plugin), the plugin hub, and the supervisor that runs
/// those plugins.
pub fn build(
    store: Arc<Mutex<Store>>,
    engine: Engine,
) -> (Arc<EnrichmentRegistry>, Arc<PluginHub>, Supervisor) {
    let mut registry = EnrichmentRegistry::new();
    registry.register(Box::new(builtin::NetworkScope));
    registry.register(Box::new(builtin::Geo::new()));
    registry.register(Box::new(builtin::Watchlist::new()));

    let runtimes = supervisor::plan(&store);
    for rt in &runtimes {
        registry.register(Box::new(OutOfProcEnricher::new(rt.link.clone())));
    }

    let hub = PluginHub { runtimes: runtimes.clone() };
    let supervisor = Supervisor::new(runtimes, store, engine);
    (Arc::new(registry), Arc::new(hub), supervisor)
}
