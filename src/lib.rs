//! SCPT Link relay: the server of the end-to-end encrypted chat of ScreepT. It routes; it cannot read what it carries.

pub mod access;
pub mod api;
pub mod audit;
pub mod client;
pub mod crypto;
pub mod dash;
pub mod directory;
pub mod limits;
pub mod metrics;
pub mod pipes;
pub mod server;
pub mod settings;
pub mod store;
pub mod util;

use std::sync::Arc;

/// Everything the calls need. The protocol (api) and the dashboard (dash) are two doors on the same parts.
pub struct Ctx {
    pub settings: settings::SettingsStore,
    pub store: store::Store,
    pub pipes: pipes::Pipes,
    pub directory: directory::Directory,
    pub limits: limits::Limits,
    pub audit: audit::Audit,
    pub metrics: metrics::Metrics,
    memory_kb: Option<u64>,
}

impl Ctx {
    /// Connections accepted at the same time: the setting, or less when the memory of the machine is little
    pub fn connections_max(&self) -> u64 {
        let s = self.settings.get();
        self.memory_kb.map_or(s.max_connections, |kb| {
            s.max_connections.min(util::fit(kb, s.pipes_ram_mb))
        })
    }

    /// Opens (or creates) the server that lives in this folder
    pub fn open(data: &std::path::Path) -> Result<Arc<Ctx>, String> {
        std::fs::create_dir_all(data)
            .map_err(|e| format!("cannot create {}: {e}", data.display()))?;
        let vault = Arc::new(crypto::Vault::open(&data.join("server.key"))?);
        let settings = settings::SettingsStore::open(data.join("settings.json"))?;
        let store = store::Store::open(&data.join("relay.db"), vault)?;
        let metrics = metrics::Metrics::new(store.month_out(util::now()));
        let audit = audit::Audit::new();
        audit.configure(&settings.get(), util::now());
        Ok(Arc::new(Ctx {
            settings,
            store,
            pipes: pipes::Pipes::new(),
            directory: directory::Directory::new(),
            limits: limits::Limits::new(),
            audit,
            metrics,
            memory_kb: util::machine_kb(),
        }))
    }
}
