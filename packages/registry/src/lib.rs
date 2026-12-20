//! Plugin registry — the central facility for plugin resources.
//!
//! The registry unifies the scattered extension mechanisms behind one model:
//! host runtimes declare *what plugin resources they accept*
//! ([`HostAcceptance`]), plugin management lives in the registry
//! ([`Registry`]), and hosts are *fed* ([`ResourceFeed`]) a series of
//! resources at startup which they load one by one ([`ResourceHandle`]).
//!
//! The facility is discoverable, easily uninstallable, and auditable:
//!
//! - **Discoverable** — a plugin store is a plain root directory with one
//!   subdirectory per plugin (an `akivili.plugin.toml` manifest plus payload
//!   files); [`store::scan`] enumerates and validates it, and the
//!   `akivili-plugin list` / `check` CLI mirrors the same view for humans.
//! - **Easily uninstallable** — a plugin is fully described by its own
//!   subdirectory (delete it and the plugin is gone); the enable/disable
//!   switch lives in a `registry-state.json` next to the store root, never
//!   inside the plugin directory, so [`Registry::set_enabled`] never mutates
//!   plugin-owned files.
//! - **Auditable** — every discovery, validation, rejection, enable/disable
//!   toggle, fed item, load, and unload lands in an append-only JSONL audit
//!   log ([`audit::AuditLog`]); opening the log is fail-loud.
//! - **Path-confined** — file payloads are only ever read from inside the
//!   owning plugin's own directory: absolute paths, `..` walks, and
//!   symlink escapes are rejected at scan time and re-checked at
//!   feed/load time (see [`store::scan`]).
//! - **Size-capped** — every file payload is read under a configurable
//!   per-payload size cap
//!   ([`RegistryOptions::max_payload_bytes`], 8 MiB by default): an
//!   oversized payload rejects its plugin at scan time (the measured
//!   size lands in the `rejected` audit event) and fails loud at
//!   feed/load if it grew past the cap afterwards; the read itself is
//!   bounded, so a runaway payload can never dominate host memory.
//!
//! Resources are decoupled from service targets: the same registry feeds
//! webui styles/themes/modules ([`kinds::WEBUI_STYLE`] &c.), sandbox
//! environment variables ([`kinds::SANDBOX_ENV`]), and MCP tool
//! registrations ([`kinds::TOOL_MCP`]).
//!
//! Two registration modes are supported:
//!
//! 1. **Store plugins** — discovered from disk, filtered through host
//!    acceptance, and loaded via [`Registry::feed`] + [`Registry::load`].
//! 2. **Runtime-local resources** — registered in-process (never touching
//!    the disk store) via [`Registry::register_local`], the analogue of the
//!    plugin host's `registerMcpTool` family.
//!
//! The host's whole startup, in three steps — open, feed an acceptance,
//! then load each fed item and unload it when done:
//!
//! ```
//! use std::fs;
//! use akivili_registry::{HostAcceptance, Registry, ResourceKind};
//!
//! // A plugin store: one subdirectory per plugin, manifest inside.
//! let dir = tempfile::tempdir().unwrap();
//! let plugin = dir.path().join("acmestyle");
//! fs::create_dir_all(&plugin).unwrap();
//! fs::write(
//!     plugin.join("akivili.plugin.toml"),
//!     r#"
//! id = "acmestyle"
//! version = "1.0.0"
//! provider = "acme"
//! form = "web.resource"
//!
//! [[resources]]
//! kind = "webui.style"
//! order = 1
//!
//! [resources.payload.Inline]
//! body = "serif"
//! "#,
//! )
//! .unwrap();
//!
//! // 1) open: scan the store and start the audit log (fail-loud).
//! let registry = Registry::open(dir.path(), &dir.path().join("audit.jsonl")).unwrap();
//! // 2) feed the host's acceptance: an ordered, resolved resource series.
//! let feed = registry
//!     .feed(&HostAcceptance::new(
//!         "webui",
//!         vec![ResourceKind::new("webui.style").unwrap()],
//!     ))
//!     .unwrap();
//! // 3) load each fed item, apply it, then unload.
//! for item in feed.iter() {
//!     let handle = registry.load(&item.plugin_id, item.entry_index).unwrap();
//!     // ... apply the resource in the host ...
//!     handle.unload().unwrap();
//! }
//! assert_eq!(feed.len(), 1);
//! ```
//!
//! The v1 API is synchronous (`std::fs`) on purpose: the IO volume is tiny
//! and avoiding tokio keeps the crate consumable from any runtime.

pub mod acceptance;
pub mod agent_docs;
pub mod audit;
pub mod capabilities;
pub mod cli;
pub mod dependencies;
pub mod error;
pub mod feed;
pub mod forms;
pub mod handle;
#[cfg(test)]
mod hikari_descriptors;
pub mod kinds;
pub mod lanes;
pub mod manifest;
pub mod pack;
pub mod pipeline;
pub mod registry;
pub mod store;
pub mod trust;

pub use acceptance::{AttachmentAcceptance, HostAcceptance, KindFilter};
pub use agent_docs::{
    AgentDoc, AgentDocError, AgentDocRef, AgentDocReport, DocKind, EXECUTION_MODE_VOCABULARY,
    ExecutionModeIssue, FieldIssue, IdentityIssue, UnknownKeyIssue,
};
pub use audit::{AuditEvent, AuditLog};
pub use capabilities::{Capability, VOCABULARY};
pub use error::{RegistryError, RegistryResult};
pub use feed::{AttachmentFeed, AttachmentFeedItem, FeedItem, ResolvedPayload, ResourceFeed};
pub use forms::FormKind;
pub use handle::{LocalRegistration, ResourceHandle};
pub use kinds::ResourceKind;
pub use manifest::{
    AttachmentEntry, ConfigSection, ContractRef, FormalSection, MigrationEngine, MigrationEntry,
    MinTrust, PLATFORM_END_VOCABULARY, Payload, PluginManifest, ResourceEntry, RollbackPolicy,
    SCHEMA, SceneKindSpec, SceneSection, Surface, SystemSection, TrustSection, TwinKindSpec,
    TwinSection, UnknownVersionPolicy, UpgradeMode, UpgradeSection, UpgradeStrategy, Venue,
};
pub use pack::{PackError, PackReport, ResolvedKey, SIGNING_KEY_ENV};
pub use pipeline::{
    Handler, InputPortSpec, MAX_PARAMS_PER_NODE, MAX_PIPELINE_NODES, MAX_PORTS_PER_SIDE,
    OutputPortSpec, ParamType, PipelineNodeSpec, PipelineParamSpec, PipelineSection, PortType,
};
pub use registry::{DEFAULT_MAX_PAYLOAD_BYTES, Registry, RegistryOptions};
pub use store::{PluginRecord, Rejection, ScanResult};
