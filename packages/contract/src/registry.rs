//! The manifest section registry — D-2's "schema evolution channel" as data.
//!
//! Every top-level key `PluginManifest` (schema 1) defines is one row here,
//! with the lane that carries it and the schema generation that introduced
//! it. Until this table existed the same facts lived in three hand-kept
//! places that could drift silently: the struct itself, the loader's
//! fourteen-name `MANIFEST_ONLY_SECTIONS` list (zero tests), and the
//! five-step registration prose in the struct's doc comment. The table is
//! the single home; the struct, the root gate and the config lane are
//! pinned to it by tests on both sides (see `PluginManifest`'s tests and
//! the loader's).
//!
//! # Lanes
//!
//! A key's lane says which surfaces carry it:
//!
//! - [`Lane::Both`] — the manifest AND the config lane's `[[plugin]]`
//!   entry (`ConfigManifest`: `id`, `version`, `provider`, `form`,
//!   `capabilities`).
//! - [`Lane::ManifestOnly`] — manifest only; the config lane refuses it
//!   **by name** at the config root (the loader's root check reads this
//!   set instead of a hand-copied list).
//! - [`Lane::Manifest`] — manifest only; the config lane's `[[plugin]]`
//!   entry refuses it as an unknown field (it is not in the named root
//!   list). The split between `ManifestOnly` and `Manifest` is the
//!   asymmetry the loader's channel table already documents — encoded
//!   here so it is visible in data rather than in two places at once.
//!
//! # Evolution (the user's 2026-11-30 rulings)
//!
//! - **Additive only within a schema.** A key that is in
//!   [`FROZEN_AT_SCHEMA_1`] must stay in [`SECTIONS`] for as long as
//!   `SCHEMA == 1`; removing one is an interpretation break and bumps the
//!   schema. the `frozen_sections_never_disappear` test (under `cfg(test)`) pins it.
//! - **Deprecation is a warning period, then a refusal.** A row may carry
//!   a [`Deprecation`]: the key stays known (so a manifest that still
//!   writes it parses), the validator reports it as a warning while
//!   `remove_in > SCHEMA`, and refuses it by name once `remove_in <= SCHEMA`.
//!   Nothing is deprecated today; the mechanism is [`judge_extra_key`],
//!   which the registry validator calls for every key that lands in
//!   `PluginManifest::extra`.
//!
//! Zero dependencies, like the rest of this crate.

/// Which surfaces carry a section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// The manifest and the config lane's `[[plugin]]` entry.
    Both,
    /// Manifest only; the config lane refuses it by name at its root.
    ManifestOnly,
    /// Manifest only. The config lane's `[[plugin]]` entry refuses it as
    /// an unknown field; at the config ROOT it is tolerated and dropped
    /// (not in the named refusal set — the lane's loader table records
    /// both channels).
    Manifest,
}

/// A deprecated section's lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deprecation {
    /// The schema generation that deprecated the key.
    pub since: u32,
    /// The key that replaces it, when there is one.
    pub replaced_by: Option<&'static str>,
    /// The schema generation from which the key is REFUSED rather than
    /// warned about.
    pub remove_in: u32,
}

/// One top-level manifest key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionSpec {
    /// The TOML key as written in the manifest (`requires-contract`, not
    /// the Rust field name).
    pub key: &'static str,
    /// Which surfaces carry it.
    pub lane: Lane,
    /// The schema generation that introduced it.
    pub since: u32,
    /// Set once the key is deprecated; `None` while it is live.
    pub deprecated: Option<Deprecation>,
}

const fn live(key: &'static str, lane: Lane) -> SectionSpec {
    SectionSpec {
        key,
        lane,
        since: 1,
        deprecated: None,
    }
}

/// Every top-level key schema 1 defines, in the struct's declaration order.
pub const SECTIONS: &[SectionSpec] = &[
    live("schema", Lane::Manifest),
    live("id", Lane::Both),
    live("version", Lane::Both),
    live("provider", Lane::Both),
    live("description", Lane::Manifest),
    live("title_i18n", Lane::Manifest),
    live("description_i18n", Lane::Manifest),
    live("form", Lane::Both),
    live("class", Lane::Manifest),
    live("platforms", Lane::Manifest),
    live("venue", Lane::Manifest),
    live("capabilities", Lane::Both),
    // The one key whose TOML spelling differs from its Rust field name.
    live("requires-contract", Lane::ManifestOnly),
    live("trust", Lane::ManifestOnly),
    live("upgrade", Lane::ManifestOnly),
    live("migrations", Lane::ManifestOnly),
    live("config", Lane::Manifest),
    live("system", Lane::Manifest),
    live("resources", Lane::ManifestOnly),
    live("attachments", Lane::ManifestOnly),
    live("agents", Lane::ManifestOnly),
    live("agent_tools", Lane::ManifestOnly),
    live("installs", Lane::ManifestOnly),
    live("mcp_servers", Lane::ManifestOnly),
    live("dependencies", Lane::ManifestOnly),
    live("permissions", Lane::ManifestOnly),
    live("scene", Lane::ManifestOnly),
    live("twin", Lane::ManifestOnly),
    live("pipeline", Lane::ManifestOnly),
];

/// The key set when the additive-only rule was adopted (2026-11-30, user
/// ruling). Every name here must remain in [`SECTIONS`] while `SCHEMA == 1`.
pub const FROZEN_AT_SCHEMA_1: &[&str] = &[
    "schema",
    "id",
    "version",
    "provider",
    "description",
    "title_i18n",
    "description_i18n",
    "form",
    "class",
    "platforms",
    "venue",
    "capabilities",
    "requires-contract",
    "trust",
    "upgrade",
    "migrations",
    "config",
    "system",
    "resources",
    "attachments",
    "agents",
    "agent_tools",
    "installs",
    "mcp_servers",
    "dependencies",
    "permissions",
    "scene",
    "twin",
];

/// Looks a key up in the registry.
pub fn section(key: &str) -> Option<&'static SectionSpec> {
    SECTIONS.iter().find(|spec| spec.key == key)
}

/// The keys the config lane refuses by name at its root.
pub fn manifest_only_sections() -> impl Iterator<Item = &'static str> {
    SECTIONS
        .iter()
        .filter(|s| s.lane == Lane::ManifestOnly)
        .map(|s| s.key)
}

/// What the manifest validator does with a key that landed in `extra`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtraKeyVerdict {
    /// No row: a typo, or a key from a newer revision.
    Unknown,
    /// Known and deprecated, not yet removed: warn, do not refuse.
    Deprecated(String),
    /// Known, deprecated, and `remove_in` has arrived: refuse.
    Removed { remove_in: u32 },
}

/// Judges one `extra` key against its row and the current schema. Pure —
/// the row is a parameter so the deprecation machinery is testable with
/// synthetic rows while nothing real is deprecated.
pub fn judge_extra_key(spec: Option<&SectionSpec>, key: &str, schema: u32) -> ExtraKeyVerdict {
    let Some(spec) = spec else {
        return ExtraKeyVerdict::Unknown;
    };
    match spec.deprecated {
        None => ExtraKeyVerdict::Unknown,
        Some(dep) if dep.remove_in <= schema => ExtraKeyVerdict::Removed {
            remove_in: dep.remove_in,
        },
        Some(dep) => ExtraKeyVerdict::Deprecated(format!(
            "section '{key}' is deprecated since schema {}{}; it will be refused from schema {}",
            dep.since,
            dep.replaced_by
                .map(|r| format!(", use '{r}'"))
                .unwrap_or_default(),
            dep.remove_in,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_no_duplicate_keys() {
        let mut keys: Vec<&str> = SECTIONS.iter().map(|s| s.key).collect();
        keys.sort_unstable();
        let n = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), n, "duplicate section key in SECTIONS");
    }

    #[test]
    fn frozen_sections_never_disappear() {
        // The additive-only rule: within schema 1 a key may gain a
        // deprecation row but must keep its row. MUT:frozen-key-removed —
        // deleting any SECTIONS entry named here turns this red.
        for key in FROZEN_AT_SCHEMA_1 {
            assert!(
                section(key).is_some(),
                "schema-1 key '{key}' vanished from SECTIONS — removal is an interpretation break, bump SCHEMA"
            );
        }
        // And the frozen list is exactly the registry at adoption time:
        // a key added later is fine, a frozen key missing is not.
        let now: std::collections::BTreeSet<&str> = SECTIONS.iter().map(|s| s.key).collect();
        let frozen: std::collections::BTreeSet<&str> = FROZEN_AT_SCHEMA_1.iter().copied().collect();
        assert!(frozen.is_subset(&now), "frozen ⊄ current");
        assert_eq!(frozen.len(), 28);
    }

    #[test]
    fn lanes_split_the_way_the_surfaces_do() {
        let both: Vec<&str> = SECTIONS
            .iter()
            .filter(|s| s.lane == Lane::Both)
            .map(|s| s.key)
            .collect();
        assert_eq!(both, ["id", "version", "provider", "form", "capabilities"]);
        let named: Vec<&str> = manifest_only_sections().collect();
        assert_eq!(
            named,
            [
                "requires-contract",
                "trust",
                "upgrade",
                "migrations",
                "resources",
                "attachments",
                "agents",
                "agent_tools",
                "installs",
                "mcp_servers",
                "dependencies",
                "permissions",
                "scene",
                "twin",
                "pipeline",
            ]
        );
        assert_eq!(named.len(), 15, "the loader's named root-refusal set");
        // MUT:lane-widened — moving a ManifestOnly key to Both turns the
        // named list short and the loader's refusal set with it.
        assert_eq!(
            SECTIONS.iter().filter(|s| s.lane == Lane::Manifest).count(),
            9
        );
        assert_eq!(SECTIONS.len(), 29);
    }

    #[test]
    fn every_section_is_live_today() {
        assert!(SECTIONS.iter().all(|s| s.deprecated.is_none()));
    }

    #[test]
    fn extra_key_verdicts() {
        // Unknown: no row at all.
        assert_eq!(judge_extra_key(None, "typo", 1), ExtraKeyVerdict::Unknown);
        // Live row reached through extra cannot happen (the struct owns the
        // key) — but if it did, it is not a deprecation: Unknown.
        let live_row = section("id");
        assert_eq!(judge_extra_key(live_row, "id", 1), ExtraKeyVerdict::Unknown);
        // Synthetic deprecated row, before removal: a warning naming both
        // the replacement and the removal schema.
        let dep = SectionSpec {
            key: "old-runner",
            lane: Lane::ManifestOnly,
            since: 1,
            deprecated: Some(Deprecation {
                since: 1,
                replaced_by: Some("installs"),
                remove_in: 2,
            }),
        };
        assert_eq!(
            judge_extra_key(Some(&dep), "old-runner", 1),
            ExtraKeyVerdict::Deprecated(
                "section 'old-runner' is deprecated since schema 1, use 'installs'; it will be refused from schema 2".to_string()
            )
        );
        // At the removal schema it is refused, naming the schema.
        assert_eq!(
            judge_extra_key(Some(&dep), "old-runner", 2),
            ExtraKeyVerdict::Removed { remove_in: 2 }
        );
        assert_eq!(
            judge_extra_key(Some(&dep), "old-runner", 3),
            ExtraKeyVerdict::Removed { remove_in: 2 }
        );
        // Without a replacement the warning omits the clause.
        let bare = SectionSpec {
            key: "x",
            lane: Lane::Manifest,
            since: 1,
            deprecated: Some(Deprecation {
                since: 1,
                replaced_by: None,
                remove_in: 2,
            }),
        };
        assert_eq!(
            judge_extra_key(Some(&bare), "x", 1),
            ExtraKeyVerdict::Deprecated(
                "section 'x' is deprecated since schema 1; it will be refused from schema 2"
                    .to_string()
            )
        );
    }
}
