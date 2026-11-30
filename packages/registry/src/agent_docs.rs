//! Plugin **agent-doc** validation — the `res/agents/<folder>/{tools,skills}/<stem>.md`
//! front-matter contract.
//!
//! Every plugin ships human-authored markdown describing its agent-facing
//! tools and skills. Each file is front-matter-first: a `+++ … +++` block
//! holding **TOML** (not YAML `---`), followed by the prose body. A tool doc
//! carries `name`, `agent`, and a `[description]` table with `en = "…"`;
//! a skill doc adds `execution_mode`.
//!
//! Two facts make this worth a validator of its own:
//!
//! - **`execution_mode` is a closed vocabulary** — the authoritative spelling
//!   is exactly `read` | `write` | `edge`. The plana `ExecutionMode` parser is
//!   deliberately *wider* (its `FromStr` also folds the aliases `query` /
//!   `read_only` into `Read`), but that width is a parsing convenience, **not**
//!   the contract: an off-vocabulary value the plana parser does recognise
//!   (an alias) parses to `Read`, and the validator exists so that narrowing
//!   is a reviewed decision rather than something that happens silently at
//!   parse time. This validator is therefore **strict** — exactly the three
//!   canonical spellings, rejecting aliases and every other spelling — so a
//!   value whose runtime meaning differs from what the author wrote is caught
//!   in review.
//! - **The registry never reads these files today** — `PluginManifest::validate`
//!   only shape-gates the manifest's `stems` arrays (character class, length,
//!   per-agent cap, uniqueness); it is disk-agnostic and never opens the
//!   markdown, so it can say neither whether a stem names a doc that exists
//!   nor what that doc declares. This module is a *new*, filesystem-aware
//!   checker, deliberately kept out of
//!   [`crate::manifest::PluginManifest::validate`].
//!
//! The checker is a pure function library plus a directory walker. It reports
//! **every** violation across a whole plugin (not just the first one), so a
//! single pass can fix an entire plugin set at once. Unknown front-matter keys
//! (e.g. the `[[related_tools]]` stray already present in a few plugins) are
//! **informational**: they land in [`AgentDocReport::unknown_keys`] but never
//! flip [`AgentDocReport::ok`] to `false`, so the existing strays surface
//! without hard-failing the check.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The authoritative, **closed** set of `execution_mode` spellings.
///
/// This is the contract-level vocabulary. It is intentionally narrower than
/// what the plana `ExecutionMode` `FromStr` accepts: that parser additionally
/// folds the aliases `query` and `read_only` into `Read`. Accepting them here
/// would let a value whose runtime meaning is `Read` be written as something
/// else and hide in review.
pub const EXECUTION_MODE_VOCABULARY: [&str; 3] = ["read", "write", "edge"];

/// Whether a markdown file describes a **tool** or a **skill**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocKind {
    Tool,
    Skill,
}

impl DocKind {
    /// The subdirectory this kind lives in, relative to the agents folder.
    pub fn as_dir(&self) -> &'static str {
        match self {
            Self::Tool => "tools",
            Self::Skill => "skills",
        }
    }
}

impl std::fmt::Display for DocKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_dir())
    }
}

/// A single agent-doc identified by kind and its path relative to the agents
/// folder (e.g. `tools/cell_write.md`). The relative spelling keeps a report
/// portable across machines and CI checkouts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AgentDocRef {
    pub kind: DocKind,
    pub path: String,
}

impl std::fmt::Display for AgentDocRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.path)
    }
}

/// A missing required field on one doc.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldIssue {
    pub doc: AgentDocRef,
    pub field: String,
}

/// An `execution_mode` value outside the closed vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionModeIssue {
    pub doc: AgentDocRef,
    pub value: String,
}

/// An identity mismatch: the front matter disagrees with the filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityIssue {
    pub doc: AgentDocRef,
    pub expected: String,
    pub actual: String,
}

/// An unknown top-level front-matter key. **Informational only** — see the
/// module docs; these never affect [`AgentDocReport::ok`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownKeyIssue {
    pub doc: AgentDocRef,
    pub key: String,
}

/// The aggregate result of validating a plugin's agent-doc tree.
///
/// `ok` is `false` only when a *contract* violation is present — no readable
/// front matter (absent block, unclosed block, invalid TOML, or a doc that
/// could not be read at all), a missing required field, a bad
/// `execution_mode`, or an identity mismatch. Unknown keys are carried
/// alongside but do not count.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDocReport {
    pub ok: bool,
    pub missing_front_matter: Vec<AgentDocRef>,
    pub missing_fields: Vec<FieldIssue>,
    pub bad_execution_mode: Vec<ExecutionModeIssue>,
    pub agent_mismatch: Vec<IdentityIssue>,
    pub name_mismatch: Vec<IdentityIssue>,
    pub unknown_keys: Vec<UnknownKeyIssue>,
}

impl AgentDocReport {
    fn new() -> Self {
        Self::default()
    }

    /// Recompute `ok` from the contract-violating buckets.
    fn finalize(mut self) -> Self {
        self.ok = self.missing_front_matter.is_empty()
            && self.missing_fields.is_empty()
            && self.bad_execution_mode.is_empty()
            && self.agent_mismatch.is_empty()
            && self.name_mismatch.is_empty();
        self
    }
}

/// The parsed front matter of one agent doc.
///
/// Fields are `Option` so the validator can name *which* required field is
/// missing per [`DocKind`], rather than failing the whole parse. Unknown
/// top-level keys are captured by the flattened map and surfaced as
/// informational [`AgentDocReport::unknown_keys`].
#[derive(Debug, Clone, Default, Deserialize)]
struct AgentDocFrontMatter {
    name: Option<String>,
    agent: Option<String>,
    description: Option<DescriptionTable>,
    execution_mode: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct DescriptionTable {
    en: Option<String>,
}

/// A fully validated agent doc: the kind plus its resolved front matter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDoc {
    pub kind: DocKind,
    /// Declared `name`; for a well-formed doc this equals the file stem.
    pub name: String,
    /// Declared `agent`; for a well-formed doc this equals the folder name.
    pub agent: String,
    /// The English description line, when present.
    pub description_en: Option<String>,
    /// The validated `execution_mode`, present only for skills: a skill's
    /// declared value is carried here (and its *presence* is checked by the
    /// report builder), while a tool's declaration — a field outside the tool
    /// contract — is discarded here after the closed-vocabulary check has
    /// already rejected any off-vocabulary spelling, so this is always `None`
    /// for [`DocKind::Tool`].
    pub execution_mode: Option<String>,
}

/// Failure to parse one agent doc's front matter.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AgentDocError {
    /// The file has no `+++ … +++` block at the top.
    #[error("missing TOML front matter (expected a `+++ … +++` block at the top)")]
    MissingFrontMatter,
    /// The file opens a `+++` block but never closes it.
    #[error("unclosed TOML front matter (opened `+++` but found no closing `+++`)")]
    UnclosedFrontMatter,
    /// The front matter is not valid TOML.
    #[error("invalid TOML front matter: {0}")]
    Toml(String),
}

/// Parse one agent doc's text into an [`AgentDoc`].
///
/// `kind` selects which fields are required; the *presence* checks happen
/// later (in [`validate_agent_doc_dir`]) so a single doc can be parsed
/// standalone and still report every missing field through the report. This
/// function only guarantees the front matter exists, is well-formed TOML, and
/// that any declared `execution_mode` is inside the closed vocabulary.
pub fn parse_agent_doc(text: &str, kind: DocKind) -> Result<AgentDoc, AgentDocError> {
    let front = parse_front_matter(text)?;

    // Reject non-canonical execution_mode spellings eagerly so a standalone
    // parse of a skill doc cannot smuggle an alias through. Presence of the
    // field is checked by the report builder (skills only).
    if let Some(mode) = &front.execution_mode
        && !EXECUTION_MODE_VOCABULARY.contains(&mode.as_str())
    {
        return Err(AgentDocError::Toml(format!(
            "execution_mode {mode:?} is outside the closed vocabulary \
                 {EXECUTION_MODE_VOCABULARY:?}"
        )));
    }

    // `execution_mode` is a skill-only field (see the module header). The
    // vocabulary check above has already refused any bad spelling regardless
    // of kind; what remains is to keep the tool contract clean by not
    // carrying a tool's stray declaration into the parsed doc.
    let execution_mode = match kind {
        DocKind::Skill => front.execution_mode,
        DocKind::Tool => None,
    };

    Ok(AgentDoc {
        kind,
        name: front.name.unwrap_or_default(),
        agent: front.agent.unwrap_or_default(),
        description_en: front.description.and_then(|d| d.en),
        execution_mode,
    })
}

/// Split off and TOML-parse the leading `+++ … +++` block.
fn parse_front_matter(text: &str) -> Result<AgentDocFrontMatter, AgentDocError> {
    let mut lines = text.lines();
    match lines.next() {
        Some(first) if first.trim_end() == "+++" => {}
        _ => return Err(AgentDocError::MissingFrontMatter),
    }

    let mut toml_lines: Vec<&str> = Vec::new();
    let mut closed = false;
    for line in lines {
        if line.trim_end() == "+++" {
            closed = true;
            break;
        }
        toml_lines.push(line);
    }
    if !closed {
        return Err(AgentDocError::UnclosedFrontMatter);
    }

    let raw = toml_lines.join("\n");
    if raw.trim().is_empty() {
        return Ok(AgentDocFrontMatter::default());
    }
    toml::from_str(&raw).map_err(|e: toml::de::Error| AgentDocError::Toml(e.to_string()))
}

/// Whether a doc stem is inside the runtime doc vocabulary, matching the
/// shape the runtime doc loaders enforce (lowercase, digits and `_`, ≤64
/// chars). A stem of `bad-stem.md` or `Bad-Stem.md` is not a doc the runtime
/// would read, so validating it would be a false negative — a violation named
/// in a file that never loads.
fn is_doc_stem(stem: &str) -> bool {
    !stem.is_empty()
        && stem.len() <= 64
        && stem
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Validate every `.md` under `<dir>/tools/` and `<dir>/skills/` against the
/// folder's own name.
///
/// `dir` is the agents folder for one plugin (e.g.
/// `official-plugins/<plugin>/res/agents/<folder>`); `folder_name` is that
/// trailing folder, which every doc's `agent` field must equal. Every `.md`
/// file's `name` field must equal its own file stem. The returned report lists
/// **all** violations so a plugin can be fixed in one pass.
///
/// Absent subdirectories are not an error — a plugin may ship only tools, or
/// only skills.
pub fn validate_agent_doc_dir(dir: &Path, folder_name: &str) -> std::io::Result<AgentDocReport> {
    let mut report = AgentDocReport::new();

    for kind in [DocKind::Tool, DocKind::Skill] {
        let sub = dir.join(kind.as_dir());
        let entries = match fs::read_dir(&sub) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };

        // Skip what the runtime doc loaders skip: a symlink or directory is
        // not a doc (never followed), and a stem outside the doc vocabulary
        // is not a doc either. Reading symlinks here would validate files that
        // live outside the plugin tree and are loaded by nothing — naming a
        // violation in a file that never loads. This is a partial mirror: the
        // runtime also caps per-doc bytes and docs-per-section, which this
        // checker does not reproduce (see the module note).
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()) == Some("md")
                    && std::fs::symlink_metadata(p)
                        .map(|m| m.is_file())
                        .unwrap_or(false)
                    && p.file_stem()
                        .and_then(|s| s.to_str())
                        .is_some_and(is_doc_stem)
            })
            .collect();
        paths.sort();
        for path in paths {
            validate_one(&path, kind, dir, folder_name, &mut report);
        }
    }

    Ok(report.finalize())
}

/// Validate a single doc file, folding every violation into `report`.
///
/// Nothing here aborts the scan: a doc that cannot be read is one doc's
/// violation, recorded like any other so the report still names every other
/// doc's problems in the same pass.
fn validate_one(
    path: &Path,
    kind: DocKind,
    dir: &Path,
    folder_name: &str,
    report: &mut AgentDocReport,
) {
    let rel = path
        .strip_prefix(dir)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let reference = AgentDocRef { kind, path: rel };

    // An unreadable doc — permission denied, non-UTF-8 bytes, a file that
    // vanished between `read_dir` and now — has no readable front matter. It
    // belongs in the same bucket as a missing block, and the walk continues
    // past it. (Only a failure to *enumerate* a subdirectory is still fatal;
    // see `validate_agent_doc_dir`.)
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => {
            report.missing_front_matter.push(reference);
            return;
        }
    };

    // Front matter: parse, or record and stop for this doc (its other fields
    // are meaningless without a block).
    let front = match parse_front_matter(&text) {
        Ok(front) => front,
        Err(AgentDocError::MissingFrontMatter | AgentDocError::UnclosedFrontMatter) => {
            report.missing_front_matter.push(reference);
            return;
        }
        // A doc whose front matter is not valid TOML has no usable block: its
        // other fields cannot be read, so record it and stop. (A bad
        // `execution_mode` is a different case — it parses fine as TOML and is
        // named by value in `bad_execution_mode` further down.)
        Err(AgentDocError::Toml(_)) => {
            report.missing_front_matter.push(reference);
            return;
        }
    };

    // Unknown top-level keys: informational, never affects `ok`.
    for key in front.extra.keys() {
        report.unknown_keys.push(UnknownKeyIssue {
            doc: reference.clone(),
            key: key.clone(),
        });
    }

    // Required fields per kind.
    if front.name.as_deref().is_none_or(str::is_empty) {
        report.missing_fields.push(FieldIssue {
            doc: reference.clone(),
            field: "name".into(),
        });
    }
    if front.agent.as_deref().is_none_or(str::is_empty) {
        report.missing_fields.push(FieldIssue {
            doc: reference.clone(),
            field: "agent".into(),
        });
    }
    let has_description = front
        .description
        .as_ref()
        .and_then(|d| d.en.as_deref())
        .is_some_and(|en| !en.is_empty());
    if !has_description {
        report.missing_fields.push(FieldIssue {
            doc: reference.clone(),
            field: "description.en".into(),
        });
    }
    if matches!(kind, DocKind::Skill)
        && front.execution_mode.as_deref().is_none_or(|m| m.is_empty())
    {
        report.missing_fields.push(FieldIssue {
            doc: reference.clone(),
            field: "execution_mode".into(),
        });
    }

    // Closed-vocabulary check — strict, aliases and case variants rejected.
    if let Some(mode) = &front.execution_mode
        && !EXECUTION_MODE_VOCABULARY.contains(&mode.as_str())
    {
        report.bad_execution_mode.push(ExecutionModeIssue {
            doc: reference.clone(),
            value: mode.clone(),
        });
    }

    // Identity: `agent` == folder, `name` == file stem.
    if let Some(agent) = &front.agent
        && agent != folder_name
    {
        report.agent_mismatch.push(IdentityIssue {
            doc: reference.clone(),
            expected: folder_name.to_string(),
            actual: agent.clone(),
        });
    }
    if let Some(name) = &front.name
        && *name != stem
    {
        report.name_mismatch.push(IdentityIssue {
            doc: reference.clone(),
            expected: stem,
            actual: name.clone(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const TOOL: &str = "+++\n\
        name = \"cell_write\"\n\
        agent = \"excel\"\n\
        \n\
        [description]\n\
        en = \"Write cells into a workbook copy\"\n\
        +++\n\
        \n\
        # Tool: cell_write\n";

    const SKILL_READ: &str = "+++\n\
        name = \"unclog_lane\"\n\
        agent = \"kanban\"\n\
        execution_mode = \"read\"\n\
        \n\
        [description]\n\
        en = \"Propose moves for a lane over its WIP limit\"\n\
        +++\n";

    #[test]
    fn valid_tool_doc_parses() {
        let doc = parse_agent_doc(TOOL, DocKind::Tool).expect("valid tool");
        assert_eq!(doc.name, "cell_write");
        assert_eq!(doc.agent, "excel");
        assert_eq!(
            doc.description_en.as_deref(),
            Some("Write cells into a workbook copy")
        );
        assert_eq!(doc.execution_mode, None);
    }

    #[test]
    fn valid_skill_doc_parses() {
        let doc = parse_agent_doc(SKILL_READ, DocKind::Skill).expect("valid skill");
        assert_eq!(doc.name, "unclog_lane");
        assert_eq!(doc.execution_mode.as_deref(), Some("read"));
    }

    #[test]
    fn tool_execution_mode_declaration_is_not_carried() {
        // `execution_mode` is a skill-only field. A tool doc that declares it
        // anyway must not have that stray value carried into the parsed doc,
        // even when the spelling is inside the closed vocabulary — the tool
        // contract carries `name`/`agent`/`[description]` and nothing else.
        let tool_with_mode = "+++\n\
            name = \"cell_write\"\n\
            agent = \"excel\"\n\
            execution_mode = \"read\"\n\
            \n\
            [description]\n\
            en = \"Write cells into a workbook copy\"\n\
            +++\n";
        let doc = parse_agent_doc(tool_with_mode, DocKind::Tool)
            .expect("stray field is not a parse error");
        assert_eq!(doc.kind, DocKind::Tool);
        assert_eq!(doc.name, "cell_write");
        assert_eq!(doc.agent, "excel");
        assert_eq!(
            doc.execution_mode, None,
            "a tool's execution_mode declaration must be discarded, not carried"
        );
    }

    #[test]
    fn tool_off_vocabulary_execution_mode_is_still_rejected() {
        // Dropping a tool's declaration must not open a hole: the closed-
        // vocabulary check runs for every kind *before* the drop, so an alias
        // on a tool doc is still refused at parse time.
        let tool_with_alias = "+++\n\
            name = \"cell_write\"\n\
            agent = \"excel\"\n\
            execution_mode = \"query\"\n\
            \n\
            [description]\n\
            en = \"Write cells into a workbook copy\"\n\
            +++\n";
        let err = parse_agent_doc(tool_with_alias, DocKind::Tool)
            .expect_err("an alias on a tool doc must still be rejected");
        assert!(
            matches!(err, AgentDocError::Toml(ref msg) if msg.contains("\"query\"")),
            "expected the vocabulary refusal naming \"query\", got {err:?}"
        );
    }

    #[test]
    fn missing_front_matter_is_rejected() {
        // Negative control: a file with no `+++` block at all.
        let body = "# Tool: bare\n\nNo front matter here.\n";
        assert_eq!(
            parse_agent_doc(body, DocKind::Tool),
            Err(AgentDocError::MissingFrontMatter)
        );
    }

    #[test]
    fn skill_missing_execution_mode_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("kanban");
        let skills = agents.join("skills");
        fs::create_dir_all(&skills).unwrap();
        // Well-formed except it omits `execution_mode`.
        fs::write(
            skills.join("unclog_lane.md"),
            "+++\nname = \"unclog_lane\"\nagent = \"kanban\"\n\n[description]\n\
             en = \"Propose moves\"\n+++\n",
        )
        .unwrap();

        let report = validate_agent_doc_dir(&agents, "kanban").unwrap();
        assert!(
            !report.ok,
            "a skill without execution_mode must fail the report"
        );
        assert!(
            report
                .missing_fields
                .iter()
                .any(|f| f.doc.path == "skills/unclog_lane.md" && f.field == "execution_mode")
        );
        // Negative control: the same doc *with* the field parses clean.
        let with = parse_agent_doc(SKILL_READ, DocKind::Skill).unwrap();
        assert_eq!(with.execution_mode.as_deref(), Some("read"));
    }

    #[test]
    fn execution_mode_rejects_uppercase_and_aliases_strictly() {
        // The strict pin: capitalisation drift and plana aliases are all
        // rejected, because each would silently degrade to Read at runtime.
        for bad in ["Read", "query", "frobnicate"] {
            let text = format!(
                "+++\nname = \"s\"\nagent = \"kanban\"\nexecution_mode = \"{bad}\"\n\n\
                 [description]\nen = \"d\"\n+++\n"
            );
            let doc = parse_agent_doc(&text, DocKind::Skill);
            assert!(
                matches!(doc, Err(AgentDocError::Toml(_))),
                "execution_mode {bad:?} must be rejected strictly"
            );
        }
        // Negative control: the canonical spellings all parse.
        for good in EXECUTION_MODE_VOCABULARY {
            let text = format!(
                "+++\nname = \"s\"\nagent = \"kanban\"\nexecution_mode = \"{good}\"\n\n\
                 [description]\nen = \"d\"\n+++\n"
            );
            let doc = parse_agent_doc(&text, DocKind::Skill).expect(good);
            assert_eq!(doc.execution_mode.as_deref(), Some(good));
        }
    }

    #[test]
    fn write_and_edge_are_accepted() {
        // Pins the vocabulary to more than just `read`.
        for mode in ["write", "edge"] {
            let text = format!(
                "+++\nname = \"s\"\nagent = \"kanban\"\nexecution_mode = \"{mode}\"\n\n\
                 [description]\nen = \"d\"\n+++\n"
            );
            let doc = parse_agent_doc(&text, DocKind::Skill).expect(mode);
            assert_eq!(doc.execution_mode.as_deref(), Some(mode));
        }
        // Negative control: one step outside is still rejected.
        assert!(matches!(
            parse_agent_doc(
                "+++\nname=\"s\"\nagent=\"k\"\nexecution_mode=\"read_only\"\n\n\
                 [description]\nen=\"d\"\n+++\n",
                DocKind::Skill
            ),
            Err(AgentDocError::Toml(_))
        ));
    }

    #[test]
    fn agent_mismatch_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("kanban");
        let tools = agents.join("tools");
        fs::create_dir_all(&tools).unwrap();
        // `agent` names a different folder than the one this doc lives in.
        fs::write(
            tools.join("move_card.md"),
            "+++\nname = \"move_card\"\nagent = \"excel\"\n\n[description]\n\
             en = \"Move a card\"\n+++\n",
        )
        .unwrap();

        let report = validate_agent_doc_dir(&agents, "kanban").unwrap();
        assert!(!report.ok);
        let mismatch = report
            .agent_mismatch
            .iter()
            .find(|m| m.doc.path == "tools/move_card.md")
            .expect("agent mismatch recorded");
        assert_eq!(mismatch.expected, "kanban");
        assert_eq!(mismatch.actual, "excel");
        // Negative control: matching folder yields no mismatch.
        assert!(
            validate_agent_doc_dir(&agents, "excel")
                .unwrap()
                .agent_mismatch
                .is_empty()
        );
    }

    #[test]
    fn name_mismatch_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("kanban");
        let tools = agents.join("tools");
        fs::create_dir_all(&tools).unwrap();
        // `name` disagrees with the file stem `move_card`.
        fs::write(
            tools.join("move_card.md"),
            "+++\nname = \"reorder_card\"\nagent = \"kanban\"\n\n[description]\n\
             en = \"Move a card\"\n+++\n",
        )
        .unwrap();

        let report = validate_agent_doc_dir(&agents, "kanban").unwrap();
        assert!(!report.ok);
        let mismatch = report
            .name_mismatch
            .iter()
            .find(|m| m.doc.path == "tools/move_card.md")
            .expect("name mismatch recorded");
        assert_eq!(mismatch.expected, "move_card");
        assert_eq!(mismatch.actual, "reorder_card");
        // Negative control: stem-matching name yields no mismatch.
        fs::write(
            tools.join("move_card.md"),
            "+++\nname = \"move_card\"\nagent = \"kanban\"\n\n[description]\n\
             en = \"Move a card\"\n+++\n",
        )
        .unwrap();
        assert!(
            validate_agent_doc_dir(&agents, "kanban")
                .unwrap()
                .name_mismatch
                .is_empty()
        );
    }

    #[test]
    fn out_of_vocabulary_stem_is_not_scanned() {
        // The runtime loader (scepter's res-tree reader) skips a doc whose
        // stem is outside the vocabulary — `bad-stem.md` is never loaded, so
        // validating it would be a false negative. The scanner must skip it
        // too. To make that observable, the out-of-vocabulary doc carries a
        // **real** violation (`agent` disagrees with the folder): if the
        // filter were relaxed to scan everything, that violation would reach
        // the report and this test would go red. A well-formed doc next to it
        // is still scanned.
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("kanban");
        let tools = agents.join("tools");
        fs::create_dir_all(&tools).unwrap();
        fs::write(
            tools.join("bad-stem.md"),
            "+++\nname = \"bad_stem\"\nagent = \"WRONGAGENT\"\n\n[description]\n\
             en = \"never scanned\"\n+++\n",
        )
        .unwrap();
        fs::write(
            tools.join("good_stem.md"),
            "+++\nname = \"good_stem\"\nagent = \"kanban\"\n\n[description]\n\
             en = \"scanned\"\n+++\n",
        )
        .unwrap();

        // With the filter in force the violating out-of-vocabulary doc is
        // skipped, so nothing surfaces and the folder reads clean.
        let report = validate_agent_doc_dir(&agents, "kanban").unwrap();
        assert!(
            report.ok,
            "the out-of-vocabulary doc must be skipped, not flagged"
        );
        assert!(
            report.agent_mismatch.is_empty(),
            "nothing from bad-stem.md should reach the report"
        );
        // Negative control: the good doc IS scanned. A violation in it
        // surfaces, proving the folder was actually walked.
        fs::write(
            tools.join("good_stem.md"),
            "+++\nname = \"good_stem\"\nagent = \"WRONGAGENT\"\n\n[description]\n\
             en = \"scanned\"\n+++\n",
        )
        .unwrap();
        let report = validate_agent_doc_dir(&agents, "kanban").unwrap();
        assert!(
            report
                .agent_mismatch
                .iter()
                .any(|m| m.doc.path == "tools/good_stem.md"),
            "the in-vocabulary doc must be scanned"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_doc_is_skipped_not_followed() {
        // The runtime loader skips a symlinked doc (it never follows one), so
        // the validator must not read through it either — the target may live
        // outside the plugin tree and be loaded by nothing.
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("kanban");
        let tools = agents.join("tools");
        fs::create_dir_all(&tools).unwrap();
        // A well-formed doc placed OUTSIDE the plugin tree, reachable only via
        // a symlink inside it. If the scanner followed the link it would
        // validate (and pass) a doc the runtime never loads.
        let outside = dir.path().join("outside.md");
        fs::write(
            &outside,
            "+++\nname = \"ghost\"\nagent = \"kanban\"\n\n[description]\n\
             en = \"never loaded\"\n+++\n",
        )
        .unwrap();
        symlink(&outside, tools.join("ghost.md")).unwrap();

        // This first half pins the SKIP (a well-formed target produces no
        // violation either way); the DISCRIMINATING half below re-points the
        // link at a violating doc, which is what actually separates "skipped"
        // from "followed". Do not read these two assertions as coverage of
        // the latter on their own.
        let report = validate_agent_doc_dir(&agents, "kanban").unwrap();
        assert!(report.ok, "the symlinked doc must be skipped");
        assert!(
            !report
                .missing_fields
                .iter()
                .any(|m| m.doc.path.contains("ghost")),
            "nothing from the symlink target should reach the report"
        );

        // The other half (post-merge review of akivili #121): the target above
        // is WELL-FORMED, so a scanner that followed the link would produce the
        // SAME observable result (ok=true) — that assertion could not tell
        // "skipped" from "followed and passed". Retarget the link at a
        // violation-bearing doc: if the walk ever follows it, the violation
        // shows up here by name.
        let broken = dir.path().join("outside_broken.md");
        fs::write(&broken, "# no front matter at all\n").unwrap();
        fs::remove_file(tools.join("ghost.md")).unwrap();
        symlink(&broken, tools.join("ghost.md")).unwrap();
        let report = validate_agent_doc_dir(&agents, "kanban").unwrap();
        assert!(
            report.ok,
            "a symlink to a VIOLATING doc must still be skipped, not reported: {report:?}"
        );
        assert!(
            !report
                .missing_front_matter
                .iter()
                .any(|m| m.path.contains("ghost")),
            "the broken target's violation must not surface through the link"
        );
    }

    #[test]
    fn unknown_keys_are_informational_only() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("devops");
        let tools = agents.join("tools");
        fs::create_dir_all(&tools).unwrap();
        // A stray `[[related_tools]]` table — present in the wild today.
        fs::write(
            tools.join("restart_service.md"),
            "+++\nname = \"restart_service\"\nagent = \"devops\"\n\n[description]\n\
             en = \"Restart a service\"\n\n[[related_tools]]\ntool = \"stop_service\"\n+++\n",
        )
        .unwrap();

        let report = validate_agent_doc_dir(&agents, "devops").unwrap();
        // Informational: the stray key is surfaced…
        assert_eq!(report.unknown_keys.len(), 1);
        assert_eq!(report.unknown_keys[0].key, "related_tools");
        assert_eq!(report.unknown_keys[0].doc.path, "tools/restart_service.md");
        // …but does NOT flip `ok` to false.
        assert!(
            report.ok,
            "unknown keys must be informational, not contract violations"
        );
        assert!(report.missing_fields.is_empty());
        assert!(report.bad_execution_mode.is_empty());
    }

    #[test]
    fn report_aggregates_multiple_violations() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("studio");
        let tools = agents.join("tools");
        let skills = agents.join("skills");
        fs::create_dir_all(&tools).unwrap();
        fs::create_dir_all(&skills).unwrap();

        // (1) missing front matter entirely.
        fs::write(tools.join("bare.md"), "# no block\n").unwrap();
        // (2) agent mismatch.
        fs::write(
            tools.join("export_slide.md"),
            "+++\nname = \"export_slide\"\nagent = \"ppt\"\n\n[description]\n\
             en = \"Export\"\n+++\n",
        )
        .unwrap();
        // (3) name mismatch.
        fs::write(
            skills.join("draft_outline.md"),
            "+++\nname = \"outline\"\nagent = \"studio\"\nexecution_mode = \"read\"\n\n\
             [description]\nen = \"Draft an outline\"\n+++\n",
        )
        .unwrap();
        // (4) bad execution_mode.
        fs::write(
            skills.join("apply_theme.md"),
            "+++\nname = \"apply_theme\"\nagent = \"studio\"\nexecution_mode = \"Write\"\n\n\
             [description]\nen = \"Apply a theme\"\n+++\n",
        )
        .unwrap();

        let report = validate_agent_doc_dir(&agents, "studio").unwrap();
        assert!(!report.ok);
        // Every violation is listed, not just the first.
        assert_eq!(report.missing_front_matter.len(), 1);
        assert_eq!(report.agent_mismatch.len(), 1);
        assert_eq!(report.name_mismatch.len(), 1);
        assert_eq!(report.bad_execution_mode.len(), 1);
        assert_eq!(report.bad_execution_mode[0].value, "Write");
        assert!(report.unknown_keys.is_empty());
    }

    #[test]
    fn an_unreadable_doc_is_reported_and_the_scan_continues() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("studio");
        let tools = agents.join("tools");
        fs::create_dir_all(&tools).unwrap();

        // Sorts first, so the walk reaches it BEFORE the good doc: the scan
        // must keep going past it. Bytes that are not valid UTF-8.
        fs::write(tools.join("a_binary.md"), [0xFF, 0xFE, 0x00, 0x80, 0xC0]).unwrap();
        // A well-formed doc that must still be reached and found clean.
        fs::write(
            tools.join("z_export.md"),
            "+++\nname = \"z_export\"\nagent = \"studio\"\n\n[description]\n\
             en = \"Export\"\n+++\n",
        )
        .unwrap();

        let report = validate_agent_doc_dir(&agents, "studio")
            .expect("one unreadable doc must not abort the whole-plugin scan");
        assert!(!report.ok);
        assert_eq!(
            report.missing_front_matter.len(),
            1,
            "exactly the unreadable doc is named: {report:?}"
        );
        assert_eq!(report.missing_front_matter[0].path, "tools/a_binary.md");
        // The good doc was still reached and found clean.
        assert!(report.missing_fields.is_empty(), "{report:?}");
        assert!(report.agent_mismatch.is_empty(), "{report:?}");
        assert!(report.name_mismatch.is_empty(), "{report:?}");
    }

    #[test]
    fn report_serializes_to_json() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("kanban");
        let tools = agents.join("tools");
        fs::create_dir_all(&tools).unwrap();
        fs::write(
            tools.join("bare.md"),
            "+++\nname = \"bare\"\nagent = \"other\"\nexecution_mode = \"query\"\n+++\n",
        )
        .unwrap();

        let report = validate_agent_doc_dir(&agents, "kanban").unwrap();
        let json = serde_json::to_string(&report).expect("report is Serialize");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        // Spot-check the structured fields a CI consumer would read.
        assert_eq!(value["ok"], serde_json::Value::Bool(false));
        // `bare.md` declares name+agent but no `[description].en`, and uses the
        // alias `query`: each lands in its own structured bucket.
        let missing: Vec<&str> = value["missing_fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["field"].as_str().unwrap())
            .collect();
        assert!(missing.contains(&"description.en"), "missing: {missing:?}");
        assert_eq!(value["bad_execution_mode"][0]["value"], "query");
        assert_eq!(value["agent_mismatch"][0]["expected"], "kanban");
        assert_eq!(value["agent_mismatch"][0]["actual"], "other");
    }
}
