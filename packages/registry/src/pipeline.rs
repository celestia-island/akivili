//! The `[pipeline]` section: the node kinds a media-pipeline plugin owns.
//!
//! A pipeline plugin (the media pipeline view and its kin) does not ship a
//! closed node table inside a host — it **declares** the node kinds it can
//! instantiate, the ports they connect with, the parameters they take and
//! the handler that executes each one. The wire shape mirrors `[scene]`: a
//! single optional top-level `[pipeline]` table whose node kinds sit under
//! `[[pipeline.nodes]]`, so `[[pipeline]]` does not deserialize into
//! `Option<PipelineSection>`.
//!
//! ```toml
//! [pipeline]
//!
//! [[pipeline.nodes]]
//! kind = "text_to_image"
//! summary = "Text → image"
//! inputs = [{ id = "prompt", type = "text", required = true }]
//! outputs = [{ id = "image", type = "image" }]
//! params = [{ name = "size", type = "string" }]
//! capabilities = ["gen.image"]
//! handler = "mcp:produce-tools"
//! ```
//!
//! Three rules give the section its teeth, and each is checked here so the
//! consumer (the host that executes pipelines) never has to re-check them:
//!
//! - **Bounded shape, no regular expressions in the payload.** Port types
//!   and parameter types come from closed vocabularies; every list has a
//!   cap; a parameter is `name` + `type` + `required` and nothing else; a
//!   summary is one line of at most 256 characters; and the whole section,
//!   as it lands on the wire, must fit in 16 KiB. The REA incident's lesson
//!   — a schema surface that can grow without bound — cannot recur through
//!   this section.
//! - **A handler resolves against this manifest.** `host` runs in the host
//!   itself; `mcp:<server-id>` must name a declared `[[mcp_servers]]` entry,
//!   and `agent:<folder>` a declared `[[agents]]` folder. This is not the
//!   `[[agent_tools]]` origin vocabulary (`host | js | mcp:<id>`): the two
//!   sets differ — `js` exists only there, `agent:` only here — and other
//!   manifest cross-references (`requires-contract`, `[[dependencies]]`)
//!   deliberately point outside this file.
//! - **Unknown keys are refused by name**, at the section, the node, the
//!   port and the parameter, so a misspelled key cannot silently drop a
//!   declaration.
//!
//! Like `[scene]`, akivili does **not** require `nodes` to be non-empty: that
//! is the pipeline-aware consumer's rule, not the registry's.

use serde::{Deserialize, Serialize};

use crate::error::{RegistryError, RegistryResult};

/// Cap on `[[pipeline.nodes]]` entries per manifest.
pub const MAX_PIPELINE_NODES: usize = 64;
/// Cap on input ports (and, separately, output ports) per node.
pub const MAX_PORTS_PER_SIDE: usize = 16;
/// Cap on parameters per node.
pub const MAX_PARAMS_PER_NODE: usize = 32;
/// Cap on capability tags per node.
pub const MAX_CAPABILITIES_PER_NODE: usize = 8;
/// Cap on a node summary: characters, and a single line.
pub const MAX_SUMMARY_LEN: usize = 256;
/// Cap on the whole section as it lands on the wire (the TOML text).
pub const MAX_PIPELINE_SECTION_BYTES: usize = 16 * 1024;

const MAX_KIND_LEN: usize = 64;
const MAX_ID_LEN: usize = 32;
const MAX_CAPABILITY_LEN: usize = 64;

/// The `[pipeline]` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PipelineSection {
    /// The node kinds this plugin owns. Empty default = the plugin declares
    /// no nodes (legal at the akivili layer).
    #[serde(default)]
    pub nodes: Vec<PipelineNodeSpec>,
}

/// One node kind declared under `[[pipeline.nodes]]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineNodeSpec {
    /// The node kind (dotted / kebab / snake, lowercase; unique within the
    /// manifest), e.g. `text_to_image` or `shot.render`.
    pub kind: String,
    /// A one-line human-readable summary of what the node does.
    pub summary: String,
    /// Input ports. Empty default = the node takes no inputs.
    #[serde(default)]
    pub inputs: Vec<InputPortSpec>,
    /// Output ports. Empty default = the node produces no outputs.
    #[serde(default)]
    pub outputs: Vec<OutputPortSpec>,
    /// Parameters the node accepts. Empty default = none.
    #[serde(default)]
    pub params: Vec<PipelineParamSpec>,
    /// Executor-side feature tags a node of this kind needs to run (e.g.
    /// `gen.image`): each `^[a-z0-9]+([._:-][a-z0-9]+)*$` (<= 64 chars), at
    /// most 8, unique. These name what the *executor* must provide — not the
    /// manifest's grant vocabulary — so the consumer resolves them against
    /// its own capability table. Empty = none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// What executes a node of this kind.
    pub handler: Handler,
}

/// An input port: `{ id, type, required? }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputPortSpec {
    /// Port id, `^[a-z0-9_]+$` (<= 32 chars), unique within the node's inputs.
    pub id: String,
    /// What flows in.
    #[serde(rename = "type")]
    pub r#type: PortType,
    /// Whether the executor must wire this port. Defaults to `false`.
    #[serde(default)]
    pub required: bool,
}

/// An output port: `{ id, type }`. `required` is refused here by name — it
/// means nothing on an output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputPortSpec {
    /// Port id, `^[a-z0-9_]+$` (<= 32 chars), unique within the node's outputs.
    pub id: String,
    /// What flows out.
    #[serde(rename = "type")]
    pub r#type: PortType,
}

/// The closed port-type vocabulary. A type that is missing here is added
/// to akivili first — never spelled past the validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortType {
    /// Free text (a prompt, a critique, a url).
    Text,
    /// One raster image.
    Image,
    /// Several raster images (multi-angle captures).
    ImageArray,
    /// A video clip.
    Video,
    /// An audio clip.
    Audio,
    /// A glTF binary asset locator.
    GlbUrl,
    /// Mesh statistics (counts, dimensions).
    MeshStats,
    /// A structured critique document.
    CritiqueJson,
    /// Generated source code.
    Code,
    /// A scene document reference (content digest).
    Scene,
    /// A shot: scene + camera + time window.
    Shot,
    /// A content-addressed artifact reference.
    Artifact,
    /// Any of the above (a pass-through port).
    Any,
}

/// A node parameter: `{ name, type, required? }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineParamSpec {
    /// Parameter name, `^[a-z0-9_]+$` (<= 32 chars), unique within the node.
    pub name: String,
    /// The value's shape.
    #[serde(rename = "type")]
    pub r#type: ParamType,
    /// Whether the executor must be given this parameter. Defaults to `false`.
    #[serde(default)]
    pub required: bool,
}

/// The closed parameter-type vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    /// A string.
    String,
    /// A number.
    Number,
    /// A boolean.
    Boolean,
    /// A list of strings.
    StringArray,
    /// A string-to-string map (e.g. request headers); nothing nested.
    StringMap,
}

/// What executes a node kind.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Handler {
    /// The host executes the node itself.
    Host,
    /// A declared `[[mcp_servers]]` entry executes the node.
    Mcp(String),
    /// A declared `[[agents]]` folder executes the node.
    Agent(String),
}

impl Handler {
    /// The wire spelling: `host`, `mcp:<server-id>` or `agent:<folder>`.
    pub fn as_str(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Host => std::borrow::Cow::Borrowed("host"),
            Self::Mcp(id) => std::borrow::Cow::Owned(format!("mcp:{id}")),
            Self::Agent(folder) => std::borrow::Cow::Owned(format!("agent:{folder}")),
        }
    }
}

impl TryFrom<String> for Handler {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        // Strict, like every sibling field: surrounding whitespace is not
        // trimmed, because a silent rewrite on round trip is a wire change.
        if raw.trim() != raw {
            return Err(format!(
                "handler must be host | mcp:<server-id> | agent:<folder> (got {raw:?})"
            ));
        }
        if let Some(id) = raw.strip_prefix("mcp:").filter(|id| !id.is_empty()) {
            return Ok(Self::Mcp(id.to_string()));
        }
        if let Some(folder) = raw
            .strip_prefix("agent:")
            .filter(|folder| !folder.is_empty())
        {
            return Ok(Self::Agent(folder.to_string()));
        }
        if raw == "host" {
            return Ok(Self::Host);
        }
        Err(format!(
            "handler must be host | mcp:<server-id> | agent:<folder> (got {raw:?})"
        ))
    }
}

impl From<Handler> for String {
    fn from(handler: Handler) -> Self {
        handler.as_str().into_owned()
    }
}

/// One-field wrapper so the budget is measured in the manifest wire form:
/// `[pipeline]` plus `[[pipeline.nodes]]` / `[[pipeline.nodes.inputs]]`.
#[derive(Serialize)]
struct WireSection<'a> {
    pipeline: &'a PipelineSection,
}

/// Validates the section against this manifest's declared servers and
/// agents. Pure: the caller passes the two id sets, so the rule is
/// testable without a whole manifest.
pub(crate) fn validate(
    section: &PipelineSection,
    server_ids: &std::collections::BTreeSet<&str>,
    agent_folders: &std::collections::BTreeSet<&str>,
) -> RegistryResult<()> {
    if section.nodes.len() > MAX_PIPELINE_NODES {
        return Err(RegistryError::InvalidManifest(format!(
            "manifest declares {} [[pipeline.nodes]] entries (cap is {MAX_PIPELINE_NODES})",
            section.nodes.len()
        )));
    }
    // The byte budget is measured on what actually lands on the wire, so a
    // bounded element count cannot be defeated by unbounded strings. The
    // measurement wraps the section under its manifest key, because the
    // headers (`[[pipeline.nodes]]`, `[[pipeline.nodes.inputs]]`) are what
    // the consumer actually receives; serialising the bare section would
    // under-count every header by the `pipeline.` prefix.
    let wire_bytes = toml::to_string(&WireSection { pipeline: section })
        .map_err(|e| RegistryError::InvalidManifest(format!("[pipeline] does not serialise: {e}")))?
        .len();
    if wire_bytes > MAX_PIPELINE_SECTION_BYTES {
        return Err(RegistryError::InvalidManifest(format!(
            "[pipeline] serialises to {wire_bytes} bytes (cap is {MAX_PIPELINE_SECTION_BYTES})"
        )));
    }
    let mut seen_kinds = std::collections::BTreeSet::new();
    for node in &section.nodes {
        if !is_kind(&node.kind) {
            return Err(RegistryError::InvalidManifest(format!(
                "pipeline node kind '{}' must match ^[a-z0-9]+([._-][a-z0-9]+)*$ (<= {MAX_KIND_LEN} chars)",
                node.kind
            )));
        }
        if !seen_kinds.insert(node.kind.as_str()) {
            return Err(RegistryError::InvalidManifest(format!(
                "duplicate [[pipeline.nodes]] kind '{}'",
                node.kind
            )));
        }
        if node.summary.trim().is_empty() {
            return Err(RegistryError::InvalidManifest(format!(
                "pipeline node '{}' carries an empty summary",
                node.kind
            )));
        }
        if node.summary.chars().count() > MAX_SUMMARY_LEN || node.summary.contains(['\n', '\r']) {
            return Err(RegistryError::InvalidManifest(format!(
                "pipeline node '{}' summary must be a single line of at most {MAX_SUMMARY_LEN} characters",
                node.kind
            )));
        }
        if node.inputs.len() > MAX_PORTS_PER_SIDE || node.outputs.len() > MAX_PORTS_PER_SIDE {
            return Err(RegistryError::InvalidManifest(format!(
                "pipeline node '{}' declares more than {MAX_PORTS_PER_SIDE} ports on one side",
                node.kind
            )));
        }
        check_ports(
            &node.kind,
            "input",
            node.inputs.iter().map(|port| port.id.as_str()),
        )?;
        check_ports(
            &node.kind,
            "output",
            node.outputs.iter().map(|port| port.id.as_str()),
        )?;

        if node.params.len() > MAX_PARAMS_PER_NODE {
            return Err(RegistryError::InvalidManifest(format!(
                "pipeline node '{}' declares {} params (cap is {MAX_PARAMS_PER_NODE})",
                node.kind,
                node.params.len()
            )));
        }
        let mut seen_params = std::collections::BTreeSet::new();
        for param in &node.params {
            if !is_id(&param.name) {
                return Err(RegistryError::InvalidManifest(format!(
                    "pipeline node '{}' param name '{}' must match ^[a-z0-9_]+$ (<= {MAX_ID_LEN} chars)",
                    node.kind, param.name
                )));
            }
            if !seen_params.insert(param.name.as_str()) {
                return Err(RegistryError::InvalidManifest(format!(
                    "duplicate param '{}' on pipeline node '{}'",
                    param.name, node.kind
                )));
            }
        }

        if node.capabilities.len() > MAX_CAPABILITIES_PER_NODE {
            return Err(RegistryError::InvalidManifest(format!(
                "pipeline node '{}' declares {} capabilities (cap is {MAX_CAPABILITIES_PER_NODE})",
                node.kind,
                node.capabilities.len()
            )));
        }
        let mut seen_capabilities = std::collections::BTreeSet::new();
        for capability in &node.capabilities {
            if !is_capability(capability) {
                return Err(RegistryError::InvalidManifest(format!(
                    "pipeline node '{}' capability '{}' must match ^[a-z0-9]+([._:-][a-z0-9]+)*$ (<= {MAX_CAPABILITY_LEN} chars)",
                    node.kind, capability
                )));
            }
            if !seen_capabilities.insert(capability.as_str()) {
                return Err(RegistryError::InvalidManifest(format!(
                    "duplicate capability '{}' on pipeline node '{}'",
                    capability, node.kind
                )));
            }
        }

        match &node.handler {
            Handler::Host => {}
            Handler::Mcp(id) => {
                if !server_ids.contains(id.as_str()) {
                    return Err(RegistryError::InvalidManifest(format!(
                        "pipeline node '{}' handler '{}' does not name a declared [[mcp_servers]] id",
                        node.kind,
                        node.handler.as_str()
                    )));
                }
            }
            Handler::Agent(folder) => {
                if !agent_folders.contains(folder.as_str()) {
                    return Err(RegistryError::InvalidManifest(format!(
                        "pipeline node '{}' handler '{}' does not name a declared [[agents]] folder",
                        node.kind,
                        node.handler.as_str()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Port ids are unique within one side of one node and well-shaped.
fn check_ports<'a>(
    kind: &str,
    side: &str,
    ids: impl Iterator<Item = &'a str>,
) -> RegistryResult<()> {
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        if !is_id(id) {
            return Err(RegistryError::InvalidManifest(format!(
                "pipeline node '{}' {side} port id '{}' must match ^[a-z0-9_]+$ (<= {MAX_ID_LEN} chars)",
                kind, id
            )));
        }
        if !seen.insert(id) {
            return Err(RegistryError::InvalidManifest(format!(
                "duplicate {side} port '{}' on pipeline node '{}'",
                id, kind
            )));
        }
    }
    Ok(())
}

/// `^[a-z0-9]+([._-][a-z0-9]+)*$`, bounded.
fn is_kind(raw: &str) -> bool {
    is_shaped(raw, MAX_KIND_LEN, |c| matches!(c, '.' | '_' | '-'))
}

/// `^[a-z0-9_]+$`, bounded.
fn is_id(raw: &str) -> bool {
    raw.len() <= MAX_ID_LEN
        && !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// `^[a-z0-9]+([._:-][a-z0-9]+)*$`, bounded.
fn is_capability(raw: &str) -> bool {
    is_shaped(raw, MAX_CAPABILITY_LEN, |c| {
        matches!(c, '.' | '_' | ':' | '-')
    })
}

/// `^[a-z0-9]+(<sep>[a-z0-9]+)*$`: runs of one or more lowercase
/// alphanumerics separated by single separators — never two separators in a
/// row, never a leading or trailing one, never an uppercase letter.
fn is_shaped(raw: &str, max: usize, sep: impl Fn(char) -> bool) -> bool {
    if raw.len() > max || raw.is_empty() {
        return false;
    }
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let mut expect_alnum = true;
    for c in raw.chars() {
        if alnum(c) {
            expect_alnum = false;
        } else if expect_alnum || !sep(c) {
            return false;
        } else {
            expect_alnum = true;
        }
    }
    !expect_alnum
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::PluginManifest;

    /// A valid manifest head carrying the two things a handler can name.
    const HEAD: &str = r#"
id = "celestia-node-graph"
version = "0.1.0"
provider = "official"
form = "web.vue-module"

[[mcp_servers]]
id = "produce-tools"
transport = "stdio"
command = "server/kernel"
agent = "generator"

[[agents]]
folder = "generator"
name = "Generator"
description_i18n = { en = "Generation subagent" }
"#;

    const GOOD: &str = r#"
[pipeline]

[[pipeline.nodes]]
kind = "text_to_image"
summary = "Text → image"
inputs = [{ id = "prompt", type = "text", required = true }]
outputs = [{ id = "image", type = "image" }]
params = [{ name = "size", type = "string" }, { name = "n", type = "number", required = true }]
capabilities = ["gen.image", "gen.video"]
handler = "mcp:produce-tools"

[[pipeline.nodes]]
kind = "shot.render"
summary = "Render a shot"
inputs = [{ id = "scene", type = "scene", required = true }, { id = "shot", type = "shot" }]
outputs = [{ id = "frames", type = "image_array" }]
handler = "agent:generator"

[[pipeline.nodes]]
kind = "loop_control"
summary = "Branch on a critique"
inputs = [{ id = "critique", type = "critique_json", required = true }]
outputs = [{ id = "pass", type = "any" }, { id = "fail", type = "any" }]
handler = "host"
"#;

    fn parse(section: &str) -> Result<PluginManifest, toml::de::Error> {
        toml::from_str(&format!("{HEAD}\n{section}\n"))
    }

    fn parse_ok(section: &str) -> PluginManifest {
        let manifest = parse(section).expect("manifest must parse");
        manifest.validate().expect("manifest must validate");
        manifest
    }

    fn validate_err(section: &str) -> String {
        parse(section)
            .expect("parses")
            .validate()
            .expect_err("must refuse")
            .to_string()
    }

    /// A minimal host-handled node plus whatever the test appends.
    fn node_with(extra: &str) -> String {
        format!(
            "[pipeline]\n[[pipeline.nodes]]\nkind = \"a_b\"\nsummary = \"s\"\nhandler = \"host\"\n{extra}\n"
        )
    }

    // ── parse / round trip ─────────────────────────────────────────────

    #[test]
    fn parses_the_section_with_every_handler_form() {
        let pipeline = parse_ok(GOOD).pipeline.expect("section present");
        assert_eq!(pipeline.nodes.len(), 3);

        let first = &pipeline.nodes[0];
        assert_eq!(first.kind, "text_to_image");
        assert_eq!(first.handler, Handler::Mcp("produce-tools".into()));
        assert_eq!(first.handler.as_str(), "mcp:produce-tools");
        assert_eq!(first.capabilities, ["gen.image", "gen.video"]);
        assert_eq!(first.inputs[0].r#type, PortType::Text);
        assert!(first.inputs[0].required);
        assert_eq!(first.outputs[0].r#type, PortType::Image);
        assert_eq!(first.params[0].r#type, ParamType::String);
        assert!(!first.params[0].required, "required defaults to false");
        assert!(first.params[1].required);

        // An input port without `required` defaults to false, exactly like a param.
        assert!(pipeline.nodes[1].inputs[0].required);
        assert!(
            !pipeline.nodes[1].inputs[1].required,
            "required defaults to false on input ports too"
        );
        assert_eq!(
            pipeline.nodes[1].handler,
            Handler::Agent("generator".into())
        );
        assert_eq!(pipeline.nodes[2].handler, Handler::Host);
        assert_eq!(pipeline.nodes[2].outputs.len(), 2);
    }

    #[test]
    fn section_is_absent_without_the_table() {
        assert!(parse("").expect("parses").pipeline.is_none());
    }

    #[test]
    fn section_round_trips_through_the_wire_spelling() {
        let manifest = parse_ok(GOOD);
        let text = toml::to_string(&manifest).expect("serialises");
        assert!(text.contains("handler = \"mcp:produce-tools\""), "{text}");
        assert!(text.contains("handler = \"host\""), "{text}");
        assert!(text.contains("type = \"image_array\""), "{text}");
        let back: PluginManifest = toml::from_str(&text).expect("re-parses");
        assert_eq!(back.pipeline, manifest.pipeline);
    }

    #[test]
    fn an_empty_section_is_legal_at_this_layer() {
        // Some(empty) is a wire state distinct from None: it must stay visible
        // on serialisation, like [scene] and [twin] do.
        let text = toml::to_string(&parse_ok("[pipeline]")).expect("serialises");
        assert!(text.contains("[pipeline]"), "{text}");
        assert!(
            parse_ok("[pipeline]")
                .pipeline
                .expect("present")
                .nodes
                .is_empty()
        );
    }

    /// The section is additive: a manifest that carries none of it parses
    /// and validates exactly as before.
    #[test]
    fn a_manifest_without_the_section_is_unchanged() {
        parse("").expect("parses").validate().expect("validates");
    }

    // ── unknown keys are refused by name, at every level ───────────────

    #[test]
    fn unknown_keys_are_refused_by_name_at_every_level() {
        let cases: [(&str, String, &str); 6] = [
            ("section", "[pipeline]\ntypo = 1\n".into(), "typo"),
            (
                "input port as a sub-table",
                node_with("[[pipeline.nodes.inputs]]\nid = \"x\"\ntype = \"text\"\ntypo = 1\n"),
                "typo",
            ),
            ("node", node_with("typo = 1"), "typo"),
            (
                "input port",
                node_with("inputs = [{ id = \"x\", type = \"text\", typo = 1 }]"),
                "typo",
            ),
            (
                "output port: required means nothing there",
                node_with("outputs = [{ id = \"x\", type = \"text\", required = true }]"),
                "required",
            ),
            (
                "param: a default is not part of the shape",
                node_with("params = [{ name = \"p\", type = \"string\", default = \"x\" }]"),
                "default",
            ),
        ];
        for (what, text, needle) in cases {
            let err = parse(&text).expect_err(what).to_string();
            assert!(err.contains(needle), "{what}: {err}");
        }
    }

    #[test]
    fn port_param_and_handler_vocabularies_are_closed() {
        let bad_port = node_with("outputs = [{ id = \"x\", type = \"hologram\" }]");
        assert!(
            parse(&bad_port).is_err(),
            "an unknown port type must not parse"
        );
        let bad_param = node_with("params = [{ name = \"p\", type = \"regex\" }]");
        assert!(
            parse(&bad_param).is_err(),
            "an unknown param type must not parse"
        );
        let free_text = node_with("").replace("handler = \"host\"", "handler = \"shell\"");
        let err = parse(&free_text).expect_err("a free-text handler must not parse");
        assert!(err.to_string().contains("host | mcp:"), "{err}");
        let bare = node_with("").replace("handler = \"host\"", "handler = \"mcp:\"");
        assert!(parse(&bare).is_err(), "an empty server id must not parse");
        for padded in [" host ", " mcp:produce-tools", "agent:generator "] {
            let text =
                node_with("").replace("handler = \"host\"", &format!("handler = \"{padded}\""));
            let err = parse(&text).expect_err("a padded handler must not parse");
            assert!(err.to_string().contains("host | mcp:"), "{err}");
        }
    }

    // ── validate: shape, uniqueness, caps, cross-references ────────────

    #[test]
    fn bad_kind_shapes_are_refused_by_name() {
        for kind in ["", "A", "a..b", "a_b-", "a b", ".a_b", "_a", "-a"] {
            let text = format!(
                "[pipeline]\n[[pipeline.nodes]]\nkind = \"{kind}\"\nsummary = \"s\"\nhandler = \"host\"\n"
            );
            assert!(
                validate_err(&text).contains("pipeline node kind"),
                "{kind:?}"
            );
        }
        let long = format!(
            "[pipeline]\n[[pipeline.nodes]]\nkind = \"{}\"\nsummary = \"s\"\nhandler = \"host\"\n",
            "a".repeat(MAX_KIND_LEN + 1)
        );
        assert!(validate_err(&long).contains("pipeline node kind"));
    }

    #[test]
    fn duplicate_kinds_are_refused() {
        let text = "[pipeline]\n[[pipeline.nodes]]\nkind = \"a_b\"\nsummary = \"s\"\nhandler = \"host\"\n\n[[pipeline.nodes]]\nkind = \"a_b\"\nsummary = \"t\"\nhandler = \"host\"\n";
        assert!(validate_err(text).contains("duplicate [[pipeline.nodes]] kind 'a_b'"));
    }

    #[test]
    fn an_empty_summary_is_refused() {
        let text = "[pipeline]\n[[pipeline.nodes]]\nkind = \"a_b\"\nsummary = \"  \"\nhandler = \"host\"\n";
        assert!(validate_err(text).contains("empty summary"));
    }

    #[test]
    fn port_ids_are_bounded_and_unique_per_side() {
        let dup = node_with(
            "inputs = [{ id = \"x\", type = \"text\" }, { id = \"x\", type = \"text\" }]",
        );
        assert!(validate_err(&dup).contains("duplicate input port 'x'"));
        let dup_out = node_with(
            "outputs = [{ id = \"x\", type = \"text\" }, { id = \"x\", type = \"text\" }]",
        );
        assert!(validate_err(&dup_out).contains("duplicate output port 'x'"));
        // The same id on opposite sides is two different ports, not a clash.
        parse_ok(&node_with(
            "inputs = [{ id = \"x\", type = \"text\" }]\noutputs = [{ id = \"x\", type = \"text\" }]",
        ));
        for bad_id in ["Bad-Id", "Bad", "badID"] {
            let bad = node_with(&format!(
                "outputs = [{{ id = \"{bad_id}\", type = \"text\" }}]"
            ));
            assert!(
                validate_err(&bad).contains("output port id '"),
                "{bad_id:?}"
            );
        }
        let many = node_with(&format!(
            "outputs = [{}]",
            (0..=MAX_PORTS_PER_SIDE)
                .map(|i| format!("{{ id = \"p{i}\", type = \"text\" }}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        assert!(validate_err(&many).contains("more than 16 ports"));
    }

    #[test]
    fn params_are_bounded_and_unique() {
        let dup = node_with(
            "params = [{ name = \"p\", type = \"string\" }, { name = \"p\", type = \"number\" }]",
        );
        assert!(validate_err(&dup).contains("duplicate param 'p'"));
        for bad_name in ["p-1", "P", "pName"] {
            let bad = node_with(&format!(
                "params = [{{ name = \"{bad_name}\", type = \"string\" }}]"
            ));
            assert!(validate_err(&bad).contains("param name '"), "{bad_name:?}");
        }
        let many = node_with(&format!(
            "params = [{}]",
            (0..=MAX_PARAMS_PER_NODE)
                .map(|i| format!("{{ name = \"p{i}\", type = \"string\" }}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        assert!(validate_err(&many).contains("params (cap is 32)"));
    }

    #[test]
    fn the_node_count_is_capped() {
        let mut text = String::from("[pipeline]\n");
        for i in 0..=MAX_PIPELINE_NODES {
            text.push_str(&format!(
                "[[pipeline.nodes]]\nkind = \"n_{i}\"\nsummary = \"s\"\nhandler = \"host\"\n\n"
            ));
        }
        assert!(validate_err(&text).contains("[[pipeline.nodes]] entries (cap is 64)"));
    }

    #[test]
    fn capabilities_are_shape_checked() {
        parse_ok(&node_with("capabilities = [\"gen.image\", \"gen.video\"]"));
        // Absent = none, and the field does not land on the wire.
        let bare = parse_ok(&node_with("")).pipeline.expect("present").nodes;
        assert!(bare[0].capabilities.is_empty());
        let bare_wire = toml::to_string(&WireSection {
            pipeline: &parse_ok(&node_with("")).pipeline.expect("present"),
        })
        .expect("serialises");
        assert!(!bare_wire.contains("capabilities"), "{bare_wire}");
        for bad_capability in [
            "Gen Image",
            "gen..image",
            "gen.",
            "gen: image",
            ".gen",
            "_gen",
        ] {
            let bad = node_with(&format!("capabilities = [\"{bad_capability}\"]"));
            assert!(
                validate_err(&bad).contains("capability '"),
                "{bad_capability:?}"
            );
        }
        let dup = node_with("capabilities = [\"gen.image\", \"gen.image\"]");
        assert!(validate_err(&dup).contains("duplicate capability 'gen.image'"));
        let many = node_with(&format!(
            "capabilities = [{}]",
            (0..=MAX_CAPABILITIES_PER_NODE)
                .map(|i| format!("\"cap.{i}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        assert!(validate_err(&many).contains("capabilities (cap is 8)"));
    }

    /// Exact-cap values are accepted and cap+1 refused, on both port sides —
    /// a stricter cap must not survive the suite either.
    #[test]
    fn caps_accept_exactly_at_the_boundary() {
        let kind = "a".repeat(MAX_KIND_LEN);
        parse_ok(&format!(
            "[pipeline]\n[[pipeline.nodes]]\nkind = \"{kind}\"\nsummary = \"s\"\nhandler = \"host\"\n"
        ));
        let id = "p".repeat(MAX_ID_LEN);
        let cap = "c".repeat(MAX_CAPABILITY_LEN);
        parse_ok(&node_with(&format!(
            "inputs = [{{ id = \"{id}\", type = \"text\" }}]\noutputs = [{{ id = \"{id}\", type = \"text\" }}]\nparams = [{{ name = \"{id}\", type = \"string\" }}]\ncapabilities = [\"{cap}\"]"
        )));
        let ports = (0..MAX_PORTS_PER_SIDE)
            .map(|i| format!("{{ id = \"p{i}\", type = \"text\" }}"))
            .collect::<Vec<_>>()
            .join(", ");
        let eight = (0..MAX_CAPABILITIES_PER_NODE)
            .map(|i| format!("\"cap.{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        parse_ok(&node_with(&format!("capabilities = [{eight}]")));
        parse_ok(&node_with(&format!("inputs = [{ports}]")));
        parse_ok(&node_with(&format!("outputs = [{ports}]")));
        let params = (0..MAX_PARAMS_PER_NODE)
            .map(|i| format!("{{ name = \"p{i}\", type = \"string\" }}"))
            .collect::<Vec<_>>()
            .join(", ");
        parse_ok(&node_with(&format!("params = [{params}]")));
        let mut sixty_four = String::from("[pipeline]\n");
        for i in 0..MAX_PIPELINE_NODES {
            sixty_four.push_str(&format!(
                "[[pipeline.nodes]]\nkind = \"n_{i}\"\nsummary = \"s\"\nhandler = \"host\"\n\n"
            ));
        }
        parse_ok(&sixty_four);

        // Input side has its own cap.
        let seventeen = (0..=MAX_PORTS_PER_SIDE)
            .map(|i| format!("{{ id = \"p{i}\", type = \"text\" }}"))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            validate_err(&node_with(&format!("inputs = [{seventeen}]")))
                .contains("more than 16 ports")
        );
    }

    #[test]
    fn summaries_are_single_line_and_bounded() {
        let long = "s".repeat(MAX_SUMMARY_LEN);
        parse_ok(&node_with("").replace("summary = \"s\"", &format!("summary = \"{long}\"")));
        let too_long = "s".repeat(MAX_SUMMARY_LEN + 1);
        assert!(
            validate_err(
                &node_with("").replace("summary = \"s\"", &format!("summary = \"{too_long}\""))
            )
            .contains("at most 256 characters")
        );
        assert!(
            validate_err(&node_with("").replace("summary = \"s\"", "summary = \"two\\nlines\""))
                .contains("single line")
        );
    }

    /// The element caps bound count, not size: the section must also fit the
    /// byte budget in the manifest wire form (the headers carry the
    /// `pipeline.` prefix, so a bare-section measurement would under-count).
    #[test]
    fn the_section_has_a_wire_byte_budget() {
        let mut text = String::from("[pipeline]\n");
        for i in 0..MAX_PIPELINE_NODES {
            text.push_str(&format!(
                "[[pipeline.nodes]]\nkind = \"n_{i}\"\nsummary = \"{}\"\nhandler = \"host\"\n\n",
                "s".repeat(MAX_SUMMARY_LEN)
            ));
        }
        let err = validate_err(&text);
        assert!(err.contains("bytes (cap is 16384)"), "{err}");
        // The budget is the manifest form, not the bare section: the wrapper
        // is strictly larger (every header gains the `pipeline.` prefix).
        let one = PipelineSection {
            nodes: vec![PipelineNodeSpec {
                kind: "a_b".into(),
                summary: "s".into(),
                inputs: Vec::new(),
                outputs: Vec::new(),
                params: Vec::new(),
                capabilities: Vec::new(),
                handler: Handler::Host,
            }],
        };
        // A fixture that only the manifest wire form rejects: the bare section
        // fits the cap while the wrapped headers push it over, so measuring the
        // bare section lets validate accept an over-budget manifest section.
        let mut edge = String::from("[pipeline]\n");
        for i in 0..MAX_PIPELINE_NODES {
            edge.push_str(&format!(
                "[[pipeline.nodes]]\nkind = \"n_{i}\"\nsummary = \"{}\"\nhandler = \"host\"\n\n",
                "s".repeat(156)
            ));
        }
        let err = validate_err(&edge);
        assert!(err.contains("bytes (cap is 16384)"), "{err}");
        let parsed = parse(&edge).expect("the edge fixture parses as a manifest");
        let parsed = parsed
            .pipeline
            .expect("the edge fixture carries the section");
        let bare_edge = toml::to_string(&parsed).expect("bare edge serialises");
        assert!(
            bare_edge.len() <= MAX_PIPELINE_SECTION_BYTES,
            "fixture must be under the cap in bare form ({}), so only the wrapper rejects it",
            bare_edge.len()
        );
        let bare = toml::to_string(&one).expect("bare section serialises");
        let wire = toml::to_string(&WireSection { pipeline: &one }).expect("wire form serialises");
        // toml writes the wrapper table transparently: the table header only
        // appears when the section has no nodes, and the node header carries
        // the manifest path either way. Both are what the consumer receives.
        assert!(
            wire.len() > bare.len() && wire.contains("[[pipeline.nodes]]"),
            "wire {wire:?} vs bare {bare:?}"
        );
        // The same 64 nodes with short summaries fit.
        let mut small = String::from("[pipeline]\n");
        for i in 0..MAX_PIPELINE_NODES {
            small.push_str(&format!(
                "[[pipeline.nodes]]\nkind = \"n_{i}\"\nsummary = \"s\"\nhandler = \"host\"\n\n"
            ));
        }
        parse_ok(&small);
    }

    #[test]
    fn string_map_params_express_headers() {
        let pipeline = parse_ok(&node_with(
            "params = [{ name = \"headers\", type = \"string_map\", required = true }]",
        ))
        .pipeline
        .expect("present");
        assert_eq!(pipeline.nodes[0].params[0].r#type, ParamType::StringMap);
        assert!(pipeline.nodes[0].params[0].required);
    }

    #[test]
    fn handlers_must_resolve_inside_the_manifest() {
        let mcp = node_with("").replace("handler = \"host\"", "handler = \"mcp:nope\"");
        assert!(validate_err(&mcp).contains("does not name a declared [[mcp_servers]] id"));
        let agent = node_with("").replace("handler = \"host\"", "handler = \"agent:nobody\"");
        assert!(validate_err(&agent).contains("does not name a declared [[agents]] folder"));
        parse_ok(&node_with("").replace("handler = \"host\"", "handler = \"mcp:produce-tools\""));
        parse_ok(&node_with("").replace("handler = \"host\"", "handler = \"agent:generator\""));
    }
}
