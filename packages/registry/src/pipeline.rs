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
//! capability = "gen.image"
//! handler = "mcp:produce-tools"
//! ```
//!
//! Three rules give the section its teeth, and each is checked here so the
//! consumer (the host that executes pipelines) never has to re-check them:
//!
//! - **Bounded shape, no regular expressions in the payload.** Port types
//!   and parameter types come from closed vocabularies; every list has a
//!   cap; a parameter is `name` + `type` + `required` and nothing else. The
//!   REA incident's lesson — a schema surface that can grow without bound —
//!   cannot recur through this section.
//! - **Every cross-reference resolves inside this manifest.** A handler is
//!   `host`, `mcp:<server-id>` naming a declared `[[mcp_servers]]` entry, or
//!   `agent:<folder>` naming a declared `[[agents]]` folder — the same rule
//!   `[[agent_tools]]` origins follow.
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
    /// The host capability a node of this kind needs to run (free
    /// dotted-kebab string, e.g. `gen.image`). Absent = none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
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
        let trimmed = raw.trim();
        if let Some(id) = trimmed.strip_prefix("mcp:").filter(|id| !id.is_empty()) {
            return Ok(Self::Mcp(id.to_string()));
        }
        if let Some(folder) = trimmed
            .strip_prefix("agent:")
            .filter(|folder| !folder.is_empty())
        {
            return Ok(Self::Agent(folder.to_string()));
        }
        if trimmed == "host" {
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

        if let Some(capability) = node
            .capability
            .as_deref()
            .filter(|capability| !is_capability(capability))
        {
            return Err(RegistryError::InvalidManifest(format!(
                "pipeline node '{}' capability '{}' must match ^[a-z0-9]+([._:-][a-z0-9]+)*$ (<= {MAX_CAPABILITY_LEN} chars)",
                node.kind, capability
            )));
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
capability = "gen.image"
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
        assert_eq!(first.capability.as_deref(), Some("gen.image"));
        assert_eq!(first.inputs[0].r#type, PortType::Text);
        assert!(first.inputs[0].required);
        assert_eq!(first.outputs[0].r#type, PortType::Image);
        assert_eq!(first.params[0].r#type, ParamType::String);
        assert!(!first.params[0].required, "required defaults to false");
        assert!(first.params[1].required);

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
        let cases: [(&str, String, &str); 5] = [
            ("section", "[pipeline]\nnodes = 1\n".into(), "nodes"),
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
    }

    // ── validate: shape, uniqueness, caps, cross-references ────────────

    #[test]
    fn bad_kind_shapes_are_refused_by_name() {
        for kind in ["", "A", "a..b", "a_b-", "a b"] {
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
        let bad = node_with("outputs = [{ id = \"Bad-Id\", type = \"text\" }]");
        assert!(validate_err(&bad).contains("output port id 'Bad-Id'"));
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
        let bad = node_with("params = [{ name = \"p-1\", type = \"string\" }]");
        assert!(validate_err(&bad).contains("param name 'p-1'"));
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
        parse_ok(&node_with("capability = \"gen.image\""));
        for bad_capability in ["Gen Image", "gen..image", "gen.", "gen: image"] {
            let bad = node_with(&format!("capability = \"{bad_capability}\""));
            assert!(
                validate_err(&bad).contains("capability '"),
                "{bad_capability:?}"
            );
        }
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
