use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

use crate::analysis::Analysis;

pub const FORMAT: &str = "astdiff.restore.v1";

pub fn hash(bytes: impl AsRef<[u8]>) -> String {
    crate::analysis::StableId(Sha256::digest(bytes.as_ref()).into()).to_hex()
}

pub fn value_hash(value: &impl Serialize) -> Result<String> {
    Ok(hash(serde_json::to_vec(value)?))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Label {
    pub name: String,
    pub origin: String,
    pub actor: String,
    pub evidence: Vec<String>,
    pub decision_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disambiguated_from: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prior {
    pub source_sha256: String,
    pub symbol_id: String,
    pub persistent_id: String,
    pub label: Option<Label>,
    pub score_bps: u32,
    pub confidence: String,
    pub source_context: String,
    pub context_truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub symbol_id: String,
    pub persistent_id: String,
    pub generated_name: String,
    pub scope: u32,
    pub declaration: [u64; 2],
    pub label: Option<Label>,
    /// Whether the label is eligible for this revision's rendered view.
    pub active: bool,
    pub review_reason: Option<String>,
    pub render_block: Option<String>,
    pub prior: Option<Prior>,
}

impl Binding {
    pub fn display_name(&self) -> String {
        if let Some(label) = self.label.as_ref().filter(|_| self.active) {
            label.name.clone()
        } else {
            format!("v_{}", &self.persistent_id[2..14])
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub format: String,
    pub source_sha256: String,
    pub analysis_sha256: String,
    pub revision: u64,
    pub previous_source_sha256: Option<String>,
    pub previous_state_sha256: Option<String>,
    pub interpretation: String,
    pub bindings: Vec<Binding>,
    /// Decision hashes make exact retries idempotent without storing prompts.
    pub decisions: BTreeMap<String, Decision>,
}

impl State {
    pub fn new(source: &str, analysis: &Analysis) -> Result<Self> {
        let source_sha256 = hash(source);
        let bindings = analysis
            .symbols
            .iter()
            .map(|symbol| {
                let node = &analysis.nodes[symbol.declaration_node as usize];
                let symbol_id = symbol.id.to_hex();
                Binding {
                    persistent_id: format!(
                        "b_{}",
                        &hash(format!("{source_sha256}:{symbol_id}"))[..24]
                    ),
                    symbol_id,
                    generated_name: analysis.strings[symbol.name as usize].clone(),
                    scope: symbol.scope,
                    declaration: [node.start_byte, node.end_byte],
                    label: None,
                    active: false,
                    review_reason: Some("unnamed".into()),
                    render_block: None,
                    prior: None,
                }
            })
            .collect();
        Ok(Self {
            format: FORMAT.into(), source_sha256, analysis_sha256: value_hash(analysis)?,
            revision: 0, previous_source_sha256: None, previous_state_sha256: None,
            interpretation: "Names and continuity IDs are restoration hypotheses, not claims about original spellings or historical identity.".into(),
            bindings, decisions: BTreeMap::new(),
        })
    }

    pub fn validate(&self, source: &str, analysis: &Analysis) -> Result<()> {
        ensure!(
            self.format == FORMAT,
            "unsupported restore metadata version"
        );
        ensure!(
            self.source_sha256 == hash(source),
            "restore map belongs to different source bytes"
        );
        ensure!(
            self.analysis_sha256 == value_hash(analysis)?,
            "restore metadata uses a different analysis; explicit migration is required"
        );
        ensure!(
            self.bindings.len() == analysis.symbols.len(),
            "restore binding coverage differs"
        );
        let mut ids = HashSet::new();
        for (binding, symbol) in self.bindings.iter().zip(&analysis.symbols) {
            let node = &analysis.nodes[symbol.declaration_node as usize];
            ensure!(
                binding.symbol_id == symbol.id.to_hex()
                    && binding.generated_name == analysis.strings[symbol.name as usize]
                    && binding.scope == symbol.scope
                    && binding.declaration == [node.start_byte, node.end_byte],
                "restore binding identity differs"
            );
            ensure!(
                binding.persistent_id.len() == 26
                    && binding.persistent_id.starts_with("b_")
                    && binding.persistent_id[2..]
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit())
                    && ids.insert(&binding.persistent_id),
                "invalid or duplicate persistent binding ID"
            );
            if let Some(label) = &binding.label {
                ensure!(
                    !label.name.is_empty() && label.name.len() <= 256,
                    "invalid restored name length"
                );
            }
        }
        for (key, decision) in &self.decisions {
            ensure!(
                *key == value_hash(decision)?,
                "decision history digest differs"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Name,
    Keep,
    Defer,
    Clear,
}

/// One JSONL record. Models edit names and cite task evidence, never map offsets.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub task_id: String,
    pub symbol_id: String,
    pub action: Action,
    #[serde(default)]
    pub name: Option<String>,
    pub origin: String,
    pub actor: String,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub code: String,
    pub role: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskBinding {
    pub symbol_id: String,
    pub persistent_id: String,
    pub generated_name: String,
    pub current_name: Option<String>,
    pub reason: String,
    pub evidence_ids: Vec<String>,
    pub prior_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub format: String,
    pub task_id: String,
    pub source_sha256: String,
    pub revision: u64,
    pub instruction: String,
    pub bindings: Vec<TaskBinding>,
    pub evidence: BTreeMap<String, Evidence>,
}

pub fn analyze(source: &str) -> Result<Analysis> {
    let tree = crate::parser::JsParser::new()?.parse(source)?;
    Analysis::from_javascript(source, &tree).context("cannot analyze restore source")
}

pub fn clip(source: &str, start: usize, end: usize, limit: usize) -> (String, bool) {
    let mut start = start.min(source.len());
    let mut end = end.min(source.len()).max(start);
    while !source.is_char_boundary(start) {
        start += 1;
    }
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = end - start > limit;
    end = end.min(start.saturating_add(limit));
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    (source[start..end].to_owned(), truncated)
}
