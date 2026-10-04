//! Bounded, artifact-bound use witnesses for conditional lineage evidence.
//!
//! A witness describes *how* a resolved binding is used. It does not establish
//! that two bindings have the same history: calls and record tags can be
//! deliberately rewired. Every cross-artifact feature erases resolved spelling;
//! symbol and scope rows occur only in local provenance and graph links.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{bail, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::analysis::{
    Analysis, AnalysisReferenceRole, AnalysisResolution, AnalysisSymbolKind, StableId,
};

/// Hard work limits. Sampling is deterministic and evenly spans each symbol's
/// ordered reference range, so the same artifact and limits yield the same
/// document on every run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct WitnessLimits {
    pub max_nodes: usize,
    pub max_references: usize,
    pub max_total_sampled_uses: usize,
    pub max_refs_per_symbol: usize,
    pub max_context_nodes: usize,
    pub max_path_depth: usize,
    pub max_neighbors_per_use: usize,
    pub max_external_token_bytes: usize,
    pub max_role_sites: usize,
    pub max_role_keys_per_owner: usize,
}

impl Default for WitnessLimits {
    fn default() -> Self {
        Self {
            max_nodes: 2_000_000,
            max_references: 1_000_000,
            max_total_sampled_uses: 200_000,
            max_refs_per_symbol: 64,
            max_context_nodes: 64,
            max_path_depth: 32,
            max_neighbors_per_use: 16,
            max_external_token_bytes: 128,
            max_role_sites: 4_096,
            max_role_keys_per_owner: 128,
        }
    }
}

impl WitnessLimits {
    fn validate(self) -> Result<()> {
        if self.max_refs_per_symbol == 0
            || self.max_context_nodes < 2
            || self.max_path_depth == 0
            || self.max_neighbors_per_use == 0
            || self.max_external_token_bytes == 0
            || self.max_role_sites == 0
            || self.max_role_keys_per_owner == 0
        {
            bail!("witness limits must have positive caps and at least two context nodes");
        }
        Ok(())
    }
}

/// Missing and sampled observations must not be interpreted as zero overlap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationState {
    /// The complete analysis records no uses of this binding.
    NoUses,
    Complete,
    /// References were evenly sampled within one binding.
    Sampled,
    /// One or more use contexts exceeded the context-node cap.
    ContextTruncated,
    /// An artifact-wide work limit stopped extraction.
    BudgetExhausted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Observation {
    pub state: ObservationState,
    pub reference_count: u32,
    pub sampled_count: u32,
    pub contexts_truncated: u32,
}

impl Observation {
    pub fn uncertain(&self) -> bool {
        matches!(
            self.state,
            ObservationState::Sampled
                | ObservationState::ContextTruncated
                | ObservationState::BudgetExhausted
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeatureCount {
    pub key: StableId,
    pub multiplicity: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NeighborLink {
    /// Canonical syntax path from the use context to this neighboring binding.
    pub slot: StableId,
    /// Local to this artifact; never part of a cross-artifact feature key.
    pub symbol_row: u32,
    pub symbol_kind: AnalysisSymbolKind,
    pub scope_relation: ScopeRelation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRelation {
    Same,
    Ancestor1,
    Ancestor2,
    Ancestor3,
    Ancestor4,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UseWitness {
    /// Artifact-local reference row. Kept for provenance, not comparison.
    pub reference_row: u32,
    pub role: AnalysisReferenceRole,
    pub full: Option<StableId>,
    pub coarse: StableId,
    pub projected_call: Option<StableId>,
    pub context: Option<StableId>,
    pub neighbors: Vec<NeighborLink>,
    pub context_truncated: bool,
    pub neighbors_truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SymbolWitnesses {
    /// Artifact-local lexical path. It is intentionally separate from keys.
    pub scope_chain: Vec<u32>,
    pub scope_chain_truncated: bool,
    pub observation: Observation,
    pub full: Vec<FeatureCount>,
    pub coarse: Vec<FeatureCount>,
    pub projected_call: Vec<FeatureCount>,
    pub uses: Vec<UseWitness>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WitnessDocument {
    pub format: String,
    pub source_digest: [u8; 32],
    pub source_length: u64,
    pub analysis_profile: String,
    pub analysis_frontend: String,
    pub analysis_root_id: StableId,
    pub limits: WitnessLimits,
    pub symbols: Vec<SymbolWitnesses>,
    pub budget_exhausted: bool,
    pub callback_tags: Vec<CallbackTag>,
    pub keyed_call_owners: Vec<KeyedCallOwner>,
    pub roles_truncated: bool,
}

/// An observable returned-record tag at a local function scope. It describes
/// a role, not the historical identity of its callback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CallbackTag {
    pub scope_row: u32,
    pub return_node: u32,
    pub tag: StableId,
    pub fields: Vec<StableId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeyedCallSite {
    pub call_node: u32,
    pub keys: Vec<StableId>,
}

/// External literal/property argument keys used at resolved direct calls to
/// an artifact-local function. The keys remain conditional role evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeyedCallOwner {
    pub function_symbol_row: u32,
    pub sites: Vec<KeyedCallSite>,
    pub distinct_keys: Vec<StableId>,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleRelationKind {
    ReturnedRecordTag,
    KeyedCallOwner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleRelationStatus {
    Conditional,
    Ambiguous,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConditionalRoleRelation {
    pub kind: RoleRelationKind,
    pub status: RoleRelationStatus,
    /// The shared observable tag when this is a returned-record relation.
    pub role_key: Option<StableId>,
    pub source_scope_row: Option<u32>,
    pub target_scope_row: Option<u32>,
    pub source_symbol_row: Option<u32>,
    pub target_symbol_row: Option<u32>,
    pub shared_keys: Vec<StableId>,
    pub source_site_count: u32,
    pub target_site_count: u32,
    pub reason: String,
    /// A matching observable role can survive a replacement or rewiring.
    pub history_proven: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ChannelSimilarity {
    /// None means one or both channels were unobserved, not zero agreement.
    pub dice_bps: Option<u16>,
    pub shared_multiplicity: u32,
    pub source_multiplicity: u32,
    pub target_multiplicity: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct WitnessSimilarity {
    pub full: ChannelSimilarity,
    pub coarse: ChannelSimilarity,
    pub projected_call: ChannelSimilarity,
    pub uncertain: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessChannel {
    Full,
    Coarse,
    ProjectedCall,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeaturePosting {
    pub key: StableId,
    /// Sorted artifact-local symbol rows. Each row occurs once; multiplicity
    /// remains in the per-symbol feature record.
    pub symbol_rows: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WitnessPostings {
    pub channel: WitnessChannel,
    pub entries: Vec<FeaturePosting>,
    pub common_keys_omitted: u32,
    pub truncated: bool,
}

impl WitnessPostings {
    /// Sparse reciprocal retrieval support. Votes are conditional resemblance
    /// only and must not be treated as identity or negative evidence.
    pub fn rank_candidates(
        &self,
        query: &[FeatureCount],
        max_candidates: usize,
    ) -> Vec<(u32, u32)> {
        let mut votes = BTreeMap::<u32, u32>::new();
        for feature in query {
            let Ok(index) = self
                .entries
                .binary_search_by_key(&feature.key.0, |entry| entry.key.0)
            else {
                continue;
            };
            let rows = &self.entries[index].symbol_rows;
            let weight = 1_000u32 / rows.len().max(1) as u32;
            for &row in rows {
                *votes.entry(row).or_default() += weight.saturating_mul(feature.multiplicity);
            }
        }
        let mut ranked: Vec<_> = votes.into_iter().collect();
        ranked.sort_by_key(|&(row, score)| (std::cmp::Reverse(score), row));
        ranked.truncate(max_candidates);
        ranked
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OneHopEvidence {
    pub source_reference_row: u32,
    pub target_reference_row: u32,
    pub source_neighbor_row: u32,
    pub target_neighbor_row: u32,
    pub context: StableId,
    pub slot: StableId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OneHopSupport {
    /// Conditional graph support only. An anchor may itself be wrong or
    /// describe a retained role whose implementation was intentionally rewired.
    pub evidence: Vec<OneHopEvidence>,
    pub conflicting_or_repeated_contexts: u32,
    pub uncertain: bool,
}

/// A validated one-to-one set of independently accepted binding anchors,
/// prepared once for repeated candidate queries.
#[derive(Clone, Debug)]
pub struct NeighborAnchors {
    forward: HashMap<u32, u32>,
}

impl NeighborAnchors {
    pub fn from_pairs(
        source_symbol_count: usize,
        target_symbol_count: usize,
        pairs: &[(u32, u32)],
    ) -> Result<Self> {
        let mut forward = HashMap::new();
        let mut reverse = HashMap::new();
        for &(source, target) in pairs {
            if source as usize >= source_symbol_count || target as usize >= target_symbol_count {
                bail!("neighbor anchor symbol row is out of bounds");
            }
            if forward
                .insert(source, target)
                .is_some_and(|old| old != target)
                || reverse
                    .insert(target, source)
                    .is_some_and(|old| old != source)
            {
                bail!("neighbor anchors are not one-to-one");
            }
        }
        Ok(Self { forward })
    }
}

impl WitnessDocument {
    /// Validate a serialized witness document before using its local rows in
    /// a review packet or matcher. This is structural validation, not
    /// re-extraction; the caller must also bind the Analysis to source bytes.
    pub fn validate_against(&self, analysis: &Analysis) -> Result<()> {
        self.limits.validate()?;
        analysis.validate()?;
        if self.format != "astdiff.witnesses.v1"
            || self.source_digest != analysis.source_digest
            || self.source_length != analysis.source_length
            || self.analysis_profile != analysis.profile
            || self.analysis_frontend != analysis.frontend
            || self.analysis_root_id != analysis.nodes[0].id
            || self.symbols.len() != analysis.symbols.len()
        {
            bail!("witness document does not match analysis identity or format");
        }
        let mut total_sampled = 0usize;
        for (row, (witness, symbol)) in self.symbols.iter().zip(&analysis.symbols).enumerate() {
            let observation = &witness.observation;
            if observation.reference_count != symbol.reference_count
                || observation.sampled_count as usize != witness.uses.len()
                || witness.uses.len() > self.limits.max_refs_per_symbol
                || witness.uses.len() > symbol.reference_count as usize
                || witness.scope_chain.len() > self.limits.max_path_depth
                || witness.scope_chain.last().copied() != Some(symbol.scope)
                || witness
                    .scope_chain
                    .iter()
                    .any(|&scope| scope as usize >= analysis.scopes.len())
            {
                bail!("witness symbol {row} has inconsistent counts or scope rows");
            }
            total_sampled += witness.uses.len();
            let state_ok = match observation.state {
                ObservationState::NoUses => symbol.reference_count == 0 && witness.uses.is_empty(),
                ObservationState::Complete => {
                    observation.sampled_count == symbol.reference_count
                        && observation.contexts_truncated == 0
                }
                ObservationState::Sampled => {
                    observation.sampled_count < symbol.reference_count
                        && observation.contexts_truncated == 0
                }
                ObservationState::ContextTruncated => observation.contexts_truncated > 0,
                ObservationState::BudgetExhausted => witness.uses.is_empty(),
            };
            if !state_ok {
                bail!("witness symbol {row} has inconsistent observation state");
            }
            for (features, bound) in [
                (&witness.full, witness.uses.len()),
                (&witness.coarse, witness.uses.len()),
                (&witness.projected_call, witness.uses.len()),
            ] {
                if features
                    .windows(2)
                    .any(|pair| pair[0].key.0 >= pair[1].key.0)
                    || features.iter().any(|feature| feature.multiplicity == 0)
                    || features
                        .iter()
                        .map(|feature| feature.multiplicity as usize)
                        .sum::<usize>()
                        > bound
                {
                    bail!("witness symbol {row} has invalid feature counts");
                }
            }
            if witness
                .uses
                .windows(2)
                .any(|pair| pair[0].reference_row >= pair[1].reference_row)
            {
                bail!("witness symbol {row} has unordered use references");
            }
            for use_site in &witness.uses {
                let first = symbol.reference_first;
                let end = first
                    .checked_add(symbol.reference_count)
                    .ok_or_else(|| anyhow::anyhow!("reference range overflow"))?;
                if use_site.reference_row < first
                    || use_site.reference_row >= end
                    || use_site.neighbors.len() > self.limits.max_neighbors_per_use
                    || use_site
                        .neighbors
                        .iter()
                        .any(|link| link.symbol_row as usize >= analysis.symbols.len())
                    || analysis.references[use_site.reference_row as usize].role != use_site.role
                    || use_site.full.is_some() != use_site.context.is_some()
                {
                    bail!("witness symbol {row} has invalid use provenance");
                }
            }
        }
        if total_sampled > self.limits.max_total_sampled_uses {
            bail!("witness document exceeds sampled-use budget");
        }
        let role_sites = self.callback_tags.len()
            + self
                .keyed_call_owners
                .iter()
                .map(|owner| owner.sites.len())
                .sum::<usize>();
        if role_sites > self.limits.max_role_sites {
            bail!("witness document exceeds role-site budget");
        }
        for tag in &self.callback_tags {
            if tag.scope_row as usize >= analysis.scopes.len()
                || tag.return_node as usize >= analysis.nodes.len()
                || tag.fields.windows(2).any(|pair| pair[0].0 >= pair[1].0)
            {
                bail!("witness callback tag has invalid local rows or keys");
            }
        }
        for owner in &self.keyed_call_owners {
            if owner.function_symbol_row as usize >= analysis.symbols.len()
                || analysis.symbols[owner.function_symbol_row as usize].kind
                    != AnalysisSymbolKind::Function
                || owner.distinct_keys.len() > self.limits.max_role_keys_per_owner
                || owner
                    .distinct_keys
                    .windows(2)
                    .any(|pair| pair[0].0 >= pair[1].0)
                || owner
                    .sites
                    .iter()
                    .any(|site| site.call_node as usize >= analysis.nodes.len())
            {
                bail!("witness keyed-call owner has invalid local rows or keys");
            }
        }
        Ok(())
    }

    pub fn extract(analysis: &Analysis, source: &str, limits: WitnessLimits) -> Result<Self> {
        limits.validate()?;
        analysis.validate()?;
        if Sha256::digest(source.as_bytes()).as_slice() != analysis.source_digest {
            bail!("witness source bytes disagree with analysis digest");
        }
        let mut document = Self {
            format: "astdiff.witnesses.v1".to_owned(),
            source_digest: analysis.source_digest,
            source_length: analysis.source_length,
            analysis_profile: analysis.profile.clone(),
            analysis_frontend: analysis.frontend.clone(),
            analysis_root_id: analysis.nodes[0].id,
            limits,
            symbols: analysis
                .symbols
                .iter()
                .map(|symbol| {
                    let (scope_chain, scope_chain_truncated) =
                        scope_chain(analysis, symbol.scope, limits.max_path_depth);
                    SymbolWitnesses {
                        scope_chain,
                        scope_chain_truncated,
                        observation: Observation {
                            state: if symbol.reference_count == 0 {
                                ObservationState::NoUses
                            } else {
                                ObservationState::BudgetExhausted
                            },
                            reference_count: symbol.reference_count,
                            sampled_count: 0,
                            contexts_truncated: 0,
                        },
                        full: Vec::new(),
                        coarse: Vec::new(),
                        projected_call: Vec::new(),
                        uses: Vec::new(),
                    }
                })
                .collect(),
            budget_exhausted: false,
            callback_tags: Vec::new(),
            keyed_call_owners: Vec::new(),
            roles_truncated: false,
        };
        if analysis.nodes.len() > limits.max_nodes
            || analysis.references.len() > limits.max_references
        {
            document.budget_exhausted = true;
            return Ok(document);
        }
        let extractor = Extractor::new(analysis, source.as_bytes(), limits)?;
        let (callback_tags, keyed_call_owners, roles_truncated) = extractor.extract_roles()?;
        document.callback_tags = callback_tags;
        document.keyed_call_owners = keyed_call_owners;
        document.roles_truncated = roles_truncated;
        let mut remaining = limits.max_total_sampled_uses;
        for (symbol_row, symbol) in analysis.symbols.iter().enumerate() {
            if symbol.reference_count == 0 {
                continue;
            }
            if remaining == 0 {
                document.budget_exhausted = true;
                continue;
            }
            let total = usize::try_from(symbol.reference_count)?;
            let count = total.min(limits.max_refs_per_symbol).min(remaining);
            remaining -= count;
            let mut full = BTreeMap::new();
            let mut coarse = BTreeMap::new();
            let mut projected = BTreeMap::new();
            let mut truncated = 0;
            let mut uses = Vec::with_capacity(count);
            for index in sample_indices(total, count) {
                let reference_row = usize::try_from(symbol.reference_first)? + index;
                let use_witness = extractor.one(reference_row, symbol_row)?;
                if let Some(key) = use_witness.full {
                    *full.entry(key.0).or_insert(0u32) += 1;
                }
                *coarse.entry(use_witness.coarse.0).or_insert(0u32) += 1;
                if let Some(key) = use_witness.projected_call {
                    *projected.entry(key.0).or_insert(0u32) += 1;
                }
                truncated +=
                    u32::from(use_witness.context_truncated || use_witness.neighbors_truncated);
                uses.push(use_witness);
            }
            let state = if truncated > 0 {
                ObservationState::ContextTruncated
            } else if count < total {
                ObservationState::Sampled
            } else {
                ObservationState::Complete
            };
            document.symbols[symbol_row] = SymbolWitnesses {
                scope_chain: document.symbols[symbol_row].scope_chain.clone(),
                scope_chain_truncated: document.symbols[symbol_row].scope_chain_truncated,
                observation: Observation {
                    state,
                    reference_count: symbol.reference_count,
                    sampled_count: u32::try_from(count)?,
                    contexts_truncated: truncated,
                },
                full: counts(full),
                coarse: counts(coarse),
                projected_call: counts(projected),
                uses,
            };
        }
        Ok(document)
    }

    pub fn compare_symbols(
        &self,
        source_row: usize,
        target: &Self,
        target_row: usize,
    ) -> Option<WitnessSimilarity> {
        let left = self.symbols.get(source_row)?;
        let right = target.symbols.get(target_row)?;
        Some(WitnessSimilarity {
            full: similarity(&left.full, &right.full),
            coarse: similarity(&left.coarse, &right.coarse),
            projected_call: similarity(&left.projected_call, &right.projected_call),
            uncertain: left.observation.uncertain() || right.observation.uncertain(),
        })
    }

    /// Build a deterministic sparse reverse index from one witness channel.
    /// Feature and row counts are already bounded by this document's sampling
    /// limits; common and excess keys are explicitly omitted.
    pub fn build_postings(
        &self,
        channel: WitnessChannel,
        max_document_frequency: usize,
        max_keys: usize,
    ) -> WitnessPostings {
        let mut by_key = BTreeMap::<[u8; 32], Vec<u32>>::new();
        for (row, symbol) in self.symbols.iter().enumerate() {
            let features = match channel {
                WitnessChannel::Full => &symbol.full,
                WitnessChannel::Coarse => &symbol.coarse,
                WitnessChannel::ProjectedCall => &symbol.projected_call,
            };
            for feature in features {
                by_key.entry(feature.key.0).or_default().push(row as u32);
            }
        }
        let common_keys_omitted = by_key
            .values()
            .filter(|rows| rows.len() > max_document_frequency)
            .count() as u32;
        let eligible = by_key
            .into_iter()
            .filter(|(_, rows)| rows.len() <= max_document_frequency);
        let mut entries = Vec::new();
        let mut truncated = false;
        for (key, symbol_rows) in eligible {
            if entries.len() == max_keys {
                truncated = true;
                break;
            }
            entries.push(FeaturePosting {
                key: StableId(key),
                symbol_rows,
            });
        }
        WitnessPostings {
            channel,
            entries,
            common_keys_omitted,
            truncated,
        }
    }

    /// Compare equal, uniquely occurring contexts and count links to
    /// independently supplied binding anchors. Repeated contexts are
    /// deliberately excluded to avoid clone self-confirmation.
    pub fn one_hop_support(
        &self,
        source_row: usize,
        target: &Self,
        target_row: usize,
        anchored_pairs: &[(u32, u32)],
    ) -> Option<OneHopSupport> {
        let anchors =
            NeighborAnchors::from_pairs(self.symbols.len(), target.symbols.len(), anchored_pairs)
                .ok()?;
        self.one_hop_support_with_map(source_row, target, target_row, &anchors)
    }

    /// Reuse a validated anchor map across candidates. This does not infer
    /// identity from the anchors; it reports conditional aligned dependencies.
    pub fn one_hop_support_with_map(
        &self,
        source_row: usize,
        target: &Self,
        target_row: usize,
        anchored_pairs: &NeighborAnchors,
    ) -> Option<OneHopSupport> {
        let left = self.symbols.get(source_row)?;
        let right = target.symbols.get(target_row)?;
        let mut source_contexts: BTreeMap<[u8; 32], Vec<&UseWitness>> = BTreeMap::new();
        let mut target_contexts: BTreeMap<[u8; 32], Vec<&UseWitness>> = BTreeMap::new();
        for use_site in &left.uses {
            if let Some(key) = use_site.context {
                source_contexts.entry(key.0).or_default().push(use_site);
            }
        }
        for use_site in &right.uses {
            if let Some(key) = use_site.context {
                target_contexts.entry(key.0).or_default().push(use_site);
            }
        }
        let mut evidence = Vec::new();
        let mut repeated = 0;
        for (key, old) in source_contexts {
            let Some(new) = target_contexts.get(&key) else {
                continue;
            };
            if old.len() != 1 || new.len() != 1 {
                repeated += 1;
                continue;
            }
            let old = old[0];
            let new = new[0];
            for left_link in &old.neighbors {
                if left_link.symbol_row as usize == source_row {
                    continue;
                }
                let Some(&mapped) = anchored_pairs.forward.get(&left_link.symbol_row) else {
                    continue;
                };
                if mapped as usize == target_row {
                    continue;
                }
                if let Some(right_link) = new.neighbors.iter().find(|link| {
                    link.slot == left_link.slot
                        && link.symbol_row == mapped
                        && link.symbol_kind == left_link.symbol_kind
                }) {
                    evidence.push(OneHopEvidence {
                        source_reference_row: old.reference_row,
                        target_reference_row: new.reference_row,
                        source_neighbor_row: left_link.symbol_row,
                        target_neighbor_row: right_link.symbol_row,
                        context: StableId(key),
                        slot: left_link.slot,
                    });
                }
            }
        }
        evidence.sort_by_key(|item| {
            (
                item.source_reference_row,
                item.target_reference_row,
                item.source_neighbor_row,
                item.target_neighbor_row,
            )
        });
        Some(OneHopSupport {
            evidence,
            conflicting_or_repeated_contexts: repeated,
            uncertain: left.observation.uncertain() || right.observation.uncertain(),
        })
    }

    /// Suggest retained *roles* from observable return tags and resolved
    /// keyed-call contexts. The result never authorizes a label transfer:
    /// tag reuse, function replacement, and intentional call rewiring remain
    /// possible even for a unique reciprocal relation.
    pub fn conditional_role_relations(&self, target: &Self) -> Vec<ConditionalRoleRelation> {
        let mut relations = Vec::new();
        let mut old_tags = BTreeMap::<[u8; 32], Vec<&CallbackTag>>::new();
        let mut new_tags = BTreeMap::<[u8; 32], Vec<&CallbackTag>>::new();
        for tag in &self.callback_tags {
            old_tags.entry(tag.tag.0).or_default().push(tag);
        }
        for tag in &target.callback_tags {
            new_tags.entry(tag.tag.0).or_default().push(tag);
        }
        for (key, old) in old_tags {
            let Some(new) = new_tags.get(&key) else {
                continue;
            };
            let old_scopes: BTreeSet<_> = old.iter().map(|item| item.scope_row).collect();
            let new_scopes: BTreeSet<_> = new.iter().map(|item| item.scope_row).collect();
            let source_fields: BTreeSet<_> = old
                .iter()
                .flat_map(|item| item.fields.iter().map(|x| x.0))
                .collect();
            let target_fields: BTreeSet<_> = new
                .iter()
                .flat_map(|item| item.fields.iter().map(|x| x.0))
                .collect();
            let shared: Vec<_> = source_fields
                .intersection(&target_fields)
                .copied()
                .map(StableId)
                .collect();
            let unique = old_scopes.len() == 1
                && new_scopes.len() == 1
                && shared.len() >= 3
                && !self.roles_truncated
                && !target.roles_truncated;
            relations.push(ConditionalRoleRelation {
                kind: RoleRelationKind::ReturnedRecordTag,
                status: if unique {
                    RoleRelationStatus::Conditional
                } else {
                    RoleRelationStatus::Ambiguous
                },
                role_key: Some(StableId(key)),
                source_scope_row: old_scopes.iter().next().copied(),
                target_scope_row: new_scopes.iter().next().copied(),
                source_symbol_row: None,
                target_symbol_row: None,
                shared_keys: shared,
                source_site_count: old.len() as u32,
                target_site_count: new.len() as u32,
                reason: if unique {
                    "unique_return_tag_and_three_fields"
                } else {
                    "duplicate_tag_fields_diverged_or_truncated"
                }
                .to_owned(),
                history_proven: false,
            });
        }
        let mut postings = BTreeMap::<[u8; 32], Vec<usize>>::new();
        for (index, owner) in target.keyed_call_owners.iter().enumerate() {
            if owner.truncated {
                continue;
            }
            for key in &owner.distinct_keys {
                postings.entry(key.0).or_default().push(index);
            }
        }
        #[derive(Clone)]
        struct Candidate {
            source: usize,
            target: usize,
            score: u32,
            shared: Vec<StableId>,
            old_sites: u32,
            new_sites: u32,
        }
        let mut candidates = Vec::<Candidate>::new();
        for (source_index, old) in self.keyed_call_owners.iter().enumerate() {
            if old.truncated {
                continue;
            }
            let mut votes = BTreeMap::<usize, u32>::new();
            for key in &old.distinct_keys {
                let Some(rows) = postings.get(&key.0) else {
                    continue;
                };
                if rows.len() > 8 {
                    continue;
                }
                for &target_index in rows {
                    *votes.entry(target_index).or_default() += 1_000 / rows.len() as u32;
                }
            }
            for (target_index, score) in votes {
                let new = &target.keyed_call_owners[target_index];
                let left: BTreeSet<_> = old.distinct_keys.iter().map(|key| key.0).collect();
                let right: BTreeSet<_> = new.distinct_keys.iter().map(|key| key.0).collect();
                let overlap: BTreeSet<_> = left.intersection(&right).copied().collect();
                let old_sites = old
                    .sites
                    .iter()
                    .filter(|site| site.keys.iter().any(|key| overlap.contains(&key.0)))
                    .count() as u32;
                let new_sites = new
                    .sites
                    .iter()
                    .filter(|site| site.keys.iter().any(|key| overlap.contains(&key.0)))
                    .count() as u32;
                if overlap.len() >= 2 && old_sites >= 2 && new_sites >= 2 {
                    candidates.push(Candidate {
                        source: source_index,
                        target: target_index,
                        score,
                        shared: overlap.into_iter().map(StableId).collect(),
                        old_sites,
                        new_sites,
                    });
                }
            }
        }
        let mut source_best = BTreeMap::<usize, (u32, usize)>::new();
        let mut target_best = BTreeMap::<usize, (u32, usize)>::new();
        for candidate in &candidates {
            for (table, row) in [
                (&mut source_best, candidate.source),
                (&mut target_best, candidate.target),
            ] {
                let entry = table.entry(row).or_insert((0, 0));
                if candidate.score > entry.0 {
                    *entry = (candidate.score, 1);
                } else if candidate.score == entry.0 {
                    entry.1 += 1;
                }
            }
        }
        for candidate in &candidates {
            let (source_score, source_ties) = source_best[&candidate.source];
            let (target_score, target_ties) = target_best[&candidate.target];
            let reciprocal = candidate.score == source_score
                && candidate.score == target_score
                && source_ties == 1
                && target_ties == 1
                && !self.roles_truncated
                && !target.roles_truncated;
            relations.push(ConditionalRoleRelation {
                kind: RoleRelationKind::KeyedCallOwner,
                status: if reciprocal {
                    RoleRelationStatus::Conditional
                } else {
                    RoleRelationStatus::Ambiguous
                },
                role_key: None,
                source_scope_row: None,
                target_scope_row: None,
                source_symbol_row: Some(
                    self.keyed_call_owners[candidate.source].function_symbol_row,
                ),
                target_symbol_row: Some(
                    target.keyed_call_owners[candidate.target].function_symbol_row,
                ),
                shared_keys: candidate.shared.clone(),
                source_site_count: candidate.old_sites,
                target_site_count: candidate.new_sites,
                reason: if reciprocal {
                    "reciprocal_keyed_call_role"
                } else {
                    "competing_keyed_call_roles_or_truncated"
                }
                .to_owned(),
                history_proven: false,
            });
        }
        relations.sort_by_key(|relation| {
            (
                relation.kind as u8,
                relation.source_scope_row,
                relation.source_symbol_row,
                relation.target_scope_row,
                relation.target_symbol_row,
            )
        });
        relations
    }
}

fn counts(map: BTreeMap<[u8; 32], u32>) -> Vec<FeatureCount> {
    map.into_iter()
        .map(|(key, multiplicity)| FeatureCount {
            key: StableId(key),
            multiplicity,
        })
        .collect()
}

fn similarity(left: &[FeatureCount], right: &[FeatureCount]) -> ChannelSimilarity {
    let source_multiplicity = left.iter().map(|x| x.multiplicity).sum();
    let target_multiplicity = right.iter().map(|x| x.multiplicity).sum();
    if source_multiplicity == 0 || target_multiplicity == 0 {
        return ChannelSimilarity {
            dice_bps: None,
            shared_multiplicity: 0,
            source_multiplicity,
            target_multiplicity,
        };
    }
    let mut i = 0;
    let mut j = 0;
    let mut shared = 0u32;
    while i < left.len() && j < right.len() {
        match left[i].key.0.cmp(&right[j].key.0) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                shared += left[i].multiplicity.min(right[j].multiplicity);
                i += 1;
                j += 1;
            }
        }
    }
    let denom = u64::from(source_multiplicity) + u64::from(target_multiplicity);
    let dice_bps = ((20_000 * u64::from(shared)) / denom).min(10_000) as u16;
    ChannelSimilarity {
        dice_bps: Some(dice_bps),
        shared_multiplicity: shared,
        source_multiplicity,
        target_multiplicity,
    }
}

fn sample_indices(total: usize, count: usize) -> Vec<usize> {
    if count == 0 {
        return Vec::new();
    }
    if count == 1 {
        return vec![0];
    }
    (0..count)
        .map(|index| index * (total - 1) / (count - 1))
        .collect()
}

fn scope_chain(analysis: &Analysis, scope: u32, max_depth: usize) -> (Vec<u32>, bool) {
    let mut chain = Vec::new();
    let mut current = Some(scope);
    let mut truncated = false;
    while let Some(row) = current {
        if chain.len() == max_depth {
            truncated = true;
            break;
        }
        chain.push(row);
        current = analysis
            .scopes
            .get(row as usize)
            .and_then(|item| item.parent);
    }
    chain.reverse();
    (chain, truncated)
}

struct Extractor<'a> {
    analysis: &'a Analysis,
    source: &'a [u8],
    limits: WitnessLimits,
    subtree_end: Vec<usize>,
    binding_by_node: Vec<Option<usize>>,
    resolution_by_node: Vec<Option<AnalysisResolution>>,
}

impl<'a> Extractor<'a> {
    fn new(analysis: &'a Analysis, source: &'a [u8], limits: WitnessLimits) -> Result<Self> {
        let mut subtree_end = vec![analysis.nodes.len(); analysis.nodes.len()];
        let mut stack = Vec::<usize>::new();
        for (row, node) in analysis.nodes.iter().enumerate() {
            while stack
                .last()
                .is_some_and(|&top| node.parent != Some(top as u32))
            {
                let old = stack.pop().expect("stack is not empty");
                subtree_end[old] = row;
            }
            stack.push(row);
        }
        let mut binding_by_node = vec![None; analysis.nodes.len()];
        let mut resolution_by_node = vec![None; analysis.nodes.len()];
        for (row, symbol) in analysis.symbols.iter().enumerate() {
            binding_by_node[symbol.declaration_node as usize] = Some(row);
        }
        for def_use in &analysis.def_uses {
            let reference = analysis
                .references
                .get(def_use.reference as usize)
                .ok_or_else(|| anyhow::anyhow!("def-use reference row out of bounds"))?;
            resolution_by_node[reference.node as usize] = Some(def_use.resolution);
            if def_use.resolution == AnalysisResolution::Resolved {
                if let Some(symbol) = def_use.symbol {
                    binding_by_node[reference.node as usize] = Some(symbol as usize);
                }
            }
        }
        Ok(Self {
            analysis,
            source,
            limits,
            subtree_end,
            binding_by_node,
            resolution_by_node,
        })
    }

    fn kind(&self, row: usize) -> &str {
        &self.analysis.strings[self.analysis.nodes[row].kind as usize]
    }

    fn one(&self, reference_row: usize, focal: usize) -> Result<UseWitness> {
        let reference = self
            .analysis
            .references
            .get(reference_row)
            .ok_or_else(|| anyhow::anyhow!("symbol reference range exceeds analysis"))?;
        let use_row = reference.node as usize;
        let (root, ancestor_truncated) = self.context_root(use_row);
        let (path, path_truncated) = self.path(root, use_row);
        let coarse = self.coarse(reference.role, root, use_row, focal, &path)?;
        let projected_call = self.projected_call(use_row, focal, reference.role)?;
        let too_large = self.subtree_end[root] - root > self.limits.max_context_nodes;
        let (full, context, neighbors, neighbors_truncated) = if too_large {
            (None, None, Vec::new(), false)
        } else {
            let (context, neighbors, truncated) = self.canonical_context(root, focal)?;
            let full = hash_parts(&[
                b"astdiff/witness/full/v1",
                &[reference.role as u8],
                &path,
                &context.0,
            ]);
            (Some(full), Some(context), neighbors, truncated)
        };
        Ok(UseWitness {
            reference_row: u32::try_from(reference_row)?,
            role: reference.role,
            full,
            coarse,
            projected_call,
            context,
            neighbors,
            context_truncated: too_large || path_truncated || ancestor_truncated,
            neighbors_truncated,
        })
    }

    fn context_root(&self, use_row: usize) -> (usize, bool) {
        let mut current = self.analysis.nodes[use_row].parent.map(|x| x as usize);
        let fallback = current.unwrap_or(use_row);
        let mut inspected = 0;
        while let Some(row) = current {
            if inspected >= self.limits.max_path_depth * 4 {
                return (fallback, true);
            }
            inspected += 1;
            if matches!(
                self.kind(row),
                "call_expression"
                    | "new_expression"
                    | "assignment_expression"
                    | "augmented_assignment_expression"
                    | "binary_expression"
                    | "unary_expression"
                    | "update_expression"
                    | "return_statement"
                    | "variable_declarator"
                    | "expression_statement"
                    | "throw_statement"
                    | "if_statement"
                    | "subscript_expression"
                    | "member_expression"
                    | "array"
                    | "object"
            ) {
                return (row, false);
            }
            current = self.analysis.nodes[row].parent.map(|x| x as usize);
        }
        (fallback, false)
    }

    fn path(&self, root: usize, leaf: usize) -> (Vec<u8>, bool) {
        let mut steps = Vec::<usize>::new();
        let mut current = leaf;
        while current != root {
            steps.push(current);
            let Some(parent) = self.analysis.nodes[current].parent else {
                break;
            };
            current = parent as usize;
        }
        let truncated = steps.len() > self.limits.max_path_depth;
        let mut data = Vec::new();
        for &row in steps.iter().take(self.limits.max_path_depth).rev() {
            append(&mut data, self.kind(row).as_bytes());
            data.extend_from_slice(&self.analysis.nodes[row].child_ordinal.to_le_bytes());
        }
        (data, truncated)
    }

    fn coarse(
        &self,
        role: AnalysisReferenceRole,
        root: usize,
        use_row: usize,
        focal: usize,
        path: &[u8],
    ) -> Result<StableId> {
        let mut nearby = Vec::new();
        let first = root.max(use_row.saturating_sub(2));
        let last = (use_row + 3).min(self.subtree_end[root]);
        for row in first..last {
            append(&mut nearby, self.kind(row).as_bytes());
            if let Some(bound) = self.binding_by_node[row] {
                if bound == focal {
                    append(&mut nearby, b"SELF");
                } else {
                    append(&mut nearby, b"BOUND");
                    nearby.push(self.analysis.symbols[bound].kind as u8);
                    nearby.push(self.scope_relation(focal, bound) as u8);
                }
            } else if external_kind(self.kind(row)) {
                self.external_atom(row, &mut nearby)?;
            } else if self.kind(row) == "identifier" {
                self.identifier_atom(row, &mut nearby)?;
            }
        }
        Ok(hash_parts(&[
            b"astdiff/witness/coarse/v1",
            &[role as u8],
            self.kind(root).as_bytes(),
            path,
            &nearby,
        ]))
    }

    fn canonical_context(
        &self,
        root: usize,
        focal: usize,
    ) -> Result<(StableId, Vec<NeighborLink>, bool)> {
        let mut data = Vec::new();
        let mut placeholders = HashMap::<usize, u32>::new();
        let mut neighbors = Vec::new();
        let mut neighbors_truncated = false;
        for row in root..self.subtree_end[root] {
            let node = &self.analysis.nodes[row];
            let parent = node
                .parent
                .filter(|&p| p as usize >= root)
                .map_or(u32::MAX, |p| p - root as u32);
            data.extend_from_slice(&parent.to_le_bytes());
            data.extend_from_slice(&node.child_ordinal.to_le_bytes());
            append(&mut data, self.kind(row).as_bytes());
            if self.subtree_end[row] != row + 1 && !external_kind(self.kind(row)) {
                continue;
            }
            if let Some(bound) = self.binding_by_node[row] {
                if bound == focal {
                    append(&mut data, b"SELF");
                } else {
                    let next = placeholders.len() as u32;
                    let placeholder = *placeholders.entry(bound).or_insert(next);
                    append(&mut data, b"BOUND");
                    data.extend_from_slice(&placeholder.to_le_bytes());
                    let symbol = &self.analysis.symbols[bound];
                    data.push(symbol.kind as u8);
                    data.push(self.scope_relation(focal, bound) as u8);
                    if neighbors.len() < self.limits.max_neighbors_per_use {
                        let (path, _) = self.path(root, row);
                        neighbors.push(NeighborLink {
                            slot: hash_parts(&[b"astdiff/witness/slot/v1", &path]),
                            symbol_row: bound as u32,
                            symbol_kind: symbol.kind,
                            scope_relation: self.scope_relation(focal, bound),
                        });
                    } else {
                        neighbors_truncated = true;
                    }
                }
                // A shorthand token is both a binding and an observable
                // property key. Keep its key spelling separately.
                if matches!(
                    self.kind(row),
                    "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
                ) {
                    self.external_atom(row, &mut data)?;
                }
            } else if external_kind(self.kind(row)) {
                self.external_atom(row, &mut data)?;
            } else if self.kind(row) == "identifier" {
                self.identifier_atom(row, &mut data)?;
            } else if node.flags & 1 == 0 {
                self.external_atom(row, &mut data)?;
            }
        }
        Ok((
            hash_parts(&[b"astdiff/witness/context/v1", &data]),
            neighbors,
            neighbors_truncated,
        ))
    }

    fn external_atom(&self, row: usize, data: &mut Vec<u8>) -> Result<()> {
        let node = &self.analysis.nodes[row];
        let raw = self
            .source
            .get(usize::try_from(node.start_byte)?..usize::try_from(node.end_byte)?)
            .ok_or_else(|| anyhow::anyhow!("witness token span exceeds source bytes"))?;
        append(data, b"EXTERNAL");
        if raw.len() <= self.limits.max_external_token_bytes {
            append(data, raw);
        } else {
            append(data, &Sha256::digest(raw));
        }
        Ok(())
    }

    fn identifier_atom(&self, row: usize, data: &mut Vec<u8>) -> Result<()> {
        let node = &self.analysis.nodes[row];
        let raw = self
            .source
            .get(usize::try_from(node.start_byte)?..usize::try_from(node.end_byte)?)
            .ok_or_else(|| anyhow::anyhow!("identifier span exceeds source bytes"))?;
        match self.resolution_by_node[row] {
            Some(AnalysisResolution::Ambiguous) => append(data, b"AMBIGUOUS"),
            Some(AnalysisResolution::Unresolved) if stable_global_identifier(raw) => {
                append(data, b"KNOWN_GLOBAL");
                append(data, raw);
            }
            Some(AnalysisResolution::Unresolved) => append(data, b"UNRESOLVED_OTHER"),
            Some(AnalysisResolution::Resolved) => append(data, b"RESOLVED_WITHOUT_SYMBOL"),
            None => append(data, b"UNTRACKED_IDENTIFIER"),
        }
        Ok(())
    }

    fn scope_relation(&self, focal: usize, other: usize) -> ScopeRelation {
        let focal_scope = self.analysis.symbols[focal].scope;
        let other_scope = self.analysis.symbols[other].scope;
        if focal_scope == other_scope {
            return ScopeRelation::Same;
        }
        let mut current = focal_scope;
        for relation in [
            ScopeRelation::Ancestor1,
            ScopeRelation::Ancestor2,
            ScopeRelation::Ancestor3,
            ScopeRelation::Ancestor4,
        ] {
            let Some(parent) = self.analysis.scopes[current as usize].parent else {
                break;
            };
            if parent == other_scope {
                return relation;
            }
            current = parent;
        }
        ScopeRelation::Other
    }

    fn projected_call(
        &self,
        use_row: usize,
        focal: usize,
        role: AnalysisReferenceRole,
    ) -> Result<Option<StableId>> {
        let mut current = Some(use_row);
        let mut arguments = None;
        while let Some(row) = current {
            if self.kind(row) == "arguments" {
                arguments = Some(row);
                break;
            }
            current = self.analysis.nodes[row].parent.map(|x| x as usize);
        }
        let Some(arguments) = arguments else {
            return Ok(None);
        };
        let Some(call) = self.analysis.nodes[arguments].parent.map(|x| x as usize) else {
            return Ok(None);
        };
        if !matches!(self.kind(call), "call_expression" | "new_expression") {
            return Ok(None);
        }
        if self.subtree_end[call] - call > self.limits.max_context_nodes.saturating_mul(4) {
            return Ok(None);
        }
        let mut argument = use_row;
        while self.analysis.nodes[argument].parent != Some(arguments as u32) {
            let Some(parent) = self.analysis.nodes[argument].parent else {
                return Ok(None);
            };
            argument = parent as usize;
        }
        let argument_ordinal = self.analysis.nodes[argument].child_ordinal;
        let Some(callee) = (call + 1..self.subtree_end[call])
            .find(|&row| self.analysis.nodes[row].parent == Some(call as u32) && row != arguments)
        else {
            return Ok(None);
        };
        if self.subtree_end[callee] - callee > self.limits.max_context_nodes {
            return Ok(None);
        }
        let (callee_key, _, _) = self.canonical_context(callee, focal)?;
        let (path, truncated) = self.path(arguments, use_row);
        if truncated {
            return Ok(None);
        }
        let mut data = Vec::new();
        data.push(role as u8);
        append(&mut data, self.kind(call).as_bytes());
        data.extend_from_slice(&argument_ordinal.to_le_bytes());
        data.extend_from_slice(&callee_key.0);
        append(&mut data, &path);
        // Earlier arguments are stable under the user's append-order
        // convention. Later insertions do not change this projection.
        for row in arguments + 1..self.subtree_end[arguments] {
            let node = &self.analysis.nodes[row];
            if node.parent != Some(arguments as u32)
                || node.child_ordinal >= argument_ordinal
                || node.flags & 1 == 0
            {
                continue;
            }
            if self.subtree_end[row] - row > self.limits.max_context_nodes {
                return Ok(None);
            }
            let (key, _, _) = self.canonical_context(row, focal)?;
            data.extend_from_slice(&key.0);
        }
        Ok(Some(hash_parts(&[
            b"astdiff/witness/projected-call/v1",
            &data,
        ])))
    }

    fn extract_roles(&self) -> Result<(Vec<CallbackTag>, Vec<KeyedCallOwner>, bool)> {
        let mut children = vec![Vec::<usize>::new(); self.analysis.nodes.len()];
        for (row, node) in self.analysis.nodes.iter().enumerate() {
            if let Some(parent) = node.parent {
                children[parent as usize].push(row);
            }
        }
        let mut role_sites = 0usize;
        let mut truncated = false;
        let mut tags = Vec::new();
        for row in 0..self.analysis.nodes.len() {
            if self.kind(row) != "return_statement" {
                continue;
            }
            if role_sites >= self.limits.max_role_sites {
                truncated = true;
                break;
            }
            role_sites += 1;
            let Some(object) = children[row]
                .iter()
                .copied()
                .find(|&child| self.kind(child) == "object")
            else {
                continue;
            };
            let mut fields = BTreeSet::<[u8; 32]>::new();
            let mut tag = None;
            for &pair in &children[object] {
                if self.kind(pair) != "pair" {
                    continue;
                }
                let parts = &children[pair];
                let Some(&key_node) = parts.first() else {
                    continue;
                };
                if !matches!(self.kind(key_node), "property_identifier" | "string") {
                    continue;
                }
                let Some(key) = self.normalized_external(key_node)? else {
                    continue;
                };
                fields.insert(hash_parts(&[b"astdiff/witness/record-field/v1", &key]).0);
                if key != b"name" {
                    continue;
                }
                let Some(&value) = parts
                    .iter()
                    .rev()
                    .find(|&&part| self.analysis.nodes[part].flags & 1 == 1)
                else {
                    continue;
                };
                if self.kind(value) != "string" {
                    continue;
                }
                if let Some(value) = self.normalized_external(value)? {
                    tag = Some(hash_parts(&[
                        b"astdiff/witness/return-object-name/v1",
                        &value,
                    ]));
                }
            }
            let Some(tag) = tag else {
                continue;
            };
            let pos = self.analysis.nodes[row].start_byte;
            let scope = self
                .analysis
                .scopes
                .iter()
                .enumerate()
                .filter(|(_, scope)| {
                    scope.kind == crate::analysis::AnalysisScopeKind::Function
                        && scope.start_byte <= pos
                        && pos < scope.end_byte
                })
                .min_by_key(|(_, scope)| scope.end_byte - scope.start_byte)
                .map(|(scope, _)| scope as u32);
            if let Some(scope_row) = scope {
                tags.push(CallbackTag {
                    scope_row,
                    return_node: row as u32,
                    tag,
                    fields: fields.into_iter().map(StableId).collect(),
                });
            }
        }
        tags.sort_by_key(|tag| (tag.tag.0, tag.scope_row, tag.return_node));

        let mut calls_by_owner = BTreeMap::<u32, Vec<KeyedCallSite>>::new();
        let mut truncated_owners = BTreeSet::<u32>::new();
        for call in &self.analysis.calls {
            if role_sites >= self.limits.max_role_sites {
                truncated = true;
                break;
            }
            role_sites += 1;
            let Some(owner) = call.target_symbol else {
                continue;
            };
            if self.analysis.symbols[owner as usize].kind != AnalysisSymbolKind::Function {
                continue;
            }
            let call_row = call.node as usize;
            let Some(arguments) = children[call_row]
                .iter()
                .copied()
                .find(|&child| self.kind(child) == "arguments")
            else {
                continue;
            };
            let mut keys = BTreeSet::<[u8; 32]>::new();
            let mut argument_index = 0u32;
            for &argument in &children[arguments] {
                if self.analysis.nodes[argument].flags & 1 == 0 {
                    continue;
                }
                if self.subtree_end[argument] - argument <= self.limits.max_context_nodes {
                    for row in argument..self.subtree_end[argument] {
                        if !matches!(self.kind(row), "string" | "property_identifier") {
                            continue;
                        }
                        if let Some(raw) = self.normalized_external(row)? {
                            if (2..=128).contains(&raw.len()) {
                                keys.insert(
                                    hash_parts(&[
                                        b"astdiff/witness/call-argument-key/v1",
                                        self.kind(row).as_bytes(),
                                        &argument_index.to_le_bytes(),
                                        &raw,
                                    ])
                                    .0,
                                );
                            }
                        }
                    }
                } else {
                    truncated_owners.insert(owner);
                }
                argument_index += 1;
            }
            if !keys.is_empty() {
                calls_by_owner
                    .entry(owner)
                    .or_default()
                    .push(KeyedCallSite {
                        call_node: call.node,
                        keys: keys.into_iter().map(StableId).collect(),
                    });
            }
        }
        let mut owners = Vec::new();
        for (owner, mut sites) in calls_by_owner {
            sites.sort_by_key(|site| site.call_node);
            let all: BTreeSet<[u8; 32]> = sites
                .iter()
                .flat_map(|site| site.keys.iter().map(|key| key.0))
                .collect();
            let owner_truncated = all.len() > self.limits.max_role_keys_per_owner
                || truncated_owners.contains(&owner);
            owners.push(KeyedCallOwner {
                function_symbol_row: owner,
                sites,
                distinct_keys: all
                    .into_iter()
                    .take(self.limits.max_role_keys_per_owner)
                    .map(StableId)
                    .collect(),
                truncated: owner_truncated,
            });
        }
        Ok((tags, owners, truncated))
    }

    fn normalized_external(&self, row: usize) -> Result<Option<Vec<u8>>> {
        let node = &self.analysis.nodes[row];
        let raw = self
            .source
            .get(usize::try_from(node.start_byte)?..usize::try_from(node.end_byte)?)
            .ok_or_else(|| anyhow::anyhow!("role token span exceeds source bytes"))?;
        if raw.is_empty() || raw.len() > self.limits.max_external_token_bytes {
            return Ok(None);
        }
        let unquoted = if self.kind(row) == "string"
            && raw.len() >= 2
            && matches!(raw[0], b'\'' | b'"' | b'`')
            && raw[0] == raw[raw.len() - 1]
        {
            &raw[1..raw.len() - 1]
        } else {
            raw
        };
        // Escape-rich spellings need a JavaScript string decoder to compare
        // semantic values. Keep them unobserved instead of claiming equality.
        if unquoted.contains(&b'\\') {
            return Ok(None);
        }
        Ok(Some(unquoted.to_vec()))
    }
}

fn external_kind(kind: &str) -> bool {
    matches!(
        kind,
        "property_identifier" | "string" | "number" | "regex" | "template_string"
    )
}

fn stable_global_identifier(raw: &[u8]) -> bool {
    // Small explicit host/global names whose spelling is externally visible.
    // This is still an observational token, never ancestry proof. An
    // ambiguous or resolved occurrence does not enter this branch.
    matches!(raw, b"globalThis" | b"console" | b"process" | b"require")
}

fn append(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_le_bytes());
    output.extend_from_slice(value);
}

fn hash_parts(parts: &[&[u8]]) -> StableId {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    StableId(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::JsParser;

    fn analyze(source: &str) -> Analysis {
        let mut parser = JsParser::new().unwrap();
        let tree = parser.parse(source).unwrap();
        Analysis::from_javascript(source, &tree).unwrap()
    }

    fn extract(source: &str, limits: WitnessLimits) -> (Analysis, WitnessDocument) {
        let analysis = analyze(source);
        let document = WitnessDocument::extract(&analysis, source, limits).unwrap();
        (analysis, document)
    }

    fn symbol(analysis: &Analysis, name: &str, kind: AnalysisSymbolKind) -> usize {
        analysis
            .symbols
            .iter()
            .position(|item| item.kind == kind && analysis.strings[item.name as usize] == name)
            .unwrap()
    }

    #[test]
    fn alpha_renaming_preserves_resolved_use_features() {
        let (old_analysis, old) = extract(
            "function read(value) { const result = value + 1; return result; }",
            WitnessLimits::default(),
        );
        let (new_analysis, new) = extract(
            "function renamed(input) { const item = input + 1; return item; }",
            WitnessLimits::default(),
        );
        let old_value = symbol(&old_analysis, "value", AnalysisSymbolKind::Parameter);
        let new_input = symbol(&new_analysis, "input", AnalysisSymbolKind::Parameter);
        let score = old.compare_symbols(old_value, &new, new_input).unwrap();
        assert_eq!(score.full.dice_bps, Some(10_000));
        assert_eq!(score.coarse.dice_bps, Some(10_000));
        assert!(!score.uncertain);
    }

    #[test]
    fn use_order_is_a_multiset_with_multiplicity() {
        let (a, left) = extract(
            "function f(x) { api.sink(x); api.log(x); api.sink(x); }",
            WitnessLimits::default(),
        );
        let (b, right) = extract(
            "function g(y) { api.sink(y); api.sink(y); api.log(y); }",
            WitnessLimits::default(),
        );
        let l = symbol(&a, "x", AnalysisSymbolKind::Parameter);
        let r = symbol(&b, "y", AnalysisSymbolKind::Parameter);
        let score = left.compare_symbols(l, &right, r).unwrap();
        assert_eq!(score.full.dice_bps, Some(10_000));
        assert_eq!(score.full.source_multiplicity, 3);
        assert_eq!(score.full.target_multiplicity, 3);
        assert!(left.symbols[l]
            .full
            .iter()
            .any(|item| item.multiplicity == 2));
        assert!(left.symbols[l]
            .full
            .windows(2)
            .all(|pair| pair[0].key.0 < pair[1].key.0));
        let (u, unknown_left) = extract(
            "function f(x) { unknownA(x); unknownB(x); }",
            WitnessLimits::default(),
        );
        let (v, unknown_right) = extract(
            "function g(y) { unknownC(y); unknownD(y); }",
            WitnessLimits::default(),
        );
        let urow = symbol(&u, "x", AnalysisSymbolKind::Parameter);
        let vrow = symbol(&v, "y", AnalysisSymbolKind::Parameter);
        // Without a verified external callee identity, minified-looking
        // unresolved names collapse to the same observational context.
        assert_eq!(
            unknown_left
                .compare_symbols(urow, &unknown_right, vrow)
                .unwrap()
                .full
                .dice_bps,
            Some(10_000)
        );
    }

    #[test]
    fn capture_scope_relation_distinguishes_a_new_local() {
        let (a, left) = extract(
            "const outer = 1; function f(x) { return outer + x; }",
            WitnessLimits::default(),
        );
        let (b, right) = extract(
            "const outer = 1; function f(y) { const local = 2; return local + y; }",
            WitnessLimits::default(),
        );
        let l = symbol(&a, "x", AnalysisSymbolKind::Parameter);
        let r = symbol(&b, "y", AnalysisSymbolKind::Parameter);
        let score = left.compare_symbols(l, &right, r).unwrap();
        assert_eq!(score.full.dice_bps, Some(0));
        assert!(left.symbols[l].uses[0]
            .neighbors
            .iter()
            .any(|link| link.scope_relation != ScopeRelation::Same));
        assert!(right.symbols[r].uses[0]
            .neighbors
            .iter()
            .any(|link| link.scope_relation == ScopeRelation::Same));
    }

    #[test]
    fn unobserved_and_truncated_are_explicit() {
        let (a, left) = extract(
            "function f(unused, used) { return used + 1; }",
            WitnessLimits::default(),
        );
        let unused = symbol(&a, "unused", AnalysisSymbolKind::Parameter);
        let used = symbol(&a, "used", AnalysisSymbolKind::Parameter);
        assert_eq!(
            left.symbols[unused].observation.state,
            ObservationState::NoUses
        );
        assert_eq!(
            left.compare_symbols(unused, &left, used)
                .unwrap()
                .full
                .dice_bps,
            None
        );
        let limits = WitnessLimits {
            max_context_nodes: 2,
            ..WitnessLimits::default()
        };
        let (_, bounded) = extract("function f(unused, used) { return used + 1; }", limits);
        assert_eq!(
            bounded.symbols[used].observation.state,
            ObservationState::ContextTruncated
        );
        assert!(bounded.symbols[used].uses[0].full.is_none());
        assert_eq!(
            bounded
                .compare_symbols(used, &bounded, used)
                .unwrap()
                .full
                .dice_bps,
            None
        );
    }

    #[test]
    fn deterministic_reference_sampling_marks_uncertainty() {
        let source = "function f(x) { sink(x); log(x); sink(x); log(x); sink(x); }";
        let limits = WitnessLimits {
            max_refs_per_symbol: 3,
            ..WitnessLimits::default()
        };
        let (a, first) = extract(source, limits);
        let (_, second) = extract(source, limits);
        let row = symbol(&a, "x", AnalysisSymbolKind::Parameter);
        assert_eq!(first.symbols[row], second.symbols[row]);
        assert_eq!(
            first.symbols[row].observation.state,
            ObservationState::Sampled
        );
        assert_eq!(first.symbols[row].observation.sampled_count, 3);
        assert!(first.compare_symbols(row, &second, row).unwrap().uncertain);
    }

    #[test]
    fn one_hop_support_requires_external_anchor_and_unique_context() {
        let (a, left) = extract(
            "function f(x, helper) { return helper(x); }",
            WitnessLimits::default(),
        );
        let (b, right) = extract(
            "function f(y, fn) { return fn(y); }",
            WitnessLimits::default(),
        );
        let x = symbol(&a, "x", AnalysisSymbolKind::Parameter);
        let y = symbol(&b, "y", AnalysisSymbolKind::Parameter);
        let helper = symbol(&a, "helper", AnalysisSymbolKind::Parameter);
        let function = symbol(&b, "fn", AnalysisSymbolKind::Parameter);
        let without = left.one_hop_support(x, &right, y, &[]).unwrap();
        assert!(without.evidence.is_empty());
        let with = left
            .one_hop_support(x, &right, y, &[(helper as u32, function as u32)])
            .unwrap();
        assert!(!with.evidence.is_empty());
        let circular = left
            .one_hop_support(x, &right, y, &[(x as u32, y as u32)])
            .unwrap();
        assert!(circular.evidence.is_empty());
        assert!(left
            .one_hop_support(
                x,
                &right,
                y,
                &[(helper as u32, function as u32), (helper as u32, y as u32),],
            )
            .is_none());
    }

    #[test]
    fn retained_callback_tag_is_a_conditional_scope_relation() {
        let (_, old) = extract(
            "const items = [1]; items.map(x => { return {name:'mutableMessages', value:x, count:1, ok:true}; });",
            WitnessLimits::default(),
        );
        let (_, new) = extract(
            "const items = [1]; items.map(y => { return {name:'mutableMessages', value:y, count:2, ok:false}; });",
            WitnessLimits::default(),
        );
        let relation = old
            .conditional_role_relations(&new)
            .into_iter()
            .find(|item| item.kind == RoleRelationKind::ReturnedRecordTag)
            .unwrap();
        assert_eq!(relation.status, RoleRelationStatus::Conditional);
        assert!(relation.role_key.is_some());
        assert!(relation.source_scope_row.is_some());
        assert!(relation.target_scope_row.is_some());
        assert!(relation.shared_keys.len() >= 3);
        assert!(!relation.history_proven);
    }

    #[test]
    fn duplicated_or_rewired_role_stays_ambiguous_or_conditional_not_identity() {
        let (_, old) = extract(
            "const xs=[1]; xs.map(x=>({name:'mutableMessages', value:x, count:1, ok:true}));",
            WitnessLimits::default(),
        );
        let (_, duplicate) = extract(
            "const xs=[1]; xs.map(x=>{return {name:'mutableMessages',value:x,count:1,ok:true}}); xs.map(y=>{return {name:'mutableMessages',value:y,count:2,ok:false}});",
            WitnessLimits::default(),
        );
        // The first source uses an implicit object return and is not a
        // supported role observation, so absence is unknown.
        assert!(old
            .conditional_role_relations(&duplicate)
            .iter()
            .all(|item| item.kind != RoleRelationKind::ReturnedRecordTag));
        let (_, one) = extract(
            "const xs=[1]; xs.map(x=>{return {name:'mutableMessages',value:x,count:1,ok:true}});",
            WitnessLimits::default(),
        );
        let relation = one
            .conditional_role_relations(&duplicate)
            .into_iter()
            .find(|item| item.kind == RoleRelationKind::ReturnedRecordTag)
            .unwrap();
        assert_eq!(relation.status, RoleRelationStatus::Ambiguous);
        assert!(!relation.history_proven);
    }

    #[test]
    fn keyed_calls_nominate_roles_but_reuse_prevents_unique_nomination() {
        let (_, old) = extract(
            "function check(name,text,key,n){} check('mutableMessages',1,'RESUME',1); check('other',2,'MORE',1);",
            WitnessLimits::default(),
        );
        let (_, new) = extract(
            "function revised(a,b,c,d){} revised('mutableMessages',3,'RESUME',1); revised('other',4,'MORE',1);",
            WitnessLimits::default(),
        );
        let relation = old
            .conditional_role_relations(&new)
            .into_iter()
            .find(|item| item.kind == RoleRelationKind::KeyedCallOwner)
            .unwrap();
        assert_eq!(relation.status, RoleRelationStatus::Conditional);
        assert!(relation.shared_keys.len() >= 2);
        assert!(!relation.history_proven);

        let (_, cloned) = extract(
            "function first(a,b,c,d){} function second(a,b,c,d){} first('mutableMessages',3,'RESUME',1); first('other',4,'MORE',1); second('mutableMessages',3,'RESUME',1); second('other',4,'MORE',1);",
            WitnessLimits::default(),
        );
        let roles: Vec<_> = old
            .conditional_role_relations(&cloned)
            .into_iter()
            .filter(|item| item.kind == RoleRelationKind::KeyedCallOwner)
            .collect();
        assert_eq!(roles.len(), 2);
        assert!(roles
            .iter()
            .all(|item| item.status == RoleRelationStatus::Ambiguous));
    }

    #[test]
    fn external_property_tokens_distinguish_use_contexts() {
        let (a, left) = extract("function f(x) { store.save(x); }", WitnessLimits::default());
        let (b, right) = extract("function g(y) { store.load(y); }", WitnessLimits::default());
        let x = symbol(&a, "x", AnalysisSymbolKind::Parameter);
        let y = symbol(&b, "y", AnalysisSymbolKind::Parameter);
        let score = left.compare_symbols(x, &right, y).unwrap();
        assert_eq!(score.full.dice_bps, Some(0));
        assert_eq!(score.projected_call.dice_bps, Some(0));
    }

    #[test]
    fn unresolved_minified_loop_spelling_is_not_identity() {
        let (a, left) = extract(
            "function f(base) { for (let index=0; index<2; index++) { sink(base+index*52); } }",
            WitnessLimits::default(),
        );
        let (b, right) = extract(
            "function g(offset) { for (let i=0; i<2; i++) { sink(offset+i*52); } }",
            WitnessLimits::default(),
        );
        let base = symbol(&a, "base", AnalysisSymbolKind::Parameter);
        let offset = symbol(&b, "offset", AnalysisSymbolKind::Parameter);
        assert_eq!(
            left.compare_symbols(base, &right, offset)
                .unwrap()
                .full
                .dice_bps,
            Some(10_000)
        );
    }

    #[test]
    fn artifact_budget_reports_unknown_instead_of_disagreement() {
        let source = "function f(x) { return x; }";
        let limits = WitnessLimits {
            max_nodes: 1,
            ..WitnessLimits::default()
        };
        let (analysis, document) = extract(source, limits);
        let x = symbol(&analysis, "x", AnalysisSymbolKind::Parameter);
        assert!(document.budget_exhausted);
        assert_eq!(
            document.symbols[x].observation.state,
            ObservationState::BudgetExhausted
        );
        assert_eq!(
            document
                .compare_symbols(x, &document, x)
                .unwrap()
                .full
                .dice_bps,
            None
        );
    }

    #[test]
    fn serialized_document_rows_are_checked_against_analysis() {
        let source = "function f(x) { return x; }";
        let (analysis, document) = extract(source, WitnessLimits::default());
        document.validate_against(&analysis).unwrap();
        let mut wrong = document.clone();
        wrong.analysis_root_id.0[0] ^= 1;
        assert!(wrong.validate_against(&analysis).is_err());
        let mut wrong = document.clone();
        let x = symbol(&analysis, "x", AnalysisSymbolKind::Parameter);
        wrong.symbols[x].uses[0].reference_row = u32::MAX;
        assert!(wrong.validate_against(&analysis).is_err());
    }
}
