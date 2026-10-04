//! Fast, deterministic structural-context matching across analysis artifacts.
//!
//! The matcher never compares artifact-local IDs directly. It builds compact
//! identifier-erased context fingerprints, uses exact/rare/LSH indexes to
//! bound candidate sets, then scores only the surviving sparse pairs.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::analysis::{Analysis, AnalysisSymbolKind};
use crate::sourcemap::{positions_for_byte_offsets, OriginalPosition, SourceMap};
use crate::witnesses::{WitnessDocument, WitnessLimits};

const SCORE_SCALE: u32 = 10_000;
const MIN_ANCHORED_ROLES_BPS: u32 = 7_500;
const MIN_POSITIONAL_SOURCE_MARGIN_BPS: u32 = 900;
const LSH_BANDS: usize = 4;
const LINEAGE_FORMAT: &str = "astdiff.lineage.v2";
const LINEAGE_ALGORITHM: &str = "structural-context-v14";
const MAX_REPORT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DIAGNOSTIC_TOP_K: usize = 32;
const MAX_DIAGNOSTIC_ROWS: usize = 100_000;
const MIN_EXACT_REGION_NODES: u32 = 6;
const MAX_EXACT_WINDOW_RADIUS: usize = 3;
const OCCURRENCE_ANCESTOR_DEPTH: usize = 6;
const OCCURRENCE_SIBLING_RADIUS: usize = 3;
const MAX_OCCURRENCE_FINGERPRINTS: usize = 32;
const OCCURRENCE_PENALTY_PERCENT: u32 = 20;
const STRONG_OCCURRENCE_BPS: u32 = 9_500;
const MIN_OCCURRENCE_ANCHOR_USES: u32 = 3;
const MIN_OCCURRENCE_ANCHOR_MARGIN_BPS: u32 = 2_000;
const MIN_OCCURRENCE_ANCHOR_SHAPE_BPS: u32 = 9_000;
const MIN_OCCURRENCE_ANCHOR_CONTEXT_BPS: u32 = 9_000;
const MIN_INTERFACE_OCCURRENCE_BPS: u32 = 8_000;
const MIN_INTERFACE_WINDOW_BPS: u32 = 5_000;
const MIN_INTERFACE_WINDOW_MARGIN_BPS: u32 = 1_000;
const MAX_NORMALIZED_CONTENT_FEATURES: usize = 512;
const NORMALIZED_CONTENT_PENALTY_PERCENT: u32 = 15;
const STRONG_NORMALIZED_CONTENT_BPS: u32 = 8_000;
const MIN_STRONG_NORMALIZED_CONTENT_SHARED: u32 = 16;
const MIN_NORMALIZED_CONTENT_MARGIN_BPS: u32 = 2_000;
type FingerprintColumns = (Vec<[u8; 32]>, Vec<u64>, Vec<u32>);

/// Artifact-local preprocessing shared by candidate, occurrence, and exact-region
/// indexes. Keeping it local to one match avoids stale cross-artifact cache keys.
struct SyntaxFingerprints {
    shapes: FingerprintColumns,
    normalized: Option<(Vec<[u8; 32]>, Vec<u32>)>,
    boolean_normalized: Option<(Vec<[u8; 32]>, Vec<u32>)>,
    imports: Option<Vec<Option<[u8; 32]>>>,
}

impl SyntaxFingerprints {
    fn build(analysis: &Analysis, source: Option<&str>) -> Result<Self> {
        let imports = source
            .map(|text| import_identities(analysis, text))
            .transpose()?;
        let normalized = source
            .zip(imports.as_deref())
            .map(|(text, imports)| {
                normalized_subtree_fingerprints_with_imports(analysis, text, imports)
            })
            .transpose()?;
        let boolean_normalized = source
            .zip(imports.as_deref())
            .filter(|(text, _)| {
                analysis
                    .nodes
                    .iter()
                    .enumerate()
                    .any(|(row, _)| canonical_boolean_atom(analysis, text, row).is_some())
            })
            .map(|(text, imports)| {
                normalized_subtree_fingerprints_mode(analysis, text, imports, true)
            })
            .transpose()?;
        Ok(Self {
            shapes: subtree_fingerprints(analysis)?,
            normalized,
            boolean_normalized,
            imports,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MatcherConfig {
    pub min_score_bps: u32,
    pub min_margin_bps: u32,
    pub max_candidates: usize,
    pub rare_feature_max_frequency: usize,
    pub max_size_ratio: u32,
}

impl Default for MatcherConfig {
    fn default() -> Self {
        Self {
            min_score_bps: 7_200,
            min_margin_bps: 700,
            max_candidates: 96,
            rare_feature_max_frequency: 24,
            max_size_ratio: 4,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MatchDecision {
    Accepted,
    Abstained,
}

/// Semantic disposition of one source or target symbol. `New` and `Deleted`
/// require complete aligned-window evidence; lack of a candidate alone remains
/// `Ambiguous`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LineageState {
    Persistent,
    Deleted,
    New,
    Split,
    Merged,
    Ambiguous,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LineageBasis {
    AcceptedMatch,
    SharedSourceMapOrigin,
    CompleteAnchorWindow,
    Unresolved,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LineageCounterpart {
    pub row: u32,
    pub symbol_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SymbolLineage {
    pub row: u32,
    pub symbol_id: String,
    pub state: LineageState,
    pub basis: LineageBasis,
    pub counterparts: Vec<LineageCounterpart>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceTier {
    Exact,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MatchEvidence {
    pub exact_shape: bool,
    pub shape_bps: u32,
    pub context_bps: u32,
    pub roles_bps: u32,
    /// Maximum-weight similarity between bounded, occurrence-rooted syntax
    /// neighborhoods. Absent when either symbol has no resolved uses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence_bps: Option<u32>,
    /// Similarity between sparse identifier-erased syntax-event windows around
    /// resolved uses. These windows use syntax siblings, never physical lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence_window_bps: Option<u32>,
    /// Whether a single preserved external use reciprocally identifies a
    /// top-level function whose body moved behind a much smaller facade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_occurrence_anchor_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_occurrence_source_margin_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_occurrence_target_margin_bps: Option<u32>,
    /// Whether a multi-use occurrence neighborhood was strongly and
    /// reciprocally unique inside an aligned owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence_neighborhood_anchor_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence_neighborhood_source_margin_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence_neighborhood_target_margin_bps: Option<u32>,
    /// Multiset overlap between exact identifier-normalized descendant
    /// subtrees inside the declarations' semantic containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_content_bps: Option<u32>,
    /// Additional constant-Boolean normalization, kept separate from raw
    /// normalized regions because it changes syntax paths and node counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boolean_content_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_boolean_features: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_witness_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_use_witnesses: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_witnesses_incomplete: Option<bool>,
    /// Number of exact normalized descendant-subtree features shared by the
    /// two semantic containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_normalized_features: Option<u32>,
    /// Whether strong normalized-content overlap was uniquely reciprocal
    /// inside an aligned owner or top-level anchor window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_content_anchor_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_content_source_margin_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_content_target_margin_bps: Option<u32>,
    /// Whether the declarations occupy corresponding positions inside a
    /// reciprocally unique normalized semantic container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_container_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_container_source_margin_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_container_target_margin_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_position_bps: Option<u32>,
    pub size_bps: u32,
    pub scope_bps: u32,
    pub shared_rare_features: u32,
    /// Whether the declaration nodes correspond inside a maximal, globally
    /// unique identifier-erased exact syntax region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_region_match: Option<bool>,
    /// Whether an exact normalized declaration was reciprocally unique inside
    /// a strongly aligned enclosing owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_owner_local_match: Option<bool>,
    /// Whether an exact normalized declaration was unique inside the
    /// corresponding ownerless module/global scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_scope_local_match: Option<bool>,
    /// Whether the declaration nodes correspond inside the center subtree of
    /// a globally unique exact structural-unit window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_window_match: Option<bool>,
    /// Odd window width that established `exact_window_match` (3, 5, or 7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_window_units: Option<u8>,
    /// Whether at least two mapped occurrences voted unanimously for this
    /// otherwise unclaimed target symbol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence_consensus_match: Option<bool>,
    /// Whether this top-level symbol was itself selected as a strong
    /// reciprocal owner anchor before its children were matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_owner_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_owner_source_margin_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_owner_target_margin_bps: Option<u32>,
    /// Whether both symbols resolve to the same source-map origin.  `None`
    /// means that source-map evidence was not supplied (the v1 behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_map_origin_match: Option<bool>,
    /// Whether the candidate is inside the target counterpart of a reliably
    /// anchored enclosing source binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored_owner_match: Option<bool>,
    /// Whether the enclosing-owner anchor itself was an exact unique match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored_owner_exact: Option<bool>,
    /// Whether a non-exact enclosing owner passed the stricter reciprocal
    /// structural and positional promotion gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored_owner_strong: Option<bool>,
    /// Binding-position similarity inside that anchored owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_position_bps: Option<u32>,
    /// Whether the candidate falls between the target counterparts of two
    /// uniquely anchored top-level bindings that are adjacent in both
    /// artifacts' shared-anchor order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_window_match: Option<bool>,
    /// Relative declaration-position similarity inside that anchor window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_position_bps: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SymbolMatch {
    pub source_row: u32,
    pub source_symbol_id: String,
    pub target_row: Option<u32>,
    pub target_symbol_id: Option<String>,
    pub decision: MatchDecision,
    pub confidence: ConfidenceTier,
    pub score_bps: u32,
    pub source_margin_bps: u32,
    pub target_margin_bps: u32,
    pub candidate_count: u32,
    pub candidates_truncated: bool,
    pub evidence: Option<MatchEvidence>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateStats {
    pub source_symbols: u64,
    pub target_symbols: u64,
    pub exact_unique_anchors: u64,
    pub source_map_unique_anchors: u64,
    pub candidate_pairs: u64,
    pub expensive_comparisons: u64,
    pub truncated_sources: u64,
    pub accepted: u64,
    pub abstained: u64,
    pub source_without_candidates: u64,
    pub target_without_candidates: u64,
    pub target_with_unaccepted_candidates: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LineageStats {
    pub source_persistent: u64,
    pub source_deleted: u64,
    pub source_split: u64,
    pub source_merged: u64,
    pub source_ambiguous: u64,
    pub target_persistent: u64,
    pub target_new: u64,
    pub target_split: u64,
    pub target_merged: u64,
    pub target_ambiguous: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LineageReport {
    pub format: String,
    pub algorithm: String,
    pub source_digest: String,
    pub target_digest: String,
    /// Whether exact generated JavaScript bytes were used to derive
    /// identifier-normalized exact-region anchors.
    #[serde(default, skip_serializing_if = "is_false")]
    pub normalized_regions: bool,
    /// SHA-256 of the exact raw source map supplied for the source artifact.
    /// Both map digests are either present together or absent together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_map_source_digest: Option<String>,
    /// SHA-256 of the exact raw source map supplied for the target artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_map_target_digest: Option<String>,
    pub config: MatcherConfig,
    pub config_digest: String,
    pub stats: CandidateStats,
    pub lineage_stats: LineageStats,
    pub matches: Vec<SymbolMatch>,
    pub source_lineage: Vec<SymbolLineage>,
    pub target_lineage: Vec<SymbolLineage>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Resource bounds for the optional, redacted candidate diagnostic packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticConfig {
    pub top_k: usize,
    pub max_rows: usize,
}

impl DiagnosticConfig {
    fn validate(self) -> Result<()> {
        if self.top_k == 0
            || self.top_k > MAX_DIAGNOSTIC_TOP_K
            || self.max_rows == 0
            || self.max_rows > MAX_DIAGNOSTIC_ROWS
        {
            bail!(
                "lineage diagnostics require top-k 1..={MAX_DIAGNOSTIC_TOP_K} and max-rows 1..={MAX_DIAGNOSTIC_ROWS}"
            );
        }
        Ok(())
    }
}

/// Deterministic primary and secondary reasons why a source row did not match.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    NoCandidate,
    CandidateSetTruncated,
    ScoreBelowMinimum,
    NeighborhoodEvidenceInsufficient,
    SourceMarginBelowMinimum,
    TargetNotReciprocal,
    TargetMarginBelowMinimum,
    TargetAlreadyAssigned,
}

/// One retained candidate edge. No source names, paths, text, or literals are
/// present; rows and stable IDs bind the edge to the exact analysis pair.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticCandidate {
    pub source_rank: u32,
    pub target_rank: u32,
    pub target_row: u32,
    pub target_symbol_id: String,
    pub score_bps: u32,
    pub evidence: MatchEvidence,
}

/// Candidate detail for one deterministically sampled failed source row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticRow {
    pub source_row: u32,
    pub source_symbol_id: String,
    pub decision: MatchDecision,
    pub primary_rejection: RejectionReason,
    pub rejection_reasons: Vec<RejectionReason>,
    pub candidate_count_before_truncation: u32,
    pub candidate_count: u32,
    pub candidates_truncated: bool,
    pub candidates: Vec<DiagnosticCandidate>,
}

/// Optional bounded research artifact for measuring candidate recall and
/// rejection gates without enlarging the authoritative lineage report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LineageDiagnostics {
    pub format: String,
    pub algorithm: String,
    pub source_digest: String,
    pub target_digest: String,
    pub config_digest: String,
    pub lineage_digest: String,
    pub top_k: u32,
    pub max_rows: u32,
    pub eligible_rows: u64,
    pub sampled_rows: u64,
    pub primary_rejection_counts: BTreeMap<RejectionReason, u64>,
    pub rows: Vec<DiagnosticRow>,
}

impl LineageDiagnostics {
    pub fn write(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        crate::atomic_file::write(path, &[&bytes])
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != "astdiff.lineage-diagnostics.v1" || self.algorithm != LINEAGE_ALGORITHM {
            bail!("unsupported lineage diagnostic format");
        }
        for digest in [
            &self.source_digest,
            &self.target_digest,
            &self.config_digest,
            &self.lineage_digest,
        ] {
            validate_digest(digest)?;
        }
        DiagnosticConfig {
            top_k: self.top_k as usize,
            max_rows: self.max_rows as usize,
        }
        .validate()?;
        if self.sampled_rows != self.rows.len() as u64
            || self.sampled_rows > self.eligible_rows
            || self.sampled_rows > self.max_rows as u64
            || self.primary_rejection_counts.values().sum::<u64>() != self.eligible_rows
        {
            bail!("lineage diagnostic counts disagree");
        }
        let mut prior = None;
        for row in &self.rows {
            if prior.is_some_and(|value| value >= row.source_row) {
                bail!("lineage diagnostic rows are not strictly ordered");
            }
            prior = Some(row.source_row);
            validate_digest(&row.source_symbol_id)?;
            if row.decision == MatchDecision::Accepted
                || row.rejection_reasons.is_empty()
                || row.primary_rejection != row.rejection_reasons[0]
                || row.candidate_count > row.candidate_count_before_truncation
                || row.candidates.len() > self.top_k as usize
                || row.candidates.len() > row.candidate_count as usize
                || row.candidates_truncated
                    != (row.candidate_count_before_truncation > row.candidate_count)
            {
                bail!("lineage diagnostic row is inconsistent");
            }
            if row.candidate_count == 0
                && (!row.candidates.is_empty()
                    || row.primary_rejection != RejectionReason::NoCandidate)
            {
                bail!("candidate-free diagnostic row is inconsistent");
            }
            for (offset, candidate) in row.candidates.iter().enumerate() {
                if candidate.source_rank != offset as u32 + 1
                    || candidate.target_rank == 0
                    || candidate.score_bps > SCORE_SCALE
                {
                    bail!("lineage diagnostic candidate rank or score is invalid");
                }
                validate_digest(&candidate.target_symbol_id)?;
            }
        }
        Ok(())
    }
}

/// Match output when an optional research diagnostic packet is requested.
pub struct LineageMatchOutput {
    pub report: LineageReport,
    pub diagnostics: Option<LineageDiagnostics>,
    /// The same per-artifact documents used while ranking candidates. Callers
    /// can persist them or build bounded review packets without re-extraction.
    pub witnesses: Option<LineageWitnesses>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LineageWitnesses {
    pub source: WitnessDocument,
    pub target: WitnessDocument,
}

impl LineageReport {
    pub fn read(path: &Path) -> Result<Self> {
        if fs::metadata(path)?.len() > MAX_REPORT_BYTES {
            bail!("lineage report exceeds the read limit");
        }
        let report: Self = serde_json::from_slice(&fs::read(path)?)?;
        report.validate()?;
        Ok(report)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        crate::atomic_file::write(path, &[&bytes])
    }

    /// Digest of the exact canonical in-memory report representation used to
    /// bind propagated names and downstream review artifacts.
    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        let digest: [u8; 32] = Sha256::digest(serde_json::to_vec(self)?).into();
        Ok(hex(&digest))
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != LINEAGE_FORMAT || self.algorithm != LINEAGE_ALGORITHM {
            bail!("unsupported lineage report format");
        }
        let config_digest: [u8; 32] = Sha256::digest(serde_json::to_vec(&self.config)?).into();
        if self.config_digest != hex(&config_digest) {
            bail!("lineage configuration digest mismatch");
        }
        validate_digest(&self.source_digest)?;
        validate_digest(&self.target_digest)?;
        validate_digest(&self.config_digest)?;
        match (
            self.source_map_source_digest.as_deref(),
            self.source_map_target_digest.as_deref(),
        ) {
            (None, None) => {}
            (Some(source_map), Some(target_map)) => {
                validate_digest(source_map)?;
                validate_digest(target_map)?;
            }
            _ => bail!("lineage source-map digests must be supplied as a pair"),
        }
        let source_maps_bound = self.source_map_source_digest.is_some();
        if self.config.max_candidates == 0
            || self.config.rare_feature_max_frequency == 0
            || self.config.max_size_ratio == 0
            || self.config.min_score_bps > SCORE_SCALE
            || self.config.min_margin_bps > SCORE_SCALE
        {
            bail!("invalid lineage matcher configuration");
        }
        let mut prior = None;
        let mut accepted_targets = BTreeSet::new();
        for matched in &self.matches {
            if prior.is_some_and(|row| row >= matched.source_row) {
                bail!("lineage source rows are not strictly ordered");
            }
            prior = Some(matched.source_row);
            validate_digest(&matched.source_symbol_id)?;
            if matched.score_bps > SCORE_SCALE
                || matched.source_margin_bps > SCORE_SCALE
                || matched.target_margin_bps > SCORE_SCALE
                || matched.candidate_count as usize > self.config.max_candidates
            {
                bail!("lineage score, margin, or candidate count is invalid");
            }
            match matched.decision {
                MatchDecision::Accepted => {
                    let target = matched
                        .target_row
                        .ok_or_else(|| anyhow::anyhow!("accepted match has no target"))?;
                    let target_id = matched
                        .target_symbol_id
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("accepted match has no target ID"))?;
                    validate_digest(target_id)?;
                    if matched.evidence.is_none() || matched.candidate_count == 0 {
                        bail!("accepted match has no evidence");
                    }
                    let evidence = matched.evidence.as_ref().expect("evidence was checked");
                    validate_match_evidence(evidence, source_maps_bound)?;
                    if !accepted_targets.insert(target) {
                        bail!("accepted lineage matches are not one-to-one");
                    }
                }
                MatchDecision::Abstained => {
                    match (
                        matched.target_row,
                        matched.target_symbol_id.as_deref(),
                        matched.evidence.as_ref(),
                    ) {
                        (None, None, None) if matched.candidate_count == 0 => {}
                        (Some(_), Some(target_id), Some(evidence))
                            if matched.candidate_count > 0 =>
                        {
                            validate_digest(target_id)?;
                            validate_match_evidence(evidence, source_maps_bound)?;
                        }
                        _ => bail!("abstained lineage row has inconsistent candidate data"),
                    }
                }
            }
        }
        if self.stats.source_symbols != self.matches.len() as u64
            || self.stats.accepted
                != self
                    .matches
                    .iter()
                    .filter(|entry| entry.decision == MatchDecision::Accepted)
                    .count() as u64
            || self.stats.abstained
                != self
                    .matches
                    .iter()
                    .filter(|entry| entry.decision == MatchDecision::Abstained)
                    .count() as u64
            || self.stats.source_without_candidates
                != self
                    .matches
                    .iter()
                    .filter(|entry| entry.candidate_count == 0)
                    .count() as u64
            || self.stats.candidate_pairs != self.stats.expensive_comparisons
        {
            bail!("lineage statistics disagree with report rows");
        }
        validate_lineage_tables(self, &accepted_targets)?;
        Ok(())
    }

    /// Bind a lineage report to the exact analysis rows and stable IDs it names.
    pub fn validate_against(&self, source: &Analysis, target: &Analysis) -> Result<()> {
        self.validate()?;
        if self.algorithm != LINEAGE_ALGORITHM {
            bail!("lineage matcher algorithm is stale; regenerate the report");
        }
        if self.source_map_source_digest.is_some() {
            bail!("lineage report is source-map bound; exact source maps are required");
        }
        if self.normalized_regions {
            bail!("lineage report is source-text bound; exact JavaScript bytes are required");
        }
        self.validate_against_inner(
            source,
            target,
            match_analyses(source, target, self.config.clone())?,
        )
    }

    /// Validate and deterministically recompute a source-text-bound report.
    pub fn validate_against_with_sources(
        &self,
        source: &Analysis,
        target: &Analysis,
        source_text: &str,
        target_text: &str,
    ) -> Result<()> {
        self.validate()?;
        if self.source_map_source_digest.is_some() {
            bail!("lineage report is source-map bound; exact source maps are required");
        }
        if !self.normalized_regions {
            bail!("lineage report was not generated with normalized-region evidence");
        }
        if digest_source(source_text) != source.source_digest
            || digest_source(target_text) != target.source_digest
        {
            bail!("lineage report is for different JavaScript bytes");
        }
        let expected = match_analyses_with_sources(
            source,
            target,
            self.config.clone(),
            source_text,
            target_text,
        )?;
        self.validate_against_inner(source, target, expected)
    }

    /// Validate and deterministically recompute a report against exact
    /// JavaScript bytes and the exact raw source maps used to create it.
    ///
    /// A report carrying source-map evidence can never be validated with only
    /// an `Analysis`: the map bytes and generated source are part of its
    /// authority boundary.
    pub fn validate_against_with_source_maps(
        &self,
        source: &Analysis,
        target: &Analysis,
        source_text: &str,
        target_text: &str,
        source_map: &SourceMap,
        target_map: &SourceMap,
    ) -> Result<()> {
        self.validate()?;
        if self.algorithm != LINEAGE_ALGORITHM {
            bail!("lineage matcher algorithm is stale; regenerate the report");
        }
        let source_map_digest = hex(&source_map.digest());
        let target_map_digest = hex(&target_map.digest());
        if self.source_map_source_digest.as_deref() != Some(source_map_digest.as_str())
            || self.source_map_target_digest.as_deref() != Some(target_map_digest.as_str())
        {
            bail!("lineage report is for different source maps");
        }
        if digest_source(source_text) != source.source_digest
            || digest_source(target_text) != target.source_digest
        {
            bail!("lineage report is for different JavaScript bytes");
        }
        let expected = match_analyses_with_source_maps(
            source,
            target,
            self.config.clone(),
            source_text,
            target_text,
            source_map,
            target_map,
        )?;
        self.validate_against_inner(source, target, expected)
    }

    fn validate_against_inner(
        &self,
        source: &Analysis,
        target: &Analysis,
        expected: LineageReport,
    ) -> Result<()> {
        source.validate()?;
        target.validate()?;
        if self.source_digest != hex(&source.source_digest)
            || self.target_digest != hex(&target.source_digest)
            || self.stats.source_symbols != source.symbols.len() as u64
            || self.stats.target_symbols != target.symbols.len() as u64
        {
            bail!("lineage report is for different analysis artifacts");
        }
        for matched in &self.matches {
            let source_symbol = source
                .symbols
                .get(matched.source_row as usize)
                .ok_or_else(|| anyhow::anyhow!("lineage source row is out of bounds"))?;
            if matched.source_symbol_id != source_symbol.id.to_hex() {
                bail!("lineage source row and stable ID disagree");
            }
            if let Some(target_row) = matched.target_row {
                let target_symbol = target
                    .symbols
                    .get(target_row as usize)
                    .ok_or_else(|| anyhow::anyhow!("lineage target row is out of bounds"))?;
                if matched.target_symbol_id.as_deref() != Some(target_symbol.id.to_hex().as_str()) {
                    bail!("lineage target row and stable ID disagree");
                }
            }
        }
        for (relation, symbol) in self.source_lineage.iter().zip(&source.symbols) {
            if relation.symbol_id != symbol.id.to_hex() {
                bail!("source lineage row and stable ID disagree");
            }
        }
        for (relation, symbol) in self.target_lineage.iter().zip(&target.symbols) {
            if relation.symbol_id != symbol.id.to_hex() {
                bail!("target lineage row and stable ID disagree");
            }
        }
        if *self != expected {
            bail!("lineage decisions or evidence do not match deterministic recomputation");
        }
        Ok(())
    }
}

fn validate_match_evidence(evidence: &MatchEvidence, source_maps_bound: bool) -> Result<()> {
    if [
        evidence.shape_bps,
        evidence.context_bps,
        evidence.roles_bps,
        evidence.size_bps,
        evidence.scope_bps,
    ]
    .into_iter()
    .any(|value| value > SCORE_SCALE)
    {
        bail!("lineage evidence component is out of range");
    }
    if evidence.source_map_origin_match.is_some() && !source_maps_bound {
        bail!("lineage source-map evidence is not bound to raw maps");
    }
    match (evidence.exact_window_match, evidence.exact_window_units) {
        (None, None) | (Some(true), Some(3 | 5 | 7)) => {}
        _ => bail!("lineage exact-window evidence is inconsistent"),
    }
    if !matches!(
        (
            evidence.promoted_owner_match,
            evidence.promoted_owner_source_margin_bps,
            evidence.promoted_owner_target_margin_bps,
        ),
        (None, None, None) | (Some(true), Some(_), Some(_))
    ) || evidence
        .promoted_owner_source_margin_bps
        .is_some_and(|value| value > SCORE_SCALE)
        || evidence
            .promoted_owner_target_margin_bps
            .is_some_and(|value| value > SCORE_SCALE)
    {
        bail!("lineage promoted-owner evidence is inconsistent");
    }
    if !matches!(
        (
            evidence.occurrence_neighborhood_anchor_match,
            evidence.occurrence_neighborhood_source_margin_bps,
            evidence.occurrence_neighborhood_target_margin_bps,
        ),
        (None, None, None) | (Some(true), Some(_), Some(_))
    ) || evidence
        .occurrence_neighborhood_source_margin_bps
        .is_some_and(|value| value > SCORE_SCALE)
        || evidence
            .occurrence_neighborhood_target_margin_bps
            .is_some_and(|value| value > SCORE_SCALE)
    {
        bail!("lineage occurrence-neighborhood authority is inconsistent");
    }
    if !matches!(
        (
            evidence.interface_occurrence_anchor_match,
            evidence.interface_occurrence_source_margin_bps,
            evidence.interface_occurrence_target_margin_bps,
        ),
        (None, None, None) | (Some(true), Some(_), Some(_))
    ) || evidence
        .interface_occurrence_source_margin_bps
        .is_some_and(|value| value > SCORE_SCALE)
        || evidence
            .interface_occurrence_target_margin_bps
            .is_some_and(|value| value > SCORE_SCALE)
    {
        bail!("lineage interface-occurrence authority is inconsistent");
    }
    if evidence
        .occurrence_bps
        .is_some_and(|value| value > SCORE_SCALE)
        || evidence
            .occurrence_window_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence
            .normalized_content_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence.normalized_content_bps.is_some()
            != evidence.shared_normalized_features.is_some()
        || evidence
            .boolean_content_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence.boolean_content_bps.is_some() != evidence.shared_boolean_features.is_some()
        || evidence
            .shared_boolean_features
            .is_some_and(|value| value as usize > MAX_NORMALIZED_CONTENT_FEATURES)
        || evidence
            .use_witness_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence.use_witness_bps.is_some() != evidence.shared_use_witnesses.is_some()
        || evidence.use_witness_bps.is_some() != evidence.use_witnesses_incomplete.is_some()
        || evidence
            .normalized_content_source_margin_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence
            .normalized_content_target_margin_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || !matches!(
            (
                evidence.normalized_content_anchor_match,
                evidence.normalized_content_source_margin_bps,
                evidence.normalized_content_target_margin_bps,
            ),
            (None, None, None) | (Some(true), Some(_), Some(_))
        )
        || evidence
            .normalized_container_source_margin_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence
            .normalized_container_target_margin_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence
            .container_position_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || !matches!(
            (
                evidence.normalized_container_match,
                evidence.normalized_container_source_margin_bps,
                evidence.normalized_container_target_margin_bps,
                evidence.container_position_bps,
            ),
            (None, None, None, None) | (Some(true), Some(_), Some(_), Some(_))
        )
        || evidence
            .binding_position_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence.anchored_owner_match.is_some() != evidence.binding_position_bps.is_some()
        || evidence.anchored_owner_match.is_some() != evidence.anchored_owner_exact.is_some()
        || evidence.anchored_owner_match.is_some() != evidence.anchored_owner_strong.is_some()
        || evidence
            .anchor_position_bps
            .is_some_and(|value| value > SCORE_SCALE)
        || evidence.anchor_window_match.is_some() != evidence.anchor_position_bps.is_some()
    {
        bail!("lineage neighborhood evidence is inconsistent");
    }
    Ok(())
}

fn validate_lineage_tables(report: &LineageReport, accepted_targets: &BTreeSet<u32>) -> Result<()> {
    if report.source_lineage.len() as u64 != report.stats.source_symbols
        || report.target_lineage.len() as u64 != report.stats.target_symbols
    {
        bail!("lineage relation tables have the wrong lengths");
    }
    for (source_side, relations, opposite_len) in [
        (
            true,
            report.source_lineage.as_slice(),
            report.target_lineage.len(),
        ),
        (
            false,
            report.target_lineage.as_slice(),
            report.source_lineage.len(),
        ),
    ] {
        for (row, relation) in relations.iter().enumerate() {
            if relation.row != row as u32 {
                bail!("lineage relation rows are not complete and ordered");
            }
            validate_digest(&relation.symbol_id)?;
            if source_side && relation.state == LineageState::New
                || !source_side && relation.state == LineageState::Deleted
            {
                bail!("lineage relation state is invalid for its artifact side");
            }
            let mut prior = None;
            for counterpart in &relation.counterparts {
                if counterpart.row as usize >= opposite_len
                    || prior.is_some_and(|value| value >= counterpart.row)
                {
                    bail!("lineage counterparts are invalid or not ordered");
                }
                prior = Some(counterpart.row);
                validate_digest(&counterpart.symbol_id)?;
            }
            let expected = match (source_side, relation.state) {
                (_, LineageState::Persistent) => (LineageBasis::AcceptedMatch, 1, Some(1)),
                (true, LineageState::Deleted) | (false, LineageState::New) => {
                    (LineageBasis::CompleteAnchorWindow, 0, Some(0))
                }
                (true, LineageState::Split) | (false, LineageState::Merged) => {
                    (LineageBasis::SharedSourceMapOrigin, 2, None)
                }
                (true, LineageState::Merged) | (false, LineageState::Split) => {
                    (LineageBasis::SharedSourceMapOrigin, 1, Some(1))
                }
                (_, LineageState::Ambiguous) => (LineageBasis::Unresolved, 0, Some(0)),
                _ => bail!("lineage relation state is invalid for its artifact side"),
            };
            if relation.basis != expected.0
                || relation.counterparts.len() < expected.1
                || expected
                    .2
                    .is_some_and(|length| relation.counterparts.len() != length)
            {
                bail!("lineage relation basis or cardinality is inconsistent");
            }
        }
    }

    for relation in &report.source_lineage {
        for counterpart in &relation.counterparts {
            let reverse = &report.target_lineage[counterpart.row as usize];
            if reverse.state != relation.state
                || reverse.symbol_id != counterpart.symbol_id
                || !reverse
                    .counterparts
                    .iter()
                    .any(|entry| entry.row == relation.row && entry.symbol_id == relation.symbol_id)
            {
                bail!("source and target lineage relations are not symmetric");
            }
        }
    }
    let persistent_sources = report
        .source_lineage
        .iter()
        .filter(|entry| entry.state == LineageState::Persistent)
        .count() as u64;
    let persistent_targets = report
        .target_lineage
        .iter()
        .filter(|entry| entry.state == LineageState::Persistent)
        .count() as u64;
    if persistent_sources != report.stats.accepted
        || persistent_targets != report.stats.accepted
        || accepted_targets.len() as u64 != report.stats.accepted
        || report.lineage_stats != lineage_stats(&report.source_lineage, &report.target_lineage)
    {
        bail!("lineage relation statistics disagree with relation rows");
    }
    for matched in report
        .matches
        .iter()
        .filter(|entry| entry.decision == MatchDecision::Accepted)
    {
        let source_relation = &report.source_lineage[matched.source_row as usize];
        let target_row = matched.target_row.expect("accepted target was validated");
        if source_relation.state != LineageState::Persistent
            || source_relation.counterparts[0].row != target_row
            || report.target_lineage[target_row as usize].state != LineageState::Persistent
        {
            bail!("accepted match disagrees with persistent lineage relations");
        }
    }
    Ok(())
}

fn lineage_stats(source: &[SymbolLineage], target: &[SymbolLineage]) -> LineageStats {
    let count =
        |rows: &[SymbolLineage], state| rows.iter().filter(|row| row.state == state).count() as u64;
    LineageStats {
        source_persistent: count(source, LineageState::Persistent),
        source_deleted: count(source, LineageState::Deleted),
        source_split: count(source, LineageState::Split),
        source_merged: count(source, LineageState::Merged),
        source_ambiguous: count(source, LineageState::Ambiguous),
        target_persistent: count(target, LineageState::Persistent),
        target_new: count(target, LineageState::New),
        target_split: count(target, LineageState::Split),
        target_merged: count(target, LineageState::Merged),
        target_ambiguous: count(target, LineageState::Ambiguous),
    }
}

#[derive(Clone)]
struct ContextFingerprint {
    symbol_row: u32,
    symbol_kind: AnalysisSymbolKind,
    import_identity: Option<[u8; 32]>,
    kind_class: u8,
    scope_kind: u8,
    scope_depth: u32,
    shape_digest: [u8; 32],
    shape_simhash: u64,
    context_simhash: u64,
    subtree_size: u32,
    roles: [u32; 6],
    rare_features: Vec<u64>,
    normalized_content_features: Option<Arc<[[u8; 32]]>>,
    boolean_content_features: Option<Arc<[[u8; 32]]>>,
    normalized_container_digest: Option<[u8; 32]>,
    semantic_container: u32,
    semantic_container_kind: u64,
    semantic_container_kind_count: u32,
    source_map_origin: Option<[u8; 32]>,
    owner_symbol: Option<u32>,
    owner_ordinal: u32,
    binding_path: Vec<u32>,
    top_level_ordinal: Option<u32>,
}

/// Identifier-erased structural evidence gathered at every use of one symbol.
///
/// Occurrence boundaries are retained rather than collapsing every feature
/// into one bag. An unchanged use can therefore vote coherently for a symbol
/// even when another use moves or is rewritten.
#[derive(Clone, Debug)]
struct OccurrenceFingerprint {
    role: u8,
    immediate_parent: u64,
    immediate_ordinal: u32,
    path_features: Vec<u64>,
    neighborhood_features: Vec<u64>,
    normalized_local_features: Vec<u64>,
    normalized_window_features: Vec<u64>,
}

#[derive(Clone, Debug)]
struct SymbolOccurrenceFingerprint {
    // Distinct local signatures from every use, including uses omitted by the
    // bounded assignment sample. Interface uniqueness cannot ignore competitors.
    interface_signatures: Vec<Vec<u64>>,
    occurrences: Vec<OccurrenceFingerprint>,
    occurrence_count: u32,
}

#[derive(Default)]
struct ContextIndex {
    contexts: Vec<ContextFingerprint>,
    exact: HashMap<(u8, [u8; 32]), Vec<u32>>,
    source_map_origins: HashMap<[u8; 32], Vec<u32>>,
    rare: HashMap<u64, Vec<u32>>,
    lsh: HashMap<(u8, u8, u16), Vec<u32>>,
    coarse: HashMap<(u8, u8, u8), Vec<u32>>,
    owner: HashMap<(u8, u32), Vec<u32>>,
    top_level: HashMap<(u8, u8), Vec<u32>>,
}

#[derive(Debug, Clone, Copy)]
struct AnchorWindow {
    source_left: u32,
    source_right: u32,
    target_left: u32,
    target_right: u32,
}

#[derive(Debug, Clone, Copy)]
struct OwnerAnchor {
    target: u32,
    exact: bool,
    strong: bool,
    source_margin_bps: u32,
    target_margin_bps: u32,
}

#[derive(Debug, Clone, Copy)]
struct ContainerAnchor {
    target: u32,
    source_margin_bps: u32,
    target_margin_bps: u32,
}

#[derive(Debug, Clone, Copy)]
struct InterfaceAnchor {
    target: u32,
    source_margin_bps: u32,
    target_margin_bps: u32,
}

#[derive(Clone)]
struct CandidateScore {
    source: u32,
    target: u32,
    score: u32,
    exact_unique: bool,
    source_map_unique: bool,
    evidence: MatchEvidence,
}

#[derive(Clone, Copy, Default)]
struct ExactPairEvidence {
    unique: bool,
    region: bool,
    owner_local: bool,
    scope_local: bool,
    window: bool,
    window_units: Option<u8>,
    occurrence_consensus: bool,
    source_map: bool,
}

struct ExactRegionAnchors {
    targets: Vec<Option<u32>>,
    declaration_targets: Vec<Option<u32>>,
    region_targets: Vec<Option<u32>>,
    window_targets: Vec<Option<u32>>,
    window_units: Vec<Option<u8>>,
    occurrence_targets: Vec<Option<u32>>,
}

/// Match lexical symbols between two independently analyzed artifacts.
pub fn match_analyses(
    source: &Analysis,
    target: &Analysis,
    config: MatcherConfig,
) -> Result<LineageReport> {
    Ok(match_analyses_internal(source, target, config, None, None, None, None, None, None)?.report)
}

/// Match symbols with exact identifier-normalized region evidence derived
/// from the supplied generated JavaScript bytes.
pub fn match_analyses_with_sources(
    source: &Analysis,
    target: &Analysis,
    config: MatcherConfig,
    source_text: &str,
    target_text: &str,
) -> Result<LineageReport> {
    Ok(match_analyses_internal(
        source,
        target,
        config,
        None,
        None,
        None,
        None,
        Some((source_text, target_text)),
        None,
    )?
    .report)
}

/// Match source-text-bound symbols and produce bounded diagnostics.
pub fn match_analyses_with_sources_and_diagnostics(
    source: &Analysis,
    target: &Analysis,
    config: MatcherConfig,
    source_text: &str,
    target_text: &str,
    diagnostics: DiagnosticConfig,
) -> Result<LineageMatchOutput> {
    match_analyses_internal(
        source,
        target,
        config,
        None,
        None,
        None,
        None,
        Some((source_text, target_text)),
        Some(diagnostics),
    )
}

/// Match symbols and also produce a bounded redacted candidate diagnostic.
pub fn match_analyses_with_diagnostics(
    source: &Analysis,
    target: &Analysis,
    config: MatcherConfig,
    diagnostics: DiagnosticConfig,
) -> Result<LineageMatchOutput> {
    match_analyses_internal(
        source,
        target,
        config,
        None,
        None,
        None,
        None,
        None,
        Some(diagnostics),
    )
}

/// Match symbols while consuming explicitly supplied source maps.  Map files
/// are never discovered from JavaScript paths; callers must provide both raw
/// maps and both exact generated-source strings.
pub fn match_analyses_with_source_maps(
    source: &Analysis,
    target: &Analysis,
    config: MatcherConfig,
    source_text: &str,
    target_text: &str,
    source_map: &SourceMap,
    target_map: &SourceMap,
) -> Result<LineageReport> {
    Ok(match_analyses_with_source_maps_internal(
        source,
        target,
        config,
        source_text,
        target_text,
        source_map,
        target_map,
        None,
    )?
    .report)
}

/// Match source-map-bound symbols and produce a bounded redacted candidate
/// diagnostic bound to the same exact analyses, maps, and configuration.
#[allow(clippy::too_many_arguments)]
pub fn match_analyses_with_source_maps_and_diagnostics(
    source: &Analysis,
    target: &Analysis,
    config: MatcherConfig,
    source_text: &str,
    target_text: &str,
    source_map: &SourceMap,
    target_map: &SourceMap,
    diagnostics: DiagnosticConfig,
) -> Result<LineageMatchOutput> {
    match_analyses_with_source_maps_internal(
        source,
        target,
        config,
        source_text,
        target_text,
        source_map,
        target_map,
        Some(diagnostics),
    )
}

#[allow(clippy::too_many_arguments)]
fn match_analyses_with_source_maps_internal(
    source: &Analysis,
    target: &Analysis,
    config: MatcherConfig,
    source_text: &str,
    target_text: &str,
    source_map: &SourceMap,
    target_map: &SourceMap,
    diagnostics: Option<DiagnosticConfig>,
) -> Result<LineageMatchOutput> {
    source.validate()?;
    target.validate()?;
    if digest_source(source_text) != source.source_digest
        || digest_source(target_text) != target.source_digest
    {
        bail!("source-map lineage requires exact JavaScript bytes");
    }
    let source_origins = source_map_origins(source, source_text, source_map)?;
    let target_origins = source_map_origins(target, target_text, target_map)?;
    match_analyses_internal(
        source,
        target,
        config,
        Some(&source_origins),
        Some(&target_origins),
        Some(hex(&source_map.digest())),
        Some(hex(&target_map.digest())),
        Some((source_text, target_text)),
        diagnostics,
    )
}

#[allow(clippy::too_many_arguments)]
fn match_analyses_internal(
    source: &Analysis,
    target: &Analysis,
    config: MatcherConfig,
    source_origins: Option<&[Option<[u8; 32]>]>,
    target_origins: Option<&[Option<[u8; 32]>]>,
    source_map_source_digest: Option<String>,
    source_map_target_digest: Option<String>,
    source_texts: Option<(&str, &str)>,
    diagnostic_config: Option<DiagnosticConfig>,
) -> Result<LineageMatchOutput> {
    source.validate()?;
    target.validate()?;
    if source.language != target.language || source.frontend != target.frontend {
        bail!("analysis language/front-end profiles are incompatible");
    }
    if config.max_candidates == 0
        || config.rare_feature_max_frequency == 0
        || config.max_size_ratio == 0
        || config.min_score_bps > SCORE_SCALE
        || config.min_margin_bps > SCORE_SCALE
    {
        bail!("invalid matcher configuration");
    }
    if let Some(diagnostics) = diagnostic_config {
        diagnostics.validate()?;
    }
    if let Some((source_text, target_text)) = source_texts {
        if digest_source(source_text) != source.source_digest
            || digest_source(target_text) != target.source_digest
        {
            bail!("normalized-region lineage requires exact JavaScript bytes");
        }
    }

    let posting_cap = config.max_candidates.saturating_mul(8).max(64);
    let witnesses = source_texts
        .map(|(old, new)| -> Result<LineageWitnesses> {
            Ok(LineageWitnesses {
                source: WitnessDocument::extract(source, old, WitnessLimits::default())?,
                target: WitnessDocument::extract(target, new, WitnessLimits::default())?,
            })
        })
        .transpose()?;
    if source_origins.is_some_and(|origins| origins.len() != source.symbols.len())
        || target_origins.is_some_and(|origins| origins.len() != target.symbols.len())
        || source_origins.is_some() != target_origins.is_some()
        || source_map_source_digest.is_some() != source_map_target_digest.is_some()
    {
        bail!("source-map lineage inputs are incomplete");
    }
    let (source_index, source_occurrences, source_normalized) = {
        let fingerprints =
            SyntaxFingerprints::build(source, source_texts.map(|(source_text, _)| source_text))?;
        let index = ContextIndex::build_with_fingerprints(
            source,
            config.rare_feature_max_frequency,
            posting_cap,
            source_origins,
            &fingerprints,
        )?;
        let occurrences = symbol_occurrence_fingerprints_cached(source, &fingerprints)?;
        // Only normalized columns are needed by the cross-artifact region pass.
        // Release structural columns before preparing the other artifact.
        (index, occurrences, fingerprints.normalized)
    };
    let (target_index, target_occurrences, target_normalized) = {
        let fingerprints =
            SyntaxFingerprints::build(target, source_texts.map(|(_, target_text)| target_text))?;
        let index = ContextIndex::build_with_fingerprints(
            target,
            config.rare_feature_max_frequency,
            posting_cap,
            target_origins,
            &fingerprints,
        )?;
        let occurrences = symbol_occurrence_fingerprints_cached(target, &fingerprints)?;
        (index, occurrences, fingerprints.normalized)
    };
    let structural_anchor_targets = source_index
        .contexts
        .iter()
        .map(|context| {
            let key = (context.kind_class, context.shape_digest);
            let source_rows = source_index.exact.get(&key)?;
            let target_rows = target_index.exact.get(&key)?;
            let target_row = *target_rows.first()?;
            (source_rows.len() == 1
                && target_rows.len() == 1
                && compatible(
                    context,
                    &target_index.contexts[target_row as usize],
                    config.max_size_ratio,
                ))
            .then_some(target_row)
        })
        .collect::<Vec<_>>();
    let exact_region_anchors = source_texts.map_or_else(
        || {
            Ok(ExactRegionAnchors {
                targets: vec![None; source.symbols.len()],
                declaration_targets: vec![None; source.symbols.len()],
                region_targets: vec![None; source.symbols.len()],
                window_targets: vec![None; source.symbols.len()],
                window_units: vec![None; source.symbols.len()],
                occurrence_targets: vec![None; source.symbols.len()],
            })
        },
        |_| {
            exact_region_symbol_anchors_cached(
                source,
                target,
                source_normalized.as_ref().expect("source bytes provided"),
                target_normalized.as_ref().expect("target bytes provided"),
            )
        },
    )?;
    // The indexes own their compact sketches; full node columns are no longer
    // needed during candidate scoring and should not grow its memory footprint.
    drop(source_normalized);
    drop(target_normalized);
    let exact_region_targets = &exact_region_anchors.targets;
    let mut region_claimed_targets = HashSet::new();
    region_claimed_targets.extend(exact_region_targets.iter().flatten().copied());
    let source_map_anchor_targets = unique_source_map_anchor_targets(&source_index, &target_index);
    let exact_owner_anchor_targets = structural_anchor_targets
        .iter()
        .zip(&exact_region_anchors.declaration_targets)
        .zip(&source_map_anchor_targets)
        .map(|((structural, region), source_map)| source_map.or(*region).or(*structural))
        .collect::<Vec<_>>();
    let mut source_map_anchor_sources = vec![None; target_index.contexts.len()];
    for (source_row, target_row) in source_map_anchor_targets.iter().enumerate() {
        if let Some(target_row) = target_row {
            source_map_anchor_sources[*target_row as usize] = Some(source_row as u32);
        }
    }
    let complete_anchor_windows =
        bidirectional_anchor_windows(&source_index, &target_index, &structural_anchor_targets);
    let anchor_windows = prefer_anchor_windows(
        &complete_anchor_windows,
        &monotonic_anchor_windows(&source_index, &target_index, &structural_anchor_targets),
    );
    let mut structural_anchor_sources = vec![None; target_index.contexts.len()];
    for (source_row, target_row) in structural_anchor_targets.iter().enumerate() {
        if let Some(target_row) = target_row {
            structural_anchor_sources[*target_row as usize] = Some(source_row as u32);
        }
    }
    let complete_target_anchor_windows =
        bidirectional_anchor_windows(&target_index, &source_index, &structural_anchor_sources);
    let owner_anchor_targets = promote_top_level_anchors(
        &source_index,
        &target_index,
        &exact_owner_anchor_targets,
        &anchor_windows,
        &config,
    );
    let owner_anchor_targets = promote_occurrence_top_level_anchors(
        &source_index,
        &target_index,
        &source_occurrences,
        &target_occurrences,
        &owner_anchor_targets,
        &anchor_windows,
        &config,
    );
    let mut declaration_claimed_targets = region_claimed_targets.clone();
    declaration_claimed_targets.extend(source_map_anchor_targets.iter().flatten().copied());
    let exact_owner_local_targets = exact_owner_local_targets(
        &source_index,
        &target_index,
        &owner_anchor_targets,
        exact_region_targets,
        &source_map_anchor_targets,
        &declaration_claimed_targets,
    );
    declaration_claimed_targets.extend(exact_owner_local_targets.iter().flatten().copied());
    let exact_scope_local_targets = exact_scope_local_targets(
        &source_index,
        &target_index,
        exact_region_targets,
        &source_map_anchor_targets,
        &declaration_claimed_targets,
    );
    region_claimed_targets.extend(exact_owner_local_targets.iter().flatten().copied());
    region_claimed_targets.extend(exact_scope_local_targets.iter().flatten().copied());
    let mut stats = CandidateStats {
        source_symbols: source.symbols.len() as u64,
        target_symbols: target.symbols.len() as u64,
        ..CandidateStats::default()
    };
    let mut scored_by_source = vec![Vec::<CandidateScore>::new(); source.symbols.len()];
    let mut truncated = vec![false; source.symbols.len()];
    let mut candidate_counts_before_truncation = vec![0u32; source.symbols.len()];

    for source_context in &source_index.contexts {
        let promoted_owner_target = source_context
            .top_level_ordinal
            .and_then(|_| owner_anchor_targets[source_context.symbol_row as usize])
            .filter(|anchor| !anchor.exact && anchor.strong);
        let anchored_target_owner = source_context
            .owner_symbol
            .and_then(|owner| owner_anchor_targets[owner as usize]);
        // An exact owner remains authoritative. A strong non-exact owner may
        // be crossed only by direct normalized evidence with substantial role
        // agreement, which permits extraction without reopening clone swaps.
        let normalized_target_row = exact_region_targets[source_context.symbol_row as usize]
            .filter(|target_row| {
                normalized_target_allowed(
                    source_context,
                    &target_index.contexts[*target_row as usize],
                    anchored_target_owner,
                )
            });
        let owner_local_target_row = exact_owner_local_targets[source_context.symbol_row as usize]
            .filter(|_| normalized_target_row.is_none());
        let scope_local_target_row = exact_scope_local_targets[source_context.symbol_row as usize]
            .filter(|_| normalized_target_row.is_none() && owner_local_target_row.is_none());
        let structural_target_row = normalized_target_row
            .or(owner_local_target_row)
            .or(scope_local_target_row)
            .or_else(|| {
                structural_anchor_targets[source_context.symbol_row as usize].filter(|target_row| {
                    !region_claimed_targets.contains(target_row)
                        && anchored_target_owner.is_none_or(|owner| {
                            target_index.contexts[*target_row as usize].owner_symbol
                                == Some(owner.target)
                        })
                })
            });
        let source_map_target_row = source_map_anchor_targets[source_context.symbol_row as usize];
        let exact_target_row = source_map_target_row.or(structural_target_row);
        let exact_unique = exact_target_row.is_some();
        let anchor_window = anchor_windows[source_context.symbol_row as usize];
        let mut candidate_votes = HashMap::<u32, u16>::new();
        if let Some(target_row) = exact_target_row {
            candidate_votes.insert(target_row, u16::MAX);
        }
        if candidate_votes.is_empty() {
            for feature in &source_context.rare_features {
                if let Some(rows) = target_index.rare.get(feature) {
                    for row in rows {
                        let votes = candidate_votes.entry(*row).or_default();
                        *votes = votes.saturating_add(1);
                    }
                }
            }
            for (signal, simhash) in [
                (0u8, source_context.shape_simhash),
                (1u8, source_context.context_simhash),
            ] {
                for band in 0..LSH_BANDS {
                    let value = simhash_band(simhash, band);
                    let band_key = signal * LSH_BANDS as u8 + band as u8;
                    if let Some(rows) =
                        target_index
                            .lsh
                            .get(&(source_context.kind_class, band_key, value))
                    {
                        for row in rows {
                            candidate_votes.entry(*row).or_insert(0);
                        }
                    }
                }
            }
        }
        if candidate_votes.is_empty() {
            for bucket in neighboring_size_buckets(source_context.subtree_size) {
                if let Some(rows) = target_index.coarse.get(&(
                    source_context.kind_class,
                    source_context.scope_kind,
                    bucket,
                )) {
                    for row in bounded_nearby_rows(
                        rows,
                        &target_index.contexts,
                        source_context.subtree_size,
                        config.max_candidates.saturating_mul(2),
                    ) {
                        candidate_votes.entry(*row).or_insert(0);
                    }
                }
            }
        }
        // Source-map origins are a high-priority posting, not a hard gate:
        // generated builds can move original coordinates between versions.
        // Structural candidates remain eligible when no origin posting
        // matches, while equal origins are scored first and retained as
        // deterministic evidence.
        if let Some(origin) = source_context.source_map_origin {
            if let Some(rows) = target_index.source_map_origins.get(&origin) {
                for row in rows {
                    candidate_votes.insert(*row, u16::MAX);
                }
            }
        }
        if let Some(target_owner) = anchored_target_owner.filter(|_| !exact_unique) {
            if let Some(rows) = target_index
                .owner
                .get(&(source_context.kind_class, target_owner.target))
            {
                for row in rows {
                    candidate_votes
                        .entry(*row)
                        .and_modify(|votes| *votes = (*votes).max(u16::MAX - 1))
                        .or_insert(u16::MAX - 1);
                }
            }
        }
        if let Some(window) = anchor_window.filter(|_| !exact_unique) {
            if let Some(rows) = target_index
                .top_level
                .get(&(source_context.kind_class, source_context.scope_kind))
            {
                for row in rows {
                    let target_ordinal = target_index.contexts[*row as usize]
                        .top_level_ordinal
                        .expect("top-level posting has an ordinal");
                    if target_ordinal > window.target_left && target_ordinal < window.target_right {
                        candidate_votes
                            .entry(*row)
                            .and_modify(|votes| *votes = (*votes).max(u16::MAX - 2))
                            .or_insert(u16::MAX - 2);
                    }
                }
            }
        }
        if let Some(anchor) = promoted_owner_target {
            candidate_votes
                .entry(anchor.target)
                .and_modify(|votes| *votes = (*votes).max(u16::MAX - 1))
                .or_insert(u16::MAX - 1);
        }
        let mut candidates = candidate_votes.into_iter().collect::<Vec<_>>();
        candidates.retain(|(row, _)| {
            let candidate = &target_index.contexts[*row as usize];
            if !same_import_interface(source_context, candidate) {
                return false;
            }
            source_map_target_row == Some(*row)
                || compatible(source_context, candidate, config.max_size_ratio)
                || anchored_target_owner.is_some_and(|owner| {
                    owner.strong
                        && candidate.owner_symbol == Some(owner.target)
                        && (exact_target_row == Some(*row)
                            || compatible_across_owner_levels(
                                source_context,
                                candidate,
                                config.max_size_ratio,
                            ))
                })
                || (cross_size_interface_candidate(
                    source_context,
                    candidate,
                    &source_occurrences[source_context.symbol_row as usize],
                    &target_occurrences[*row as usize],
                    &config,
                ) && complete_anchor_windows[source_context.symbol_row as usize].is_some_and(
                    |window| {
                        candidate.top_level_ordinal.is_some_and(|ordinal| {
                            ordinal > window.target_left && ordinal < window.target_right
                        })
                    },
                ))
        });
        candidates.sort_by_key(|(row, votes)| {
            let candidate = &target_index.contexts[*row as usize];
            (
                std::cmp::Reverse(*votes),
                (source_context.subtree_size as i64 - candidate.subtree_size as i64).unsigned_abs(),
                source_context.shape_simhash ^ candidate.shape_simhash,
                *row,
            )
        });
        candidate_counts_before_truncation[source_context.symbol_row as usize] =
            u32::try_from(candidates.len())?;
        if candidates.len() > config.max_candidates {
            candidates.truncate(config.max_candidates);
            truncated[source_context.symbol_row as usize] = true;
            stats.truncated_sources += 1;
        }
        stats.candidate_pairs += candidates.len() as u64;
        for (target_row, _) in candidates {
            let candidate = &target_index.contexts[target_row as usize];
            let exact = ExactPairEvidence {
                unique: structural_target_row == Some(target_row)
                    && source_map_target_row.is_none_or(|row| row == target_row),
                region: exact_region_anchors.region_targets[source_context.symbol_row as usize]
                    == Some(target_row)
                    && normalized_target_row == Some(target_row),
                owner_local: owner_local_target_row == Some(target_row),
                scope_local: scope_local_target_row == Some(target_row),
                window: exact_region_anchors.window_targets[source_context.symbol_row as usize]
                    == Some(target_row)
                    && normalized_target_row == Some(target_row),
                window_units: exact_region_anchors.window_units[source_context.symbol_row as usize]
                    .filter(|_| {
                        exact_region_anchors.window_targets[source_context.symbol_row as usize]
                            == Some(target_row)
                            && normalized_target_row == Some(target_row)
                    }),
                occurrence_consensus: exact_region_anchors.occurrence_targets
                    [source_context.symbol_row as usize]
                    == Some(target_row)
                    && normalized_target_row == Some(target_row),
                source_map: source_map_target_row == Some(target_row),
            };
            let (occurrence_bps, occurrence_window_bps) = if exact.unique || exact.source_map {
                (None, None)
            } else {
                match (
                    source_occurrences[source_context.symbol_row as usize].occurrence_count,
                    target_occurrences[target_row as usize].occurrence_count,
                ) {
                    (0, _) | (_, 0) => (None, None),
                    _ => {
                        let (occurrence, window) = occurrence_similarities(
                            &source_occurrences[source_context.symbol_row as usize],
                            &target_occurrences[target_row as usize],
                        );
                        (Some(occurrence), window)
                    }
                }
            };
            let mut scored = score_pair(
                source_context,
                candidate,
                exact,
                occurrence_bps,
                anchored_target_owner,
                anchor_window,
            );
            scored.evidence.occurrence_window_bps = occurrence_window_bps;
            if let Some(similarity) = witnesses.as_ref().and_then(|pair| {
                pair.source.compare_symbols(
                    source_context.symbol_row as usize,
                    &pair.target,
                    target_row as usize,
                )
            }) {
                if let Some(similarity_bps) = similarity.full.dice_bps {
                    scored.evidence.use_witness_bps = Some(u32::from(similarity_bps));
                    scored.evidence.shared_use_witnesses =
                        Some(similarity.full.shared_multiplicity);
                    scored.evidence.use_witnesses_incomplete = Some(similarity.uncertain);
                    // Shared contexts rank fuzzy alternatives only. Missing or
                    // truncated observations cannot become negative evidence,
                    // and no use witness creates an exact-identity anchor.
                    if !exact.unique && !exact.source_map && !similarity.uncertain {
                        scored.score = (scored.score
                            + u32::from(similarity_bps) * 120 / SCORE_SCALE)
                            .min(SCORE_SCALE);
                    }
                }
            }
            if let Some(anchor) = promoted_owner_target.filter(|anchor| anchor.target == target_row)
            {
                scored.evidence.promoted_owner_match = Some(true);
                scored.evidence.promoted_owner_source_margin_bps = Some(anchor.source_margin_bps);
                scored.evidence.promoted_owner_target_margin_bps = Some(anchor.target_margin_bps);
            }
            stats.expensive_comparisons += 1;
            scored_by_source[source_context.symbol_row as usize].push(scored);
        }
        scored_by_source[source_context.symbol_row as usize].sort_by_key(|candidate| {
            (
                std::cmp::Reverse(candidate.source_map_unique),
                std::cmp::Reverse(candidate.exact_unique),
                std::cmp::Reverse(candidate.evidence.promoted_owner_match == Some(true)),
                std::cmp::Reverse(candidate.score),
                candidate.target,
            )
        });
    }

    let container_anchors =
        normalized_container_anchors(&source_index, &target_index, &scored_by_source);
    apply_normalized_container_anchors(
        &source_index,
        &target_index,
        &container_anchors,
        &mut scored_by_source,
    );
    let interface_anchors = interface_occurrence_anchors(
        &source_index,
        &target_index,
        &scored_by_source,
        &source_occurrences,
        &target_occurrences,
        &truncated,
        &config,
    );
    apply_interface_occurrence_anchors(&interface_anchors, &mut scored_by_source);

    let mut grounded_anchor_sources = vec![None; target.symbols.len()];
    for (source_row, anchor) in owner_anchor_targets.iter().enumerate() {
        let Some(anchor) = anchor.filter(|anchor| !anchor.exact && anchor.strong) else {
            continue;
        };
        if source_map_anchor_sources[anchor.target as usize]
            .is_none_or(|claimed_source| claimed_source == source_row as u32)
        {
            grounded_anchor_sources[anchor.target as usize] = Some(source_row as u32);
        }
    }
    for (source_row, anchor) in interface_anchors.iter().enumerate() {
        let Some(anchor) = anchor else { continue };
        if source_map_anchor_sources[anchor.target as usize].is_none()
            && grounded_anchor_sources[anchor.target as usize].is_none()
        {
            grounded_anchor_sources[anchor.target as usize] = Some(source_row as u32);
        }
    }
    let mut grounded_child_claims = vec![Vec::<u32>::new(); target.symbols.len()];
    for (source_row, candidates) in scored_by_source.iter().enumerate() {
        if let Some(best) = candidates.first() {
            if grounded_exact_anchor(best) {
                grounded_anchor_sources[best.target as usize] = Some(best.source);
            } else {
                let source_runner_up = candidates.get(1).map_or(0, |candidate| candidate.score);
                let source_margin = best.score.saturating_sub(source_runner_up);
                if grounded_exact_child(best, source_margin, truncated[source_row], &config) {
                    grounded_child_claims[best.target as usize].push(best.source);
                }
            }
        }
    }
    for (target_row, claims) in grounded_child_claims.into_iter().enumerate() {
        if grounded_anchor_sources[target_row].is_none() {
            if let [source_row] = claims.as_slice() {
                grounded_anchor_sources[target_row] = Some(*source_row);
            }
        }
    }
    let mut target_scores = vec![Vec::<(u32, u32)>::new(); target.symbols.len()];
    for candidates in &scored_by_source {
        for candidate in candidates {
            target_scores[candidate.target as usize].push((candidate.source, candidate.score));
        }
    }
    for scores in &mut target_scores {
        scores.sort_by_key(|(source, score)| (std::cmp::Reverse(*score), *source));
    }
    let occurrence_unsafe_owners = source_index
        .contexts
        .iter()
        .filter(|context| truncated[context.symbol_row as usize])
        .filter_map(|context| context.owner_symbol)
        .filter_map(|owner| owner_anchor_targets[owner as usize])
        .map(|anchor| anchor.target)
        .collect::<HashSet<_>>();
    let occurrence_unsafe_targets = target_index
        .contexts
        .iter()
        .filter(|context| {
            context
                .owner_symbol
                .is_some_and(|owner| occurrence_unsafe_owners.contains(&owner))
        })
        .map(|context| context.symbol_row)
        .collect::<HashSet<_>>();
    let target_occurrence_scores = target_occurrence_anchor_scores(
        &scored_by_source,
        &source_occurrences,
        &target_occurrences,
    );
    let target_content_scores =
        target_normalized_content_scores(&scored_by_source, target.symbols.len());

    let mut accepted_targets = vec![false; target.symbols.len()];
    let mut records = Vec::with_capacity(source.symbols.len());
    for source_row in 0..source.symbols.len() {
        let candidates = &scored_by_source[source_row];
        let Some(best) = candidates.first() else {
            stats.abstained += 1;
            stats.source_without_candidates += 1;
            records.push(empty_record(
                source,
                source_row,
                MatchDecision::Abstained,
                truncated[source_row],
            ));
            continue;
        };
        let source_runner_up = candidates.get(1).map_or(0, |candidate| candidate.score);
        let source_margin = best.score.saturating_sub(source_runner_up);
        let competing = &target_scores[best.target as usize];
        let target_is_best = competing
            .first()
            .is_some_and(|(row, _)| *row == source_row as u32);
        let target_runner_up = competing
            .iter()
            .find(|(row, _)| *row != source_row as u32)
            .map_or(0, |(_, score)| *score);
        let target_margin = best.score.saturating_sub(target_runner_up);
        let grounded_anchor =
            grounded_anchor_sources[best.target as usize] == Some(source_row as u32);
        let normalized_content_anchor = normalized_content_anchor_evidence(
            source_row,
            best,
            candidates,
            &target_content_scores,
            truncated[source_row],
            config.min_score_bps,
        );
        let occurrence_anchor = occurrence_anchor_evidence(
            source_row,
            best,
            candidates,
            &target_occurrence_scores,
            &source_occurrences,
            &target_occurrences,
            &occurrence_unsafe_targets,
            truncated[source_row],
        );
        let target_reserved_for = source_map_anchor_sources[best.target as usize]
            .or(grounded_anchor_sources[best.target as usize]);
        let accept = !accepted_targets[best.target as usize]
            && target_reserved_for.is_none_or(|row| row == source_row as u32)
            && (target_is_best
                || best.source_map_unique
                || grounded_anchor
                || occurrence_anchor.is_some()
                || normalized_content_anchor.is_some())
            && (best.exact_unique
                || best.source_map_unique
                || grounded_anchor
                || occurrence_anchor.is_some()
                || normalized_content_anchor.is_some()
                || (best.score >= config.min_score_bps
                    && source_margin >= config.min_margin_bps
                    && target_margin >= config.min_margin_bps
                    && !truncated[source_row]
                    && neighborhood_acceptance_allowed(best, source_margin)));
        let decision = if accept {
            accepted_targets[best.target as usize] = true;
            stats.accepted += 1;
            if best.exact_unique {
                stats.exact_unique_anchors += 1;
            }
            if best.source_map_unique {
                stats.source_map_unique_anchors += 1;
            }
            MatchDecision::Accepted
        } else {
            stats.abstained += 1;
            MatchDecision::Abstained
        };
        let mut evidence = best.evidence.clone();
        if let Some((source_margin, target_margin)) = normalized_content_anchor {
            evidence.normalized_content_anchor_match = Some(true);
            evidence.normalized_content_source_margin_bps = Some(source_margin);
            evidence.normalized_content_target_margin_bps = Some(target_margin);
        }
        if let Some((source_margin, target_margin)) = occurrence_anchor {
            evidence.occurrence_neighborhood_anchor_match = Some(true);
            evidence.occurrence_neighborhood_source_margin_bps = Some(source_margin);
            evidence.occurrence_neighborhood_target_margin_bps = Some(target_margin);
        }
        records.push(SymbolMatch {
            source_row: source_row as u32,
            source_symbol_id: source.symbols[source_row].id.to_hex(),
            target_row: Some(best.target),
            target_symbol_id: Some(target.symbols[best.target as usize].id.to_hex()),
            decision,
            confidence: confidence_tier(
                best,
                source_margin,
                target_margin,
                grounded_anchor
                    || occurrence_anchor.is_some()
                    || normalized_content_anchor.is_some(),
            ),
            score_bps: best.score,
            source_margin_bps: source_margin,
            target_margin_bps: target_margin,
            candidate_count: candidates.len() as u32,
            candidates_truncated: truncated[source_row],
            evidence: Some(evidence),
        });
    }
    stats.target_without_candidates = accepted_targets
        .iter()
        .enumerate()
        .filter(|(row, matched)| !**matched && target_scores[*row].is_empty())
        .count() as u64;
    stats.target_with_unaccepted_candidates = accepted_targets
        .iter()
        .enumerate()
        .filter(|(row, matched)| !**matched && !target_scores[*row].is_empty())
        .count() as u64;

    let (source_lineage, target_lineage) = classify_lineage(
        source,
        target,
        &source_index,
        &target_index,
        &records,
        &truncated,
        &complete_anchor_windows,
        &complete_target_anchor_windows,
        &scored_by_source,
    )?;
    let relation_stats = lineage_stats(&source_lineage, &target_lineage);

    let config_bytes = serde_json::to_vec(&config)?;
    let report = LineageReport {
        format: LINEAGE_FORMAT.to_string(),
        algorithm: LINEAGE_ALGORITHM.to_string(),
        source_digest: hex(&source.source_digest),
        target_digest: hex(&target.source_digest),
        normalized_regions: source_texts.is_some(),
        source_map_source_digest,
        source_map_target_digest,
        config_digest: hex(&Sha256::digest(config_bytes).into()),
        config,
        stats,
        lineage_stats: relation_stats,
        matches: records,
        source_lineage,
        target_lineage,
    };
    let diagnostics = diagnostic_config
        .map(|diagnostic_config| {
            build_diagnostics(
                source,
                target,
                &report,
                &scored_by_source,
                &target_scores,
                &candidate_counts_before_truncation,
                diagnostic_config,
            )
        })
        .transpose()?;
    Ok(LineageMatchOutput {
        report,
        diagnostics,
        witnesses,
    })
}

fn build_diagnostics(
    source: &Analysis,
    target: &Analysis,
    report: &LineageReport,
    scored_by_source: &[Vec<CandidateScore>],
    target_scores: &[Vec<(u32, u32)>],
    candidate_counts_before_truncation: &[u32],
    config: DiagnosticConfig,
) -> Result<LineageDiagnostics> {
    config.validate()?;
    let accepted_targets = report
        .matches
        .iter()
        .filter(|matched| matched.decision == MatchDecision::Accepted)
        .filter_map(|matched| matched.target_row)
        .collect::<HashSet<_>>();
    let mut primary_rejection_counts = BTreeMap::new();
    let mut eligible = Vec::new();
    for (source_row, matched) in report.matches.iter().enumerate() {
        if matched.decision == MatchDecision::Accepted {
            continue;
        }
        let reasons = rejection_reasons(
            source_row,
            matched,
            &scored_by_source[source_row],
            target_scores,
            &accepted_targets,
            &report.config,
        );
        let primary = *reasons
            .first()
            .ok_or_else(|| anyhow::anyhow!("failed lineage row has no rejection reason"))?;
        *primary_rejection_counts.entry(primary).or_insert(0) += 1;
        eligible.push(source_row);
    }

    // Stable IDs are already uniformly distributed SHA-256 values. Selecting
    // the smallest IDs yields a deterministic artifact-independent sample
    // without privileging the beginning of a generated bundle.
    eligible.sort_by_key(|row| source.symbols[*row].id.0);
    eligible.truncate(config.max_rows);
    eligible.sort_unstable();

    let mut rows = Vec::with_capacity(eligible.len());
    for source_row in eligible {
        let matched = &report.matches[source_row];
        let scored = &scored_by_source[source_row];
        let reasons = rejection_reasons(
            source_row,
            matched,
            scored,
            target_scores,
            &accepted_targets,
            &report.config,
        );
        let mut candidates = Vec::new();
        for (offset, candidate) in scored.iter().take(config.top_k).enumerate() {
            let target_rank = target_scores[candidate.target as usize]
                .iter()
                .position(|(candidate_source, _)| *candidate_source == source_row as u32)
                .ok_or_else(|| anyhow::anyhow!("diagnostic candidate has no target-side edge"))?;
            candidates.push(DiagnosticCandidate {
                source_rank: u32::try_from(offset + 1)?,
                target_rank: u32::try_from(target_rank + 1)?,
                target_row: candidate.target,
                target_symbol_id: target.symbols[candidate.target as usize].id.to_hex(),
                score_bps: candidate.score,
                evidence: candidate.evidence.clone(),
            });
        }
        rows.push(DiagnosticRow {
            source_row: source_row as u32,
            source_symbol_id: source.symbols[source_row].id.to_hex(),
            decision: matched.decision,
            primary_rejection: reasons[0],
            rejection_reasons: reasons,
            candidate_count_before_truncation: candidate_counts_before_truncation[source_row],
            candidate_count: u32::try_from(scored.len())?,
            candidates_truncated: matched.candidates_truncated,
            candidates,
        });
    }

    let lineage_digest: [u8; 32] = Sha256::digest(serde_json::to_vec(report)?).into();
    let diagnostics = LineageDiagnostics {
        format: "astdiff.lineage-diagnostics.v1".to_string(),
        algorithm: report.algorithm.clone(),
        source_digest: report.source_digest.clone(),
        target_digest: report.target_digest.clone(),
        config_digest: report.config_digest.clone(),
        lineage_digest: hex(&lineage_digest),
        top_k: u32::try_from(config.top_k)?,
        max_rows: u32::try_from(config.max_rows)?,
        eligible_rows: report.stats.abstained,
        sampled_rows: rows.len() as u64,
        primary_rejection_counts,
        rows,
    };
    diagnostics.validate()?;
    Ok(diagnostics)
}

#[allow(clippy::too_many_arguments)]
fn classify_lineage(
    source: &Analysis,
    target: &Analysis,
    source_index: &ContextIndex,
    target_index: &ContextIndex,
    matches: &[SymbolMatch],
    truncated: &[bool],
    source_windows: &[Option<AnchorWindow>],
    target_windows: &[Option<AnchorWindow>],
    scored_by_source: &[Vec<CandidateScore>],
) -> Result<(Vec<SymbolLineage>, Vec<SymbolLineage>)> {
    let mut source_lineage = source
        .symbols
        .iter()
        .enumerate()
        .map(|(row, symbol)| ambiguous_lineage(row as u32, symbol.id.to_hex()))
        .collect::<Vec<_>>();
    let mut target_lineage = target
        .symbols
        .iter()
        .enumerate()
        .map(|(row, symbol)| ambiguous_lineage(row as u32, symbol.id.to_hex()))
        .collect::<Vec<_>>();

    for matched in matches
        .iter()
        .filter(|matched| matched.decision == MatchDecision::Accepted)
    {
        let target_row = matched.target_row.expect("accepted match has a target");
        set_relation_pair(
            &mut source_lineage,
            &mut target_lineage,
            &[matched.source_row],
            &[target_row],
            LineageState::Persistent,
            LineageBasis::AcceptedMatch,
        );
    }

    // Exact source-map origins are the only current authority strong enough
    // to call a one-to-many or many-to-one relation a split or merge. Similar
    // structure alone can also mean an unrelated inserted clone.
    let mut origin_groups = BTreeMap::<([u8; 32], u8), (Vec<u32>, Vec<u32>)>::new();
    for context in &source_index.contexts {
        if let Some(origin) = context.source_map_origin {
            origin_groups
                .entry((origin, context.kind_class))
                .or_default()
                .0
                .push(context.symbol_row);
        }
    }
    for context in &target_index.contexts {
        if let Some(origin) = context.source_map_origin {
            origin_groups
                .entry((origin, context.kind_class))
                .or_default()
                .1
                .push(context.symbol_row);
        }
    }
    for (_, (source_rows, target_rows)) in origin_groups {
        if source_rows.is_empty()
            || target_rows.is_empty()
            || source_rows
                .iter()
                .any(|row| source_lineage[*row as usize].state != LineageState::Ambiguous)
            || target_rows
                .iter()
                .any(|row| target_lineage[*row as usize].state != LineageState::Ambiguous)
        {
            continue;
        }
        match (source_rows.len(), target_rows.len()) {
            (1, target_count) if target_count > 1 => set_relation_pair(
                &mut source_lineage,
                &mut target_lineage,
                &source_rows,
                &target_rows,
                LineageState::Split,
                LineageBasis::SharedSourceMapOrigin,
            ),
            (source_count, 1) if source_count > 1 => set_relation_pair(
                &mut source_lineage,
                &mut target_lineage,
                &source_rows,
                &target_rows,
                LineageState::Merged,
                LineageBasis::SharedSourceMapOrigin,
            ),
            _ => {}
        }
    }

    let mut target_has_candidate = vec![false; target.symbols.len()];
    for candidates in scored_by_source {
        for candidate in candidates {
            target_has_candidate[candidate.target as usize] = true;
        }
    }
    for source_row in 0..source_lineage.len() {
        if source_lineage[source_row].state == LineageState::Ambiguous
            && source_windows[source_row].is_some()
            && !truncated[source_row]
            && scored_by_source[source_row].is_empty()
        {
            source_lineage[source_row].state = LineageState::Deleted;
            source_lineage[source_row].basis = LineageBasis::CompleteAnchorWindow;
        }
    }
    for target_row in 0..target_lineage.len() {
        let Some(window) = target_windows[target_row] else {
            continue;
        };
        let source_region_complete = source_index.contexts.iter().all(|context| {
            context.top_level_ordinal.is_none_or(|ordinal| {
                ordinal <= window.target_left
                    || ordinal >= window.target_right
                    || !truncated[context.symbol_row as usize]
            })
        });
        if target_lineage[target_row].state == LineageState::Ambiguous
            && source_region_complete
            && !target_has_candidate[target_row]
        {
            target_lineage[target_row].state = LineageState::New;
            target_lineage[target_row].basis = LineageBasis::CompleteAnchorWindow;
        }
    }

    Ok((source_lineage, target_lineage))
}

fn ambiguous_lineage(row: u32, symbol_id: String) -> SymbolLineage {
    SymbolLineage {
        row,
        symbol_id,
        state: LineageState::Ambiguous,
        basis: LineageBasis::Unresolved,
        counterparts: Vec::new(),
    }
}

fn set_relation_pair(
    source: &mut [SymbolLineage],
    target: &mut [SymbolLineage],
    source_rows: &[u32],
    target_rows: &[u32],
    state: LineageState,
    basis: LineageBasis,
) {
    for source_row in source_rows {
        source[*source_row as usize].state = state;
        source[*source_row as usize].basis = basis;
        source[*source_row as usize].counterparts = target_rows
            .iter()
            .map(|target_row| LineageCounterpart {
                row: *target_row,
                symbol_id: target[*target_row as usize].symbol_id.clone(),
            })
            .collect();
    }
    for target_row in target_rows {
        target[*target_row as usize].state = state;
        target[*target_row as usize].basis = basis;
        target[*target_row as usize].counterparts = source_rows
            .iter()
            .map(|source_row| LineageCounterpart {
                row: *source_row,
                symbol_id: source[*source_row as usize].symbol_id.clone(),
            })
            .collect();
    }
}

fn rejection_reasons(
    source_row: usize,
    matched: &SymbolMatch,
    candidates: &[CandidateScore],
    target_scores: &[Vec<(u32, u32)>],
    accepted_targets: &HashSet<u32>,
    config: &MatcherConfig,
) -> Vec<RejectionReason> {
    let Some(best) = candidates.first() else {
        return vec![RejectionReason::NoCandidate];
    };
    let mut reasons = Vec::new();
    if !best.exact_unique && !best.source_map_unique {
        if matched.candidates_truncated {
            reasons.push(RejectionReason::CandidateSetTruncated);
        }
        if best.score < config.min_score_bps {
            reasons.push(RejectionReason::ScoreBelowMinimum);
        }
        if !neighborhood_acceptance_allowed(best, matched.source_margin_bps) {
            reasons.push(RejectionReason::NeighborhoodEvidenceInsufficient);
        }
        if matched.source_margin_bps < config.min_margin_bps {
            reasons.push(RejectionReason::SourceMarginBelowMinimum);
        }
    }
    let target_is_best = target_scores[best.target as usize]
        .first()
        .is_some_and(|(row, _)| *row == source_row as u32);
    if !target_is_best {
        reasons.push(RejectionReason::TargetNotReciprocal);
    }
    if !best.exact_unique
        && !best.source_map_unique
        && matched.target_margin_bps < config.min_margin_bps
    {
        reasons.push(RejectionReason::TargetMarginBelowMinimum);
    }
    if accepted_targets.contains(&best.target) {
        reasons.push(RejectionReason::TargetAlreadyAssigned);
    }
    reasons
}

/// Resolve every declaration position in one UTF-8/UTF-16 conversion pass.
/// Tree-sitter records byte offsets while Source Map v3 queries use generated
/// UTF-16 columns; doing this in a batch avoids rescanning the source once per
/// symbol and keeps the map lookup itself bounded to a binary search.
fn source_map_origins(
    analysis: &Analysis,
    source_text: &str,
    source_map: &SourceMap,
) -> Result<Vec<Option<[u8; 32]>>> {
    let offsets = analysis
        .symbols
        .iter()
        .map(|symbol| {
            analysis
                .nodes
                .get(symbol.declaration_node as usize)
                .ok_or_else(|| anyhow::anyhow!("symbol declaration node is out of bounds"))
                .map(|node| node.start_byte)
        })
        .collect::<Result<Vec<_>>>()?;
    let positions = positions_for_byte_offsets(source_text, &offsets)?;
    Ok(positions
        .into_iter()
        .map(|position| {
            source_map
                .lookup(position)
                .and_then(|origin| origin_hash(&origin))
        })
        .collect())
}

/// Hash only source-map provenance.  Raw source paths, names, and snippets
/// never enter the lineage report; the length-delimited encoding keeps the
/// digest unambiguous even for adversarial source/name strings.
fn origin_hash(origin: &OriginalPosition) -> Option<[u8; 32]> {
    let source = origin.source.as_deref()?;
    let mut hasher = Sha256::new();
    hasher.update(b"astdiff.lineage.source-map-origin.v1");
    hash_optional_string(&mut hasher, origin.source_root.as_deref());
    hash_optional_string(&mut hasher, Some(source));
    hasher.update(origin.line.to_le_bytes());
    hasher.update(origin.column.to_le_bytes());
    Some(hasher.finalize().into())
}

fn hash_optional_string(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update([1]);
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value.as_bytes());
        }
        None => hasher.update([0]),
    }
}

fn digest_source(source: &str) -> [u8; 32] {
    Sha256::digest(source.as_bytes()).into()
}

fn normalized_content_features(
    analysis: &Analysis,
    semantic_containers: &[usize],
    digests: &[[u8; 32]],
    sizes: &[u32],
) -> Result<Vec<Arc<[[u8; 32]]>>> {
    normalized_content_features_with_extents(analysis, semantic_containers, digests, sizes, sizes)
}

fn normalized_content_features_with_extents(
    analysis: &Analysis,
    semantic_containers: &[usize],
    digests: &[[u8; 32]],
    sizes: &[u32],
    physical_sizes: &[u32],
) -> Result<Vec<Arc<[[u8; 32]]>>> {
    let mut by_container = HashMap::<usize, Arc<[[u8; 32]]>>::new();
    for &container in semantic_containers {
        if by_container.contains_key(&container) {
            continue;
        }
        let end = container
            .checked_add(usize::try_from(physical_sizes[container])?)
            .ok_or_else(|| anyhow::anyhow!("normalized content region overflows"))?;
        if end > analysis.nodes.len() {
            bail!("normalized content region exceeds the analysis node table");
        }
        let mut features = (container + 1..end)
            .filter(|row| analysis.nodes[*row].flags & 1 != 0 && sizes[*row] >= 3)
            .map(|row| digests[row])
            .collect::<Vec<_>>();
        features.sort_unstable();
        features.truncate(MAX_NORMALIZED_CONTENT_FEATURES);
        by_container.insert(container, features.into());
    }
    Ok(semantic_containers
        .iter()
        .map(|container| by_container[container].clone())
        .collect())
}

impl ContextIndex {
    #[cfg(test)]
    fn build(
        analysis: &Analysis,
        rare_cap: usize,
        posting_cap: usize,
        source_map_origins: Option<&[Option<[u8; 32]>]>,
    ) -> Result<Self> {
        Self::build_with_source(analysis, rare_cap, posting_cap, source_map_origins, None)
    }

    #[cfg(test)]
    fn build_with_source(
        analysis: &Analysis,
        rare_cap: usize,
        posting_cap: usize,
        source_map_origins: Option<&[Option<[u8; 32]>]>,
        source_text: Option<&str>,
    ) -> Result<Self> {
        let fingerprints = SyntaxFingerprints::build(analysis, source_text)?;
        Self::build_with_fingerprints(
            analysis,
            rare_cap,
            posting_cap,
            source_map_origins,
            &fingerprints,
        )
    }

    fn build_with_fingerprints(
        analysis: &Analysis,
        rare_cap: usize,
        posting_cap: usize,
        source_map_origins: Option<&[Option<[u8; 32]>]>,
        fingerprints: &SyntaxFingerprints,
    ) -> Result<Self> {
        if source_map_origins.is_some_and(|origins| origins.len() != analysis.symbols.len()) {
            bail!("source-map origin count disagrees with analysis symbols");
        }
        let (shape_digests, shape_simhashes, subtree_sizes) = &fingerprints.shapes;
        let import_identities = &fingerprints.imports;
        let semantic_containers = analysis
            .symbols
            .iter()
            .map(|symbol| semantic_container(analysis, symbol.declaration_node as usize))
            .collect::<Vec<_>>();
        let normalized_content = fingerprints
            .normalized
            .as_ref()
            .map(|(digests, sizes)| {
                let features =
                    normalized_content_features(analysis, &semantic_containers, digests, sizes)?;
                let container_digests = semantic_containers
                    .iter()
                    .map(|container| digests[*container])
                    .collect::<Vec<_>>();
                Ok::<_, anyhow::Error>((features, container_digests))
            })
            .transpose()?;
        let mut semantic_container_kind_counts = HashMap::<(usize, u8), u32>::new();
        let boolean_content = fingerprints
            .boolean_normalized
            .as_ref()
            .map(|(digests, sizes)| {
                normalized_content_features_with_extents(
                    analysis,
                    &semantic_containers,
                    digests,
                    sizes,
                    &fingerprints
                        .normalized
                        .as_ref()
                        .expect("normalized source present")
                        .1,
                )
            })
            .transpose()?;
        for (row, symbol) in analysis.symbols.iter().enumerate() {
            *semantic_container_kind_counts
                .entry((semantic_containers[row], symbol.kind as u8))
                .or_default() += 1;
        }
        let owner_symbols = enclosing_owner_symbols(analysis, &semantic_containers);
        let owner_ordinals = owner_ordinals(analysis, &owner_symbols);
        let top_level_ordinals = top_level_ordinals(analysis, &owner_symbols);
        let mut incoming_calls = vec![Vec::new(); analysis.symbols.len()];
        for call in &analysis.calls {
            if let Some(target) = call.target_symbol {
                incoming_calls[target as usize].push(call.kind as u8);
            }
        }
        let mut contexts = Vec::with_capacity(analysis.symbols.len());
        for (row, symbol) in analysis.symbols.iter().enumerate() {
            let declaration = semantic_containers[row];
            let scope = &analysis.scopes[symbol.scope as usize];
            let mut roles = [0u32; 6];
            let mut context_features = Vec::new();
            let start = symbol.reference_first as usize;
            let end = start + symbol.reference_count as usize;
            for (offset, reference) in analysis.references[start..end].iter().enumerate() {
                roles[reference.role as usize - 1] += 1;
                let def_use = &analysis.def_uses[start + offset];
                let node = &analysis.nodes[reference.node as usize];
                let parent_kind = node
                    .parent
                    .map(|parent| {
                        analysis.strings[analysis.nodes[parent as usize].kind as usize].as_str()
                    })
                    .unwrap_or("root");
                context_features.push(feature_hash(&[
                    b"use",
                    &[reference.role as u8],
                    parent_kind.as_bytes(),
                ]));
                context_features.push(feature_hash(&[b"resolution", &[def_use.resolution as u8]]));
                if let Some(target) = def_use.symbol {
                    context_features.push(feature_hash(&[
                        b"target-kind",
                        &[symbol_kind_class(analysis.symbols[target as usize].kind)],
                    ]));
                }
            }
            let mut ancestor = analysis.nodes[declaration].parent;
            for distance in 0..6u8 {
                let Some(node_row) = ancestor else { break };
                let node = &analysis.nodes[node_row as usize];
                let kind = analysis.strings[node.kind as usize].as_bytes();
                context_features.push(feature_hash(&[b"ancestor", &[distance], kind]));
                ancestor = node.parent;
            }
            let mut ancestor_scope = Some(symbol.scope);
            for distance in 0..6u8 {
                let Some(scope_row) = ancestor_scope else {
                    break;
                };
                let ancestor = &analysis.scopes[scope_row as usize];
                context_features.push(feature_hash(&[
                    b"scope-ancestor",
                    &[distance, ancestor.kind as u8],
                ]));
                ancestor_scope = ancestor.parent;
            }
            let declaration_node = &analysis.nodes[declaration];
            context_features.push(feature_hash(&[
                b"sibling-rank-bucket",
                &[declaration_node.child_ordinal.min(15) as u8],
            ]));
            for kind in &incoming_calls[row] {
                context_features.push(feature_hash(&[b"target-call", &[*kind]]));
            }
            context_features.sort_unstable();
            context_features.dedup();
            let context_simhash = simhash(context_features.iter().copied());
            contexts.push(ContextFingerprint {
                symbol_row: row as u32,
                symbol_kind: symbol.kind,
                import_identity: import_identities.as_ref().and_then(|ids| ids[row]),
                kind_class: symbol_kind_class(symbol.kind),
                scope_kind: scope.kind as u8,
                scope_depth: scope.depth,
                shape_digest: shape_digests[declaration],
                shape_simhash: shape_simhashes[declaration],
                context_simhash,
                subtree_size: subtree_sizes[declaration],
                roles,
                rare_features: context_features,
                normalized_content_features: normalized_content
                    .as_ref()
                    .map(|(features, _)| features[row].clone()),
                boolean_content_features: boolean_content
                    .as_ref()
                    .map(|features| features[row].clone()),
                normalized_container_digest: normalized_content
                    .as_ref()
                    .map(|(_, digests)| digests[row]),
                semantic_container: declaration as u32,
                semantic_container_kind: feature_hash(&[
                    b"semantic-container",
                    analysis.strings[analysis.nodes[declaration].kind as usize].as_bytes(),
                ]),
                semantic_container_kind_count: semantic_container_kind_counts
                    [&(declaration, symbol.kind as u8)],
                source_map_origin: source_map_origins
                    .and_then(|origins| origins.get(row).copied().flatten()),
                owner_symbol: owner_symbols[row],
                owner_ordinal: owner_ordinals[row],
                binding_path: binding_path(analysis, symbol.declaration_node, declaration as u32),
                top_level_ordinal: top_level_ordinals[row],
            });
        }

        let mut index = Self {
            contexts,
            ..Self::default()
        };
        for context in &index.contexts {
            if let Some(origin) = context.source_map_origin {
                index
                    .source_map_origins
                    .entry(origin)
                    .or_default()
                    .push(context.symbol_row);
            }
            index
                .exact
                .entry((context.kind_class, context.shape_digest))
                .or_default()
                .push(context.symbol_row);
            index
                .coarse
                .entry((
                    context.kind_class,
                    context.scope_kind,
                    size_bucket(context.subtree_size),
                ))
                .or_default()
                .push(context.symbol_row);
            if let Some(owner) = context.owner_symbol {
                index
                    .owner
                    .entry((context.kind_class, owner))
                    .or_default()
                    .push(context.symbol_row);
            }
            if context.top_level_ordinal.is_some() {
                index
                    .top_level
                    .entry((context.kind_class, context.scope_kind))
                    .or_default()
                    .push(context.symbol_row);
            }
            for (signal, simhash) in [(0u8, context.shape_simhash), (1u8, context.context_simhash)]
            {
                for band in 0..LSH_BANDS {
                    index
                        .lsh
                        .entry((
                            context.kind_class,
                            signal * LSH_BANDS as u8 + band as u8,
                            simhash_band(simhash, band),
                        ))
                        .or_default()
                        .push(context.symbol_row);
                }
            }
            for feature in &context.rare_features {
                index
                    .rare
                    .entry(*feature)
                    .or_default()
                    .push(context.symbol_row);
            }
        }
        index.rare.retain(|_, rows| rows.len() <= rare_cap);
        index
            .source_map_origins
            .retain(|_, rows| rows.len() <= posting_cap);
        index.lsh.retain(|_, rows| rows.len() <= posting_cap);
        for rows in index.coarse.values_mut() {
            rows.sort_by_key(|row| (index.contexts[*row as usize].subtree_size, *row));
        }
        for rows in index.top_level.values_mut() {
            rows.sort_by_key(|row| {
                index.contexts[*row as usize]
                    .top_level_ordinal
                    .expect("top-level posting has an ordinal")
            });
        }
        Ok(index)
    }
}

fn unique_source_map_anchor_targets(
    source: &ContextIndex,
    target: &ContextIndex,
) -> Vec<Option<u32>> {
    let mut groups = BTreeMap::<([u8; 32], u8), (Vec<u32>, Vec<u32>)>::new();
    for context in &source.contexts {
        if let Some(origin) = context.source_map_origin {
            groups
                .entry((origin, context.kind_class))
                .or_default()
                .0
                .push(context.symbol_row);
        }
    }
    for context in &target.contexts {
        if let Some(origin) = context.source_map_origin {
            groups
                .entry((origin, context.kind_class))
                .or_default()
                .1
                .push(context.symbol_row);
        }
    }
    let mut anchors = vec![None; source.contexts.len()];
    for (_, (source_rows, target_rows)) in groups {
        if let ([source_row], [target_row]) = (source_rows.as_slice(), target_rows.as_slice()) {
            if same_import_interface(
                &source.contexts[*source_row as usize],
                &target.contexts[*target_row as usize],
            ) {
                anchors[*source_row as usize] = Some(*target_row);
            }
        }
    }
    anchors
}

/// Match an exact normalized declaration only inside a strongly aligned
/// owner. The first pass requires a precise symbol-kind match. A residual
/// pass permits lexical bindings to cross `var`/`let`/`const` and nested-block
/// boundaries when the identifier-erased declaration is unique by kind class
/// in both owners. Global exact and source-map targets take precedence so
/// extracted bindings can cross owners.
fn exact_owner_local_targets(
    source: &ContextIndex,
    target: &ContextIndex,
    owner_anchors: &[Option<OwnerAnchor>],
    exact_region_targets: &[Option<u32>],
    source_map_targets: &[Option<u32>],
    claimed_targets: &HashSet<u32>,
) -> Vec<Option<u32>> {
    type LocalKey = (u32, u8, [u8; 32]);

    let mut source_groups = HashMap::<LocalKey, Vec<u32>>::new();
    let mut target_groups = HashMap::<LocalKey, Vec<u32>>::new();
    for context in &source.contexts {
        let source_row = context.symbol_row as usize;
        if exact_region_targets[source_row].is_some() || source_map_targets[source_row].is_some() {
            continue;
        }
        if let (Some(owner), Some(digest)) =
            (context.owner_symbol, context.normalized_container_digest)
        {
            source_groups
                .entry((owner, context.symbol_kind as u8, digest))
                .or_default()
                .push(context.symbol_row);
        }
    }
    for context in &target.contexts {
        if claimed_targets.contains(&context.symbol_row) {
            continue;
        }
        if let (Some(owner), Some(digest)) =
            (context.owner_symbol, context.normalized_container_digest)
        {
            target_groups
                .entry((owner, context.symbol_kind as u8, digest))
                .or_default()
                .push(context.symbol_row);
        }
    }

    let mut targets = vec![None; source.contexts.len()];
    for context in &source.contexts {
        let source_row = context.symbol_row as usize;
        if exact_region_targets[source_row].is_some() || source_map_targets[source_row].is_some() {
            continue;
        }
        let (Some(source_owner), Some(digest)) =
            (context.owner_symbol, context.normalized_container_digest)
        else {
            continue;
        };
        let Some(owner_anchor) =
            owner_anchors[source_owner as usize].filter(|anchor| anchor.strong)
        else {
            continue;
        };
        let source_key = (source_owner, context.symbol_kind as u8, digest);
        let target_key = (owner_anchor.target, context.symbol_kind as u8, digest);
        let (Some([only_source]), Some([only_target])) = (
            source_groups.get(&source_key).map(Vec::as_slice),
            target_groups.get(&target_key).map(Vec::as_slice),
        ) else {
            continue;
        };
        if *only_source == context.symbol_row
            && !claimed_targets.contains(only_target)
            && same_import_interface(context, &target.contexts[*only_target as usize])
        {
            targets[source_row] = Some(*only_target);
        }
    }

    let mut residual_claimed = claimed_targets.clone();
    residual_claimed.extend(targets.iter().flatten().copied());
    let mut source_groups = HashMap::<LocalKey, Vec<u32>>::new();
    let mut target_groups = HashMap::<LocalKey, Vec<u32>>::new();
    for context in &source.contexts {
        let source_row = context.symbol_row as usize;
        if exact_region_targets[source_row].is_some()
            || source_map_targets[source_row].is_some()
            || targets[source_row].is_some()
            || context.kind_class != 1
        {
            continue;
        }
        if let (Some(owner), Some(digest)) =
            (context.owner_symbol, context.normalized_container_digest)
        {
            source_groups
                .entry((owner, context.kind_class, digest))
                .or_default()
                .push(context.symbol_row);
        }
    }
    for context in &target.contexts {
        if residual_claimed.contains(&context.symbol_row) || context.kind_class != 1 {
            continue;
        }
        if let (Some(owner), Some(digest)) =
            (context.owner_symbol, context.normalized_container_digest)
        {
            target_groups
                .entry((owner, context.kind_class, digest))
                .or_default()
                .push(context.symbol_row);
        }
    }
    for context in &source.contexts {
        let source_row = context.symbol_row as usize;
        if exact_region_targets[source_row].is_some()
            || source_map_targets[source_row].is_some()
            || targets[source_row].is_some()
            || context.kind_class != 1
        {
            continue;
        }
        let (Some(source_owner), Some(digest)) =
            (context.owner_symbol, context.normalized_container_digest)
        else {
            continue;
        };
        let Some(owner_anchor) =
            owner_anchors[source_owner as usize].filter(|anchor| anchor.strong)
        else {
            continue;
        };
        let source_key = (source_owner, context.kind_class, digest);
        let target_key = (owner_anchor.target, context.kind_class, digest);
        let (Some([only_source]), Some([only_target])) = (
            source_groups.get(&source_key).map(Vec::as_slice),
            target_groups.get(&target_key).map(Vec::as_slice),
        ) else {
            continue;
        };
        if *only_source == context.symbol_row && !residual_claimed.contains(only_target) {
            targets[source_row] = Some(*only_target);
        }
    }
    targets
}

/// Match exact normalized declarations in the ownerless module/global bucket.
/// This is especially useful for one-use import aliases: the local binding is
/// erased while the imported API token and specifier structure remain exact.
/// Both sides must be unique within their precise scope and symbol kind.
fn exact_scope_local_targets(
    source: &ContextIndex,
    target: &ContextIndex,
    exact_region_targets: &[Option<u32>],
    source_map_targets: &[Option<u32>],
    claimed_targets: &HashSet<u32>,
) -> Vec<Option<u32>> {
    type ScopeKey = (u8, u32, u8, [u8; 32]);

    let mut source_groups = HashMap::<ScopeKey, Vec<u32>>::new();
    let mut target_groups = HashMap::<ScopeKey, Vec<u32>>::new();
    for context in &source.contexts {
        let source_row = context.symbol_row as usize;
        if exact_region_targets[source_row].is_some() || source_map_targets[source_row].is_some() {
            continue;
        }
        if context.owner_symbol.is_none() && context.top_level_ordinal.is_some() {
            if let Some(digest) = context.normalized_container_digest {
                source_groups
                    .entry((
                        context.scope_kind,
                        context.scope_depth,
                        context.symbol_kind as u8,
                        digest,
                    ))
                    .or_default()
                    .push(context.symbol_row);
            }
        }
    }
    for context in &target.contexts {
        if claimed_targets.contains(&context.symbol_row) {
            continue;
        }
        if context.owner_symbol.is_none() && context.top_level_ordinal.is_some() {
            if let Some(digest) = context.normalized_container_digest {
                target_groups
                    .entry((
                        context.scope_kind,
                        context.scope_depth,
                        context.symbol_kind as u8,
                        digest,
                    ))
                    .or_default()
                    .push(context.symbol_row);
            }
        }
    }

    let mut targets = vec![None; source.contexts.len()];
    for context in &source.contexts {
        let source_row = context.symbol_row as usize;
        if context.owner_symbol.is_some()
            || context.top_level_ordinal.is_none()
            || exact_region_targets[source_row].is_some()
            || source_map_targets[source_row].is_some()
        {
            continue;
        }
        let Some(digest) = context.normalized_container_digest else {
            continue;
        };
        let key = (
            context.scope_kind,
            context.scope_depth,
            context.symbol_kind as u8,
            digest,
        );
        let (Some([only_source]), Some([only_target])) = (
            source_groups.get(&key).map(Vec::as_slice),
            target_groups.get(&key).map(Vec::as_slice),
        ) else {
            continue;
        };
        if *only_source == context.symbol_row && !claimed_targets.contains(only_target) {
            targets[source_row] = Some(*only_target);
        }
    }
    targets
}

/// Form a window only between shared exact anchors that are adjacent in both
/// artifacts and ordered the same way.  This retains every locally preserved
/// run after top-level blocks move, while refusing to span across a reordered
/// block or an intervening shared anchor.
fn bidirectional_anchor_windows(
    source: &ContextIndex,
    target: &ContextIndex,
    exact_anchor_targets: &[Option<u32>],
) -> Vec<Option<AnchorWindow>> {
    let mut anchors = source
        .contexts
        .iter()
        .filter_map(|context| {
            let source_ordinal = context.top_level_ordinal?;
            let target_row = exact_anchor_targets[context.symbol_row as usize]?;
            let target_context = &target.contexts[target_row as usize];
            let target_ordinal = target_context.top_level_ordinal?;
            (context.scope_kind == target_context.scope_kind)
                .then_some((source_ordinal, target_ordinal))
        })
        .collect::<Vec<_>>();
    anchors.sort_unstable();

    if anchors.len() < 2 {
        return vec![None; source.contexts.len()];
    }

    let mut target_order = anchors.clone();
    target_order
        .sort_unstable_by_key(|&(source_ordinal, target_ordinal)| (target_ordinal, source_ordinal));
    let target_ranks = target_order
        .into_iter()
        .enumerate()
        .map(|(rank, (_, target_ordinal))| (target_ordinal, rank))
        .collect::<HashMap<_, _>>();
    let intervals = anchors
        .windows(2)
        .filter_map(|pair| {
            let (source_left, target_left) = pair[0];
            let (source_right, target_right) = pair[1];
            let left_rank = target_ranks[&target_left];
            let right_rank = target_ranks[&target_right];
            (target_left < target_right && right_rank == left_rank + 1).then_some(AnchorWindow {
                source_left,
                source_right,
                target_left,
                target_right,
            })
        })
        .collect::<Vec<_>>();

    let mut windows = vec![None; source.contexts.len()];
    if intervals.is_empty() {
        return windows;
    }
    for context in &source.contexts {
        let Some(source_ordinal) = context.top_level_ordinal else {
            continue;
        };
        let right = intervals.partition_point(|window| window.source_left < source_ordinal);
        if right == 0 {
            continue;
        }
        let window = intervals[right - 1];
        if source_ordinal < window.source_right {
            windows[context.symbol_row as usize] = Some(window);
        }
    }
    windows
}

/// Prefer locally complete windows, but retain the longest stable anchor
/// subsequence as matching-only context for declarations outside those local
/// runs.  Callers must not use the fallback windows as absence proof.
fn prefer_anchor_windows(
    complete: &[Option<AnchorWindow>],
    fallback: &[Option<AnchorWindow>],
) -> Vec<Option<AnchorWindow>> {
    debug_assert_eq!(complete.len(), fallback.len());
    complete
        .iter()
        .zip(fallback)
        .map(|(complete, fallback)| complete.or(*fallback))
        .collect()
}

/// Select the longest order-preserving chain of exact top-level anchors and
/// expose its intervening windows as matching context.  A moved anchor is
/// excluded rather than distorting all later positions, but the resulting
/// windows are not complete enough to prove deletion or novelty.
fn monotonic_anchor_windows(
    source: &ContextIndex,
    target: &ContextIndex,
    exact_anchor_targets: &[Option<u32>],
) -> Vec<Option<AnchorWindow>> {
    let mut anchors = source
        .contexts
        .iter()
        .filter_map(|context| {
            let source_ordinal = context.top_level_ordinal?;
            let target_row = exact_anchor_targets[context.symbol_row as usize]?;
            let target_context = &target.contexts[target_row as usize];
            let target_ordinal = target_context.top_level_ordinal?;
            (context.scope_kind == target_context.scope_kind)
                .then_some((source_ordinal, target_ordinal))
        })
        .collect::<Vec<_>>();
    anchors.sort_unstable();

    let mut tails = Vec::<usize>::new();
    let mut predecessors = vec![None; anchors.len()];
    for (index, (_, target_ordinal)) in anchors.iter().enumerate() {
        let position = tails.partition_point(|prior| anchors[*prior].1 < *target_ordinal);
        if position > 0 {
            predecessors[index] = Some(tails[position - 1]);
        }
        if position == tails.len() {
            tails.push(index);
        } else {
            tails[position] = index;
        }
    }
    let mut stable = Vec::with_capacity(tails.len());
    let Some(mut current) = tails.last().copied() else {
        return vec![None; source.contexts.len()];
    };
    loop {
        stable.push(anchors[current]);
        let Some(previous) = predecessors[current] else {
            break;
        };
        current = previous;
    }
    stable.reverse();

    let mut windows = vec![None; source.contexts.len()];
    if stable.len() < 2 {
        return windows;
    }
    for context in &source.contexts {
        let Some(source_ordinal) = context.top_level_ordinal else {
            continue;
        };
        let right = stable.partition_point(|(ordinal, _)| *ordinal <= source_ordinal);
        if right == 0 || right == stable.len() {
            continue;
        }
        let (source_left, target_left) = stable[right - 1];
        let (source_right, target_right) = stable[right];
        if source_left < source_ordinal
            && source_ordinal < source_right
            && target_left < target_right
        {
            windows[context.symbol_row as usize] = Some(AnchorWindow {
                source_left,
                source_right,
                target_left,
                target_right,
            });
        }
    }
    windows
}

/// Extend exact anchors with conservative top-level matches before matching
/// their children. Promotion uses the same score and reciprocal-margin gates
/// as the authoritative matcher, and refuses oversized candidate windows.
fn promote_top_level_anchors(
    source: &ContextIndex,
    target: &ContextIndex,
    exact_anchor_targets: &[Option<u32>],
    anchor_windows: &[Option<AnchorWindow>],
    config: &MatcherConfig,
) -> Vec<Option<OwnerAnchor>> {
    let mut scored_by_source = vec![Vec::<CandidateScore>::new(); source.contexts.len()];
    for source_context in &source.contexts {
        let source_row = source_context.symbol_row as usize;
        if exact_anchor_targets[source_row].is_some() || source_context.top_level_ordinal.is_none()
        {
            continue;
        }
        let Some(window) = anchor_windows[source_row] else {
            continue;
        };
        let Some(rows) = target
            .top_level
            .get(&(source_context.kind_class, source_context.scope_kind))
        else {
            continue;
        };
        let candidates = rows
            .iter()
            .copied()
            .filter(|row| {
                let target_context = &target.contexts[*row as usize];
                target_context.top_level_ordinal.is_some_and(|ordinal| {
                    ordinal > window.target_left && ordinal < window.target_right
                }) && compatible(source_context, target_context, config.max_size_ratio)
            })
            .collect::<Vec<_>>();
        if candidates.len() > config.max_candidates {
            continue;
        }
        for target_row in candidates {
            scored_by_source[source_row].push(score_pair(
                source_context,
                &target.contexts[target_row as usize],
                ExactPairEvidence::default(),
                None,
                None,
                Some(window),
            ));
        }
        scored_by_source[source_row]
            .sort_by_key(|candidate| (std::cmp::Reverse(candidate.score), candidate.target));
    }

    let mut target_scores = vec![Vec::<(u32, u32)>::new(); target.contexts.len()];
    for candidates in &scored_by_source {
        for candidate in candidates {
            target_scores[candidate.target as usize].push((candidate.source, candidate.score));
        }
    }
    for scores in &mut target_scores {
        scores.sort_by_key(|(source_row, score)| (std::cmp::Reverse(*score), *source_row));
    }
    let target_content_scores =
        target_normalized_content_scores(&scored_by_source, target.contexts.len());

    let mut anchors = exact_anchor_targets
        .iter()
        .map(|target| {
            target.map(|target| OwnerAnchor {
                target,
                exact: true,
                strong: true,
                source_margin_bps: SCORE_SCALE,
                target_margin_bps: SCORE_SCALE,
            })
        })
        .collect::<Vec<_>>();
    let mut claimed_targets = anchors
        .iter()
        .flatten()
        .map(|anchor| anchor.target)
        .collect::<HashSet<_>>();
    for (source_row, candidates) in scored_by_source.iter().enumerate() {
        let Some(best) = candidates.first() else {
            continue;
        };
        if claimed_targets.contains(&best.target) {
            continue;
        }
        let source_runner_up = candidates.get(1).map_or(0, |candidate| candidate.score);
        let competitors = &target_scores[best.target as usize];
        let target_is_best = competitors
            .first()
            .is_some_and(|(candidate_source, _)| *candidate_source == source_row as u32);
        let target_runner_up = competitors
            .iter()
            .find(|(candidate_source, _)| *candidate_source != source_row as u32)
            .map_or(0, |(_, score)| *score);
        let source_margin = best.score.saturating_sub(source_runner_up);
        let target_margin = best.score.saturating_sub(target_runner_up);
        let normalized_content_anchor = normalized_content_anchor_evidence(
            source_row,
            best,
            candidates,
            &target_content_scores,
            false,
            config.min_score_bps,
        );
        if normalized_content_anchor.is_some()
            || (best.score >= config.min_score_bps
                && best.score.saturating_sub(source_runner_up) >= config.min_margin_bps
                && target_is_best
                && best.score.saturating_sub(target_runner_up) >= config.min_margin_bps)
        {
            claimed_targets.insert(best.target);
            anchors[source_row] = Some(OwnerAnchor {
                target: best.target,
                exact: false,
                strong: best.evidence.anchor_window_match == Some(true)
                    && best.evidence.roles_bps >= MIN_ANCHORED_ROLES_BPS,
                source_margin_bps: normalized_content_anchor
                    .map_or(source_margin, |margins| margins.0),
                target_margin_bps: normalized_content_anchor
                    .map_or(target_margin, |margins| margins.1),
            });
        }
    }
    anchors
}

/// Fill only owner anchors left unresolved by the baseline promotion. This
/// second pass uses occurrence agreement and ignores low-role candidates when
/// measuring reciprocity, because such candidates cannot pass the eventual
/// neighborhood gate. Existing anchors remain authoritative and unchanged.
fn promote_occurrence_top_level_anchors(
    source: &ContextIndex,
    target: &ContextIndex,
    source_occurrences: &[SymbolOccurrenceFingerprint],
    target_occurrences: &[SymbolOccurrenceFingerprint],
    existing: &[Option<OwnerAnchor>],
    anchor_windows: &[Option<AnchorWindow>],
    config: &MatcherConfig,
) -> Vec<Option<OwnerAnchor>> {
    let mut scored_by_source = vec![Vec::<CandidateScore>::new(); source.contexts.len()];
    for source_context in &source.contexts {
        let source_row = source_context.symbol_row as usize;
        if existing[source_row].is_some() || source_context.top_level_ordinal.is_none() {
            continue;
        }
        let Some(window) = anchor_windows[source_row] else {
            continue;
        };
        let Some(rows) = target
            .top_level
            .get(&(source_context.kind_class, source_context.scope_kind))
        else {
            continue;
        };
        let candidates = rows
            .iter()
            .copied()
            .filter(|row| {
                let target_context = &target.contexts[*row as usize];
                target_context.top_level_ordinal.is_some_and(|ordinal| {
                    ordinal > window.target_left && ordinal < window.target_right
                }) && compatible(source_context, target_context, config.max_size_ratio)
            })
            .collect::<Vec<_>>();
        if candidates.len() > config.max_candidates {
            continue;
        }
        for target_row in candidates {
            let occurrence_bps = match (
                source_occurrences[source_row].occurrence_count,
                target_occurrences[target_row as usize].occurrence_count,
            ) {
                (0, _) | (_, 0) => None,
                _ => Some(occurrence_similarity(
                    &source_occurrences[source_row],
                    &target_occurrences[target_row as usize],
                )),
            };
            scored_by_source[source_row].push(score_pair(
                source_context,
                &target.contexts[target_row as usize],
                ExactPairEvidence::default(),
                occurrence_bps,
                None,
                Some(window),
            ));
        }
        scored_by_source[source_row]
            .sort_by_key(|candidate| (std::cmp::Reverse(candidate.score), candidate.target));
    }

    let mut target_scores = vec![Vec::<(u32, u32)>::new(); target.contexts.len()];
    for candidates in &scored_by_source {
        for candidate in candidates
            .iter()
            .filter(|candidate| candidate.evidence.roles_bps >= MIN_ANCHORED_ROLES_BPS)
        {
            target_scores[candidate.target as usize].push((candidate.source, candidate.score));
        }
    }
    for scores in &mut target_scores {
        scores.sort_by_key(|(source_row, score)| (std::cmp::Reverse(*score), *source_row));
    }

    let mut claimed_targets = existing
        .iter()
        .flatten()
        .map(|anchor| anchor.target)
        .collect::<HashSet<_>>();
    let mut anchors = existing.to_vec();
    for (source_row, candidates) in scored_by_source.iter().enumerate() {
        let mut eligible = candidates
            .iter()
            .filter(|candidate| candidate.evidence.roles_bps >= MIN_ANCHORED_ROLES_BPS);
        let Some(best) = eligible.next() else {
            continue;
        };
        if claimed_targets.contains(&best.target) {
            continue;
        }
        let source_runner_up = eligible.next().map_or(0, |candidate| candidate.score);
        let competitors = &target_scores[best.target as usize];
        let target_is_best = competitors
            .first()
            .is_some_and(|(candidate_source, _)| *candidate_source == source_row as u32);
        let target_runner_up = competitors
            .iter()
            .find(|(candidate_source, _)| *candidate_source != source_row as u32)
            .map_or(0, |(_, score)| *score);
        let source_margin = best.score.saturating_sub(source_runner_up);
        if best.score >= config.min_score_bps
            && source_margin >= config.min_margin_bps
            && target_is_best
            && best.score.saturating_sub(target_runner_up) >= config.min_margin_bps
            && neighborhood_acceptance_allowed(best, source_margin)
        {
            claimed_targets.insert(best.target);
            anchors[source_row] = Some(OwnerAnchor {
                target: best.target,
                exact: false,
                strong: true,
                source_margin_bps: source_margin,
                target_margin_bps: best.score.saturating_sub(target_runner_up),
            });
        }
    }
    anchors
}

fn neighborhood_acceptance_allowed(candidate: &CandidateScore, source_margin: u32) -> bool {
    candidate.evidence.anchor_window_match != Some(true)
        || (candidate.evidence.roles_bps >= MIN_ANCHORED_ROLES_BPS
            && (candidate.evidence.exact_shape
                || strong_normalized_content(
                    candidate
                        .evidence
                        .normalized_content_bps
                        .zip(candidate.evidence.shared_normalized_features),
                )
                || source_margin >= MIN_POSITIONAL_SOURCE_MARGIN_BPS))
}

fn normalized_target_allowed(
    source: &ContextFingerprint,
    target: &ContextFingerprint,
    owner: Option<OwnerAnchor>,
) -> bool {
    owner.is_none_or(|owner| {
        target.owner_symbol == Some(owner.target)
            || (!owner.exact
                && owner.strong
                && histogram_similarity(&source.roles, &target.roles) >= MIN_ANCHORED_ROLES_BPS)
    })
}

fn target_normalized_content_scores(
    scored_by_source: &[Vec<CandidateScore>],
    target_len: usize,
) -> Vec<Vec<(u32, u32, u32)>> {
    let mut scores = vec![Vec::<(u32, u32, u32)>::new(); target_len];
    for candidates in scored_by_source {
        for candidate in candidates {
            if let Some((similarity, shared)) = candidate
                .evidence
                .normalized_content_bps
                .zip(candidate.evidence.shared_normalized_features)
                .filter(|(_, shared)| *shared >= MIN_STRONG_NORMALIZED_CONTENT_SHARED)
            {
                scores[candidate.target as usize].push((candidate.source, similarity, shared));
            }
        }
    }
    for target_scores in &mut scores {
        target_scores.sort_by_key(|(source, similarity, shared)| {
            (
                std::cmp::Reverse(*similarity),
                std::cmp::Reverse(*shared),
                *source,
            )
        });
    }
    scores
}

fn normalized_container_anchors(
    source: &ContextIndex,
    target: &ContextIndex,
    scored_by_source: &[Vec<CandidateScore>],
) -> HashMap<u32, ContainerAnchor> {
    let mut source_scores = BTreeMap::<u32, BTreeMap<u32, (u32, u32)>>::new();
    for (source_row, candidates) in scored_by_source.iter().enumerate() {
        let source_context = &source.contexts[source_row];
        for candidate in candidates {
            let target_context = &target.contexts[candidate.target as usize];
            if source_context.semantic_container_kind != target_context.semantic_container_kind {
                continue;
            }
            let Some((similarity, shared)) = candidate
                .evidence
                .normalized_content_bps
                .zip(candidate.evidence.shared_normalized_features)
                .filter(|(_, shared)| *shared >= MIN_STRONG_NORMALIZED_CONTENT_SHARED)
            else {
                continue;
            };
            source_scores
                .entry(source_context.semantic_container)
                .or_default()
                .entry(target_context.semantic_container)
                .and_modify(|score| *score = (*score).max((similarity, shared)))
                .or_insert((similarity, shared));
        }
    }
    let mut target_scores = BTreeMap::<u32, Vec<(u32, u32, u32)>>::new();
    for (&source_container, scores) in &source_scores {
        for (&target_container, &(similarity, shared)) in scores {
            target_scores.entry(target_container).or_default().push((
                source_container,
                similarity,
                shared,
            ));
        }
    }
    for scores in target_scores.values_mut() {
        scores.sort_by_key(|(source_container, similarity, shared)| {
            (
                std::cmp::Reverse(*similarity),
                std::cmp::Reverse(*shared),
                *source_container,
            )
        });
    }
    let mut anchors = HashMap::new();
    for (source_container, scores) in source_scores {
        let mut scores = scores
            .into_iter()
            .map(|(target_container, (similarity, shared))| (target_container, similarity, shared))
            .collect::<Vec<_>>();
        scores.sort_by_key(|(target_container, similarity, shared)| {
            (
                std::cmp::Reverse(*similarity),
                std::cmp::Reverse(*shared),
                *target_container,
            )
        });
        let Some(&(target_container, similarity, shared)) = scores.first() else {
            continue;
        };
        if !strong_normalized_content(Some((similarity, shared))) {
            continue;
        }
        let source_runner_up = scores.get(1).map_or(0, |(_, score, _)| *score);
        let source_margin = similarity.saturating_sub(source_runner_up);
        let reverse = &target_scores[&target_container];
        if reverse.first().map(|(container, _, _)| *container) != Some(source_container) {
            continue;
        }
        let target_runner_up = reverse
            .iter()
            .find(|(container, _, _)| *container != source_container)
            .map_or(0, |(_, score, _)| *score);
        let target_margin = similarity.saturating_sub(target_runner_up);
        if source_margin >= MIN_NORMALIZED_CONTENT_MARGIN_BPS
            && target_margin >= MIN_NORMALIZED_CONTENT_MARGIN_BPS
        {
            anchors.insert(
                source_container,
                ContainerAnchor {
                    target: target_container,
                    source_margin_bps: source_margin,
                    target_margin_bps: target_margin,
                },
            );
        }
    }
    anchors
}

fn apply_normalized_container_anchors(
    source: &ContextIndex,
    target: &ContextIndex,
    anchors: &HashMap<u32, ContainerAnchor>,
    scored_by_source: &mut [Vec<CandidateScore>],
) {
    for (source_row, candidates) in scored_by_source.iter_mut().enumerate() {
        let source_context = &source.contexts[source_row];
        if source_context.kind_class != 3 || source_context.owner_symbol.is_some() {
            continue;
        }
        let Some(anchor) = anchors.get(&source_context.semantic_container) else {
            continue;
        };
        for candidate in candidates.iter_mut() {
            let target_context = &target.contexts[candidate.target as usize];
            if candidate.exact_unique
                || candidate.source_map_unique
                || target_context.semantic_container != anchor.target
                || source_context.semantic_container_kind_count
                    != target_context.semantic_container_kind_count
            {
                continue;
            }
            let position = binding_position(source_context, target_context);
            let neighborhood = (u64::from(SCORE_SCALE) * 20 + u64::from(position) * 80) / 100;
            candidate.score = ((u64::from(candidate.score) * 55 + neighborhood * 45) / 100) as u32;
            candidate.evidence.normalized_container_match = Some(true);
            candidate.evidence.normalized_container_source_margin_bps =
                Some(anchor.source_margin_bps);
            candidate.evidence.normalized_container_target_margin_bps =
                Some(anchor.target_margin_bps);
            candidate.evidence.container_position_bps = Some(position);
        }
        candidates.sort_by_key(|candidate| {
            (
                std::cmp::Reverse(candidate.source_map_unique),
                std::cmp::Reverse(candidate.exact_unique),
                std::cmp::Reverse(candidate.evidence.promoted_owner_match == Some(true)),
                std::cmp::Reverse(candidate.score),
                candidate.target,
            )
        });
    }
}

fn cross_size_interface_candidate(
    source: &ContextFingerprint,
    target: &ContextFingerprint,
    source_occurrences: &SymbolOccurrenceFingerprint,
    target_occurrences: &SymbolOccurrenceFingerprint,
    config: &MatcherConfig,
) -> bool {
    source.kind_class == 2
        && target.kind_class == 2
        && source.scope_kind == target.scope_kind
        && source.top_level_ordinal.is_some()
        && target.top_level_ordinal.is_some()
        && source_occurrences.occurrence_count == 1
        && target_occurrences.occurrence_count == 1
        && source.roles == target.roles
        && !compatible(source, target, config.max_size_ratio)
}

fn interface_occurrence_score(
    source: &ContextFingerprint,
    target: &ContextFingerprint,
    candidate: &CandidateScore,
    source_occurrences: &SymbolOccurrenceFingerprint,
    target_occurrences: &SymbolOccurrenceFingerprint,
    config: &MatcherConfig,
) -> Option<(u32, u32)> {
    (cross_size_interface_candidate(
        source,
        target,
        source_occurrences,
        target_occurrences,
        config,
    ) && !candidate.exact_unique
        && !candidate.source_map_unique
        && candidate.evidence.anchor_window_match == Some(true)
        && candidate.evidence.roles_bps == SCORE_SCALE
        && candidate.evidence.occurrence_bps? >= MIN_INTERFACE_OCCURRENCE_BPS
        && candidate.evidence.occurrence_window_bps? >= MIN_INTERFACE_WINDOW_BPS)
        .then_some((
            candidate.evidence.occurrence_window_bps?,
            candidate.evidence.occurrence_bps?,
        ))
}

fn interface_signature_counts(symbols: &[SymbolOccurrenceFingerprint]) -> HashMap<&[u64], u32> {
    let mut counts = HashMap::new();
    for symbol in symbols {
        for signature in &symbol.interface_signatures {
            *counts.entry(signature.as_slice()).or_default() += 1;
        }
    }
    counts
}

fn interface_occurrence_anchors(
    source: &ContextIndex,
    target: &ContextIndex,
    scored_by_source: &[Vec<CandidateScore>],
    source_occurrences: &[SymbolOccurrenceFingerprint],
    target_occurrences: &[SymbolOccurrenceFingerprint],
    truncated: &[bool],
    config: &MatcherConfig,
) -> Vec<Option<InterfaceAnchor>> {
    let source_local_counts = interface_signature_counts(source_occurrences);
    let target_local_counts = interface_signature_counts(target_occurrences);
    let mut source_scores = vec![Vec::<(u32, u32, u32)>::new(); source.contexts.len()];
    let mut target_scores = vec![Vec::<(u32, u32, u32)>::new(); target.contexts.len()];
    let mut overall_target_scores = vec![Vec::<(u32, u32)>::new(); target.contexts.len()];
    for (source_row, candidates) in scored_by_source.iter().enumerate() {
        for candidate in candidates {
            overall_target_scores[candidate.target as usize]
                .push((candidate.source, candidate.score));
            if truncated[source_row] {
                continue;
            }
            let Some((window, occurrence)) = interface_occurrence_score(
                &source.contexts[source_row],
                &target.contexts[candidate.target as usize],
                candidate,
                &source_occurrences[source_row],
                &target_occurrences[candidate.target as usize],
                config,
            ) else {
                continue;
            };
            let [source_occurrence] = source_occurrences[source_row].occurrences.as_slice() else {
                continue;
            };
            let [target_occurrence] = target_occurrences[candidate.target as usize]
                .occurrences
                .as_slice()
            else {
                continue;
            };
            let local_signature = &source_occurrence.normalized_local_features;
            if local_signature.is_empty()
                || local_signature != &target_occurrence.normalized_local_features
                || source_local_counts.get(local_signature.as_slice()) != Some(&1)
                || target_local_counts.get(local_signature.as_slice()) != Some(&1)
            {
                continue;
            }
            source_scores[source_row].push((candidate.target, window, occurrence));
            target_scores[candidate.target as usize].push((source_row as u32, window, occurrence));
        }
    }
    let sort_scores = |scores: &mut Vec<(u32, u32, u32)>| {
        scores.sort_by_key(|(row, window, occurrence)| {
            (
                std::cmp::Reverse(*window),
                std::cmp::Reverse(*occurrence),
                *row,
            )
        });
    };
    for scores in &mut source_scores {
        sort_scores(scores);
    }
    for scores in &mut target_scores {
        sort_scores(scores);
    }
    for scores in &mut overall_target_scores {
        scores.sort_by_key(|(row, score)| (std::cmp::Reverse(*score), *row));
    }

    let mut anchors = vec![None; source.contexts.len()];
    for (source_row, scores) in source_scores.iter().enumerate() {
        let Some(&(target_row, window, _)) = scores.first() else {
            continue;
        };
        let source_runner_up = scores.get(1).map_or(0, |(_, score, _)| *score);
        let source_margin = window.saturating_sub(source_runner_up);
        let reverse = &target_scores[target_row as usize];
        if reverse.first().map(|(row, _, _)| *row) != Some(source_row as u32)
            || overall_target_scores[target_row as usize]
                .first()
                .map(|(row, _)| *row)
                != Some(source_row as u32)
        {
            continue;
        }
        let target_runner_up = reverse
            .iter()
            .find(|(row, _, _)| *row != source_row as u32)
            .map_or(0, |(_, score, _)| *score);
        let target_margin = window.saturating_sub(target_runner_up);
        if source_margin >= MIN_INTERFACE_WINDOW_MARGIN_BPS
            && target_margin >= MIN_INTERFACE_WINDOW_MARGIN_BPS
        {
            anchors[source_row] = Some(InterfaceAnchor {
                target: target_row,
                source_margin_bps: source_margin,
                target_margin_bps: target_margin,
            });
        }
    }
    anchors
}

fn apply_interface_occurrence_anchors(
    anchors: &[Option<InterfaceAnchor>],
    scored_by_source: &mut [Vec<CandidateScore>],
) {
    for (source_row, candidates) in scored_by_source.iter_mut().enumerate() {
        let Some(anchor) = anchors[source_row] else {
            continue;
        };
        for candidate in candidates.iter_mut() {
            if candidate.target == anchor.target {
                candidate.evidence.interface_occurrence_anchor_match = Some(true);
                candidate.evidence.interface_occurrence_source_margin_bps =
                    Some(anchor.source_margin_bps);
                candidate.evidence.interface_occurrence_target_margin_bps =
                    Some(anchor.target_margin_bps);
            }
        }
        candidates.sort_by_key(|candidate| {
            (
                std::cmp::Reverse(candidate.source_map_unique),
                std::cmp::Reverse(candidate.exact_unique),
                std::cmp::Reverse(
                    candidate.evidence.interface_occurrence_anchor_match == Some(true),
                ),
                std::cmp::Reverse(candidate.evidence.promoted_owner_match == Some(true)),
                std::cmp::Reverse(candidate.score),
                candidate.target,
            )
        });
    }
}

fn occurrence_anchor_score(candidate: &CandidateScore) -> Option<u32> {
    (candidate.evidence.anchored_owner_match == Some(true)
        && candidate.evidence.anchored_owner_strong == Some(true)
        && candidate.evidence.roles_bps == SCORE_SCALE
        && candidate.evidence.shape_bps >= MIN_OCCURRENCE_ANCHOR_SHAPE_BPS
        && candidate.evidence.context_bps >= MIN_OCCURRENCE_ANCHOR_CONTEXT_BPS)
        .then_some(candidate.evidence.occurrence_bps?)
}

fn target_occurrence_anchor_scores(
    scored_by_source: &[Vec<CandidateScore>],
    source_occurrences: &[SymbolOccurrenceFingerprint],
    target_occurrences: &[SymbolOccurrenceFingerprint],
) -> Vec<Vec<(u32, u32)>> {
    let mut scores = vec![Vec::<(u32, u32)>::new(); target_occurrences.len()];
    for (source_row, candidates) in scored_by_source.iter().enumerate() {
        if source_occurrences[source_row].occurrence_count < MIN_OCCURRENCE_ANCHOR_USES {
            continue;
        }
        for candidate in candidates {
            if target_occurrences[candidate.target as usize].occurrence_count
                < MIN_OCCURRENCE_ANCHOR_USES
            {
                continue;
            }
            if let Some(score) = occurrence_anchor_score(candidate) {
                scores[candidate.target as usize].push((source_row as u32, score));
            }
        }
    }
    for target_scores in &mut scores {
        target_scores.sort_by_key(|(source, score)| (std::cmp::Reverse(*score), *source));
    }
    scores
}

#[allow(clippy::too_many_arguments)]
fn occurrence_anchor_evidence(
    source_row: usize,
    best: &CandidateScore,
    candidates: &[CandidateScore],
    target_scores: &[Vec<(u32, u32)>],
    source_occurrences: &[SymbolOccurrenceFingerprint],
    target_occurrences: &[SymbolOccurrenceFingerprint],
    unsafe_targets: &HashSet<u32>,
    candidates_truncated: bool,
) -> Option<(u32, u32)> {
    if candidates_truncated
        || unsafe_targets.contains(&best.target)
        || source_occurrences[source_row].occurrence_count < MIN_OCCURRENCE_ANCHOR_USES
        || target_occurrences[best.target as usize].occurrence_count < MIN_OCCURRENCE_ANCHOR_USES
    {
        return None;
    }
    let best_score = occurrence_anchor_score(best)?;
    if best_score < STRONG_OCCURRENCE_BPS {
        return None;
    }
    let mut source_scores = candidates
        .iter()
        .filter_map(|candidate| occurrence_anchor_score(candidate).map(|score| (candidate, score)))
        .collect::<Vec<_>>();
    source_scores.sort_by_key(|(candidate, score)| (std::cmp::Reverse(*score), candidate.target));
    if source_scores.first().map(|(candidate, _)| candidate.target) != Some(best.target) {
        return None;
    }
    let source_runner_up = source_scores.get(1).map_or(0, |(_, score)| *score);
    let source_margin = best_score.saturating_sub(source_runner_up);
    let target_scores = &target_scores[best.target as usize];
    if target_scores.first().map(|(source, _)| *source) != Some(source_row as u32) {
        return None;
    }
    let target_runner_up = target_scores
        .iter()
        .find(|(source, _)| *source != source_row as u32)
        .map_or(0, |(_, score)| *score);
    let target_margin = best_score.saturating_sub(target_runner_up);
    (source_margin >= MIN_OCCURRENCE_ANCHOR_MARGIN_BPS
        && target_margin >= MIN_OCCURRENCE_ANCHOR_MARGIN_BPS)
        .then_some((source_margin, target_margin))
}

fn normalized_content_anchor_evidence(
    source_row: usize,
    best: &CandidateScore,
    candidates: &[CandidateScore],
    target_content_scores: &[Vec<(u32, u32, u32)>],
    candidates_truncated: bool,
    min_score_bps: u32,
) -> Option<(u32, u32)> {
    if candidates_truncated
        || best.score < min_score_bps
        || (best.evidence.roles_bps < MIN_ANCHORED_ROLES_BPS
            && !(best.evidence.anchor_window_match == Some(true)
                && best.evidence.anchor_position_bps == Some(SCORE_SCALE)))
        || (best.evidence.anchored_owner_match != Some(true)
            && best.evidence.anchor_window_match != Some(true))
    {
        return None;
    }
    let best_content = best
        .evidence
        .normalized_content_bps
        .zip(best.evidence.shared_normalized_features)?;
    if !strong_normalized_content(Some(best_content)) {
        return None;
    }
    let mut source_scores = candidates
        .iter()
        .filter_map(|candidate| {
            let (similarity, shared) = candidate
                .evidence
                .normalized_content_bps
                .zip(candidate.evidence.shared_normalized_features)?;
            (shared >= MIN_STRONG_NORMALIZED_CONTENT_SHARED).then_some((
                candidate.target,
                similarity,
                shared,
            ))
        })
        .collect::<Vec<_>>();
    source_scores.sort_by_key(|(target, similarity, shared)| {
        (
            std::cmp::Reverse(*similarity),
            std::cmp::Reverse(*shared),
            *target,
        )
    });
    if source_scores.first().map(|(target, _, _)| *target) != Some(best.target) {
        return None;
    }
    let source_runner_up = source_scores
        .get(1)
        .map_or(0, |(_, similarity, _)| *similarity);
    let source_margin = best_content.0.saturating_sub(source_runner_up);
    let target_scores = &target_content_scores[best.target as usize];
    if target_scores.first().map(|(source, _, _)| *source) != Some(source_row as u32) {
        return None;
    }
    let target_runner_up = target_scores
        .iter()
        .find(|(source, _, _)| *source != source_row as u32)
        .map_or(0, |(_, similarity, _)| *similarity);
    let target_margin = best_content.0.saturating_sub(target_runner_up);
    (source_margin >= MIN_NORMALIZED_CONTENT_MARGIN_BPS
        && target_margin >= MIN_NORMALIZED_CONTENT_MARGIN_BPS)
        .then_some((source_margin, target_margin))
}

fn strong_normalized_content(content: Option<(u32, u32)>) -> bool {
    content.is_some_and(|(similarity, shared)| {
        similarity >= STRONG_NORMALIZED_CONTENT_BPS
            && shared >= MIN_STRONG_NORMALIZED_CONTENT_SHARED
    })
}

fn grounded_exact_anchor(candidate: &CandidateScore) -> bool {
    candidate.exact_unique
        && (candidate.evidence.anchored_owner_match == Some(true)
            || candidate.evidence.anchor_window_match == Some(true))
}

fn grounded_exact_child(
    candidate: &CandidateScore,
    source_margin: u32,
    candidates_truncated: bool,
    config: &MatcherConfig,
) -> bool {
    candidate.evidence.exact_shape
        && candidate.evidence.anchored_owner_match == Some(true)
        && candidate.evidence.anchored_owner_exact == Some(true)
        && candidate.evidence.binding_position_bps == Some(SCORE_SCALE)
        && candidate.score >= config.min_score_bps
        && source_margin >= config.min_margin_bps
        && !candidates_truncated
}

pub(crate) fn semantic_container(analysis: &Analysis, declaration: usize) -> usize {
    let mut current = declaration;
    while let Some(parent) = analysis.nodes[current].parent {
        let parent = parent as usize;
        let kind = analysis.strings[analysis.nodes[parent].kind as usize].as_str();
        // Loop-header patterns introduce their own bindings, not owners of
        // the enclosing function's other declarations.
        if matches!(kind, "for_in_statement" | "for_of_statement") {
            return current;
        }
        if matches!(
            kind,
            "variable_declarator"
                | "function_declaration"
                | "function_expression"
                | "arrow_function"
                | "method_definition"
                | "class_declaration"
                | "class_expression"
                | "import_specifier"
                | "namespace_import"
                | "import_clause"
                | "catch_clause"
        ) {
            return parent;
        }
        current = parent;
    }
    declaration
}

fn enclosing_owner_symbols(analysis: &Analysis, containers: &[usize]) -> Vec<Option<u32>> {
    let mut symbols_by_container = HashMap::<usize, Vec<u32>>::new();
    for (row, container) in containers.iter().enumerate() {
        symbols_by_container
            .entry(*container)
            .or_default()
            .push(row as u32);
    }
    containers
        .iter()
        .enumerate()
        .map(|(row, container)| {
            let mut node = Some(*container as u32);
            while let Some(node_row) = node {
                if let Some(candidates) = symbols_by_container.get(&(node_row as usize)) {
                    let owners = candidates
                        .iter()
                        .copied()
                        .filter(|candidate| *candidate as usize != row)
                        .filter(|candidate| {
                            !matches!(
                                analysis.symbols[*candidate as usize].kind,
                                AnalysisSymbolKind::Parameter | AnalysisSymbolKind::Catch
                            )
                        })
                        .collect::<Vec<_>>();
                    if owners.len() == 1 {
                        return Some(owners[0]);
                    }
                }
                node = analysis.nodes[node_row as usize].parent;
            }
            None
        })
        .collect()
}

fn owner_ordinals(analysis: &Analysis, owners: &[Option<u32>]) -> Vec<u32> {
    let mut groups = HashMap::<u32, Vec<u32>>::new();
    for (row, owner) in owners.iter().enumerate() {
        if let Some(owner) = owner {
            groups.entry(*owner).or_default().push(row as u32);
        }
    }
    let mut ordinals = vec![0; owners.len()];
    for rows in groups.values_mut() {
        rows.sort_by_key(|row| {
            let node = &analysis.nodes[analysis.symbols[*row as usize].declaration_node as usize];
            (node.start_byte, node.end_byte, *row)
        });
        for (ordinal, row) in rows.iter().enumerate() {
            ordinals[*row as usize] = ordinal as u32;
        }
    }
    ordinals
}

fn top_level_ordinals(analysis: &Analysis, owners: &[Option<u32>]) -> Vec<Option<u32>> {
    let mut rows = analysis
        .symbols
        .iter()
        .enumerate()
        .filter(|(row, symbol)| {
            owners[*row].is_none() && analysis.scopes[symbol.scope as usize].depth == 0
        })
        .map(|(row, _)| row as u32)
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| {
        let node = &analysis.nodes[analysis.symbols[*row as usize].declaration_node as usize];
        (node.start_byte, node.end_byte, *row)
    });
    let mut ordinals = vec![None; owners.len()];
    for (ordinal, row) in rows.into_iter().enumerate() {
        ordinals[row as usize] = Some(ordinal as u32);
    }
    ordinals
}

fn binding_path(analysis: &Analysis, declaration: u32, container: u32) -> Vec<u32> {
    let mut current = declaration;
    let mut path = Vec::new();
    while current != container {
        let node = &analysis.nodes[current as usize];
        path.push(node.child_ordinal);
        let Some(parent) = node.parent else {
            return Vec::new();
        };
        current = parent;
    }
    path.reverse();
    path
}

struct ShapeFrame {
    row: u32,
    hasher: Sha256,
    size: u32,
    votes: [i32; 64],
}

fn subtree_fingerprints(analysis: &Analysis) -> Result<FingerprintColumns> {
    let mut digests = vec![[0u8; 32]; analysis.nodes.len()];
    let mut simhashes = vec![0u64; analysis.nodes.len()];
    let mut sizes = vec![0u32; analysis.nodes.len()];
    let mut stack = Vec::<ShapeFrame>::new();
    for (row, node) in analysis.nodes.iter().enumerate() {
        while stack.last().map(|frame| frame.row) != node.parent {
            finalize_shape(&mut stack, &mut digests, &mut simhashes, &mut sizes)?;
        }
        let kind = analysis.strings[node.kind as usize].as_bytes();
        let feature = feature_hash(&[b"node", kind, &[node.flags]]);
        let mut hasher = Sha256::new();
        hasher.update((kind.len() as u64).to_le_bytes());
        hasher.update(kind);
        hasher.update([node.flags]);
        stack.push(ShapeFrame {
            row: row as u32,
            hasher,
            size: 1,
            votes: votes_for(feature),
        });
    }
    while !stack.is_empty() {
        finalize_shape(&mut stack, &mut digests, &mut simhashes, &mut sizes)?;
    }
    Ok((digests, simhashes, sizes))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NormalizedMatchKind {
    Region,
    Window,
}

impl NormalizedMatchKind {
    fn rank(self) -> u8 {
        match self {
            Self::Region => 0,
            Self::Window => 1,
        }
    }
}

/// Map declarations that occupy the same node path inside a maximal exact
/// syntax region. The subtree digest erases lexical binding spellings while
/// retaining non-binding tokens, so minifier renames do not disturb the
/// region identity but real token changes do.
///
/// Only globally unique regions are admitted in this first layer. Larger
/// regions claim their complete preorder interval before nested regions are
/// considered, and every resulting symbol relation must be bijective.
#[cfg(test)]
fn exact_region_symbol_anchors(
    source: &Analysis,
    target: &Analysis,
    source_text: &str,
    target_text: &str,
) -> Result<ExactRegionAnchors> {
    let source_fingerprints = normalized_subtree_fingerprints(source, source_text)?;
    let target_fingerprints = normalized_subtree_fingerprints(target, target_text)?;
    exact_region_symbol_anchors_cached(source, target, &source_fingerprints, &target_fingerprints)
}

fn exact_region_symbol_anchors_cached(
    source: &Analysis,
    target: &Analysis,
    source_fingerprints: &(Vec<[u8; 32]>, Vec<u32>),
    target_fingerprints: &(Vec<[u8; 32]>, Vec<u32>),
) -> Result<ExactRegionAnchors> {
    let (source_digests, source_sizes) = source_fingerprints;
    let (target_digests, target_sizes) = target_fingerprints;
    let source_bindings = RegionBindings::new(source);
    let target_bindings = RegionBindings::new(target);
    let mut source_regions = HashMap::<[u8; 32], Vec<u32>>::new();
    let mut target_regions = HashMap::<[u8; 32], Vec<u32>>::new();
    for (row, node) in source.nodes.iter().enumerate() {
        let kind = source.strings[node.kind as usize].as_str();
        if node.flags & 1 != 0
            && source_sizes[row] >= MIN_EXACT_REGION_NODES
            && exact_region_kind(kind)
        {
            source_regions
                .entry(source_digests[row])
                .or_default()
                .push(row as u32);
        }
    }
    for (row, node) in target.nodes.iter().enumerate() {
        let kind = target.strings[node.kind as usize].as_str();
        if node.flags & 1 != 0
            && target_sizes[row] >= MIN_EXACT_REGION_NODES
            && exact_region_kind(kind)
        {
            target_regions
                .entry(target_digests[row])
                .or_default()
                .push(row as u32);
        }
    }

    let mut regions = source_regions
        .into_iter()
        .filter_map(|(digest, source_rows)| {
            let target_rows = target_regions.get(&digest)?;
            let [source_row] = source_rows.as_slice() else {
                return None;
            };
            let [target_row] = target_rows.as_slice() else {
                return None;
            };
            let size = source_sizes[*source_row as usize];
            (size == target_sizes[*target_row as usize]).then_some((
                *source_row,
                *target_row,
                size,
                NormalizedMatchKind::Region,
                None,
            ))
        })
        .collect::<Vec<_>>();
    let source_windows = normalized_structural_windows(source, source_digests, source_sizes);
    let target_windows = normalized_structural_windows(target, target_digests, target_sizes);
    let mut window_pairs = BTreeMap::<(u32, u32), u8>::new();
    for (key, source_rows) in source_windows {
        let Some(target_rows) = target_windows.get(&key) else {
            continue;
        };
        let [source_row] = source_rows.as_slice() else {
            continue;
        };
        let [target_row] = target_rows.as_slice() else {
            continue;
        };
        if source_sizes[*source_row as usize] != target_sizes[*target_row as usize] {
            continue;
        }
        window_pairs
            .entry((*source_row, *target_row))
            .and_modify(|units| *units = (*units).min(key.1))
            .or_insert(key.1);
    }
    // Multiple exact radii may support the same center pair. Require all
    // uniquely matching radii to agree in both directions before admitting
    // the pair, even though nested collision-free windows normally imply it.
    let mut targets_by_source = BTreeMap::<u32, BTreeSet<u32>>::new();
    let mut sources_by_target = BTreeMap::<u32, BTreeSet<u32>>::new();
    for &(source_row, target_row) in window_pairs.keys() {
        targets_by_source
            .entry(source_row)
            .or_default()
            .insert(target_row);
        sources_by_target
            .entry(target_row)
            .or_default()
            .insert(source_row);
    }
    regions.extend(
        window_pairs
            .into_iter()
            .filter_map(|((source_row, target_row), units)| {
                (targets_by_source[&source_row].len() == 1
                    && sources_by_target[&target_row].len() == 1)
                    .then_some((
                        source_row,
                        target_row,
                        source_sizes[source_row as usize],
                        NormalizedMatchKind::Window,
                        Some(units),
                    ))
            }),
    );
    regions.sort_by_key(|(source_row, target_row, size, kind, units)| {
        (
            std::cmp::Reverse(*size),
            kind.rank(),
            *units,
            *source_row,
            *target_row,
        )
    });

    let mut source_node_targets = vec![None; source.nodes.len()];
    let mut target_node_sources = vec![None; target.nodes.len()];
    let mut source_node_match_kinds = vec![None::<NormalizedMatchKind>; source.nodes.len()];
    let mut source_node_window_units = vec![None::<u8>; source.nodes.len()];
    for (source_row, target_row, size, match_kind, window_units) in regions {
        let already_same = source_node_targets[source_row as usize] == Some(target_row)
            && target_node_sources[target_row as usize] == Some(source_row);
        if !already_same
            && (source_node_targets[source_row as usize].is_some()
                || target_node_sources[target_row as usize].is_some())
        {
            continue;
        }
        let source_end = source_row
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("exact source region overflows"))?;
        let target_end = target_row
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("exact target region overflows"))?;
        if source_end as usize > source.nodes.len() || target_end as usize > target.nodes.len() {
            bail!("exact region exceeds the analysis node table");
        }
        let conflict = (0..size).any(|offset| {
            let source_node = (source_row + offset) as usize;
            let target_node = (target_row + offset) as usize;
            source_node_targets[source_node].is_some_and(|row| row as usize != target_node)
                || target_node_sources[target_node].is_some_and(|row| row as usize != source_node)
        });
        if conflict {
            continue;
        }
        if !already_same
            && !source_bindings.consistent_with(&target_bindings, source_row, target_row, size)
        {
            continue;
        }
        for offset in 0..size {
            let source_node = (source_row + offset) as usize;
            source_node_targets[source_node] = Some(target_row + offset);
            if source_node_match_kinds[source_node]
                .is_none_or(|existing| match_kind.rank() < existing.rank())
            {
                source_node_match_kinds[source_node] = Some(match_kind);
                source_node_window_units[source_node] = window_units;
            } else if source_node_match_kinds[source_node] == Some(NormalizedMatchKind::Window) {
                source_node_window_units[source_node] = source_node_window_units[source_node]
                    .zip(window_units)
                    .map(|(existing, incoming)| existing.min(incoming))
                    .or(source_node_window_units[source_node])
                    .or(window_units);
            }
            target_node_sources[(target_row + offset) as usize] = Some(source_row + offset);
        }
    }

    let mut target_symbols_by_declaration = vec![None; target.nodes.len()];
    for (row, symbol) in target.symbols.iter().enumerate() {
        let slot = &mut target_symbols_by_declaration[symbol.declaration_node as usize];
        if slot.replace(row as u32).is_some() {
            bail!("multiple target symbols share a declaration node");
        }
    }
    let mut anchors = vec![None; source.symbols.len()];
    let mut region_targets = vec![None; source.symbols.len()];
    let mut window_targets = vec![None; source.symbols.len()];
    let mut window_units = vec![None; source.symbols.len()];
    let mut claimed_targets = vec![None; target.symbols.len()];
    for (source_row, symbol) in source.symbols.iter().enumerate() {
        let Some(target_node) = source_node_targets[symbol.declaration_node as usize] else {
            continue;
        };
        let Some(target_row) = target_symbols_by_declaration[target_node as usize] else {
            continue;
        };
        if symbol.kind != target.symbols[target_row as usize].kind {
            continue;
        }
        if let Some(other_source) = claimed_targets[target_row as usize] {
            anchors[other_source as usize] = None;
            region_targets[other_source as usize] = None;
            window_targets[other_source as usize] = None;
            window_units[other_source as usize] = None;
            continue;
        }
        anchors[source_row] = Some(target_row);
        match source_node_match_kinds[symbol.declaration_node as usize] {
            Some(NormalizedMatchKind::Region) => region_targets[source_row] = Some(target_row),
            Some(NormalizedMatchKind::Window) => {
                window_targets[source_row] = Some(target_row);
                window_units[source_row] =
                    source_node_window_units[symbol.declaration_node as usize];
            }
            None => unreachable!("mapped declaration node has normalized evidence"),
        }
        claimed_targets[target_row as usize] = Some(source_row as u32);
    }
    let declaration_targets = anchors.clone();

    let source_symbols_by_node = &source_bindings.by_node;
    let target_symbols_by_node = &target_bindings.by_node;
    let mut occurrence_votes = vec![HashMap::<u32, u32>::new(); source.symbols.len()];
    for (source_node, target_node) in source_node_targets.iter().enumerate() {
        let (Some(source_symbol), Some(target_node)) =
            (source_symbols_by_node[source_node], *target_node)
        else {
            continue;
        };
        let Some(target_symbol) = target_symbols_by_node[target_node as usize] else {
            continue;
        };
        if source.symbols[source_symbol as usize].kind
            != target.symbols[target_symbol as usize].kind
        {
            continue;
        }
        *occurrence_votes[source_symbol as usize]
            .entry(target_symbol)
            .or_default() += 1;
    }
    let mut proposed_targets = vec![Vec::<u32>::new(); target.symbols.len()];
    let mut occurrence_targets = vec![None; source.symbols.len()];
    for (source_row, votes) in occurrence_votes.iter().enumerate() {
        if anchors[source_row].is_some() {
            continue;
        }
        if let [(target_row, count)] = votes.iter().collect::<Vec<_>>().as_slice() {
            if **count >= 2 && claimed_targets[**target_row as usize].is_none() {
                proposed_targets[**target_row as usize].push(source_row as u32);
            }
        }
    }
    for (target_row, sources) in proposed_targets.into_iter().enumerate() {
        if let [source_row] = sources.as_slice() {
            anchors[*source_row as usize] = Some(target_row as u32);
            occurrence_targets[*source_row as usize] = Some(target_row as u32);
        }
    }
    Ok(ExactRegionAnchors {
        targets: anchors,
        declaration_targets,
        region_targets,
        window_targets,
        window_units,
        occurrence_targets,
    })
}

/// Erased syntax is a candidate index, not alpha-equivalence. Before an exact
/// region maps declarations by preorder position, verify that every resolved
/// use follows that same declaration mapping. Captures must remain captures
/// and external bindings must form a bijection within the region.
struct RegionBindings<'a> {
    analysis: &'a Analysis,
    by_node: Vec<Option<u32>>,
}

impl<'a> RegionBindings<'a> {
    fn new(analysis: &'a Analysis) -> Self {
        let mut by_node = vec![None; analysis.nodes.len()];
        for (row, symbol) in analysis.symbols.iter().enumerate() {
            by_node[symbol.declaration_node as usize] = Some(row as u32);
        }
        for (reference, def_use) in analysis.references.iter().zip(&analysis.def_uses) {
            if let Some(symbol) = def_use.symbol {
                by_node[reference.node as usize] = Some(symbol);
            }
        }
        Self { analysis, by_node }
    }

    fn consistent_with(&self, target: &Self, source_row: u32, target_row: u32, size: u32) -> bool {
        let source_range = source_row..source_row + size;
        let target_range = target_row..target_row + size;
        let mut forward = HashMap::new();
        let mut reverse = HashMap::new();
        for offset in 0..size {
            let pair = (
                self.by_node[(source_row + offset) as usize],
                target.by_node[(target_row + offset) as usize],
            );
            let (left, right) = match pair {
                (Some(left), Some(right)) => (left, right),
                (None, None) => continue,
                _ => return false,
            };
            let source_declaration = self.analysis.symbols[left as usize].declaration_node;
            let target_declaration = target.analysis.symbols[right as usize].declaration_node;
            match (
                source_range.contains(&source_declaration),
                target_range.contains(&target_declaration),
            ) {
                (true, true)
                    if source_declaration - source_row == target_declaration - target_row => {}
                (false, false) => {}
                _ => return false,
            }
            if forward
                .insert(left, right)
                .is_some_and(|other| other != right)
                || reverse
                    .insert(right, left)
                    .is_some_and(|other| other != left)
            {
                return false;
            }
        }
        true
    }
}

/// Hash adaptive exact windows of three, five, or seven adjacent named
/// structural units. Physical lines are deliberately irrelevant: the units
/// are syntax siblings, so a minified one-line bundle and a sparsely formatted
/// source use the same boundary. Only the center subtree is mapped when a
/// complete window is globally unique in both artifacts.
fn normalized_structural_windows(
    analysis: &Analysis,
    digests: &[[u8; 32]],
    sizes: &[u32],
) -> HashMap<([u8; 32], u8), Vec<u32>> {
    let mut named_children = vec![Vec::<u32>::new(); analysis.nodes.len()];
    for (row, node) in analysis.nodes.iter().enumerate() {
        if node.flags & 1 != 0 {
            if let Some(parent) = node.parent {
                named_children[parent as usize].push(row as u32);
            }
        }
    }
    let mut windows = HashMap::<([u8; 32], u8), Vec<u32>>::new();
    for (parent_row, children) in named_children.iter().enumerate() {
        let parent_kind = analysis.strings[analysis.nodes[parent_row].kind as usize].as_bytes();
        if children.len() < 2 {
            continue;
        }
        for (center_index, center) in children.iter().copied().enumerate() {
            for radius in 1..=MAX_EXACT_WINDOW_RADIUS {
                let adds_left = center_index.checked_sub(radius).is_some();
                let adds_right = center_index
                    .checked_add(radius)
                    .is_some_and(|index| index < children.len());
                if radius > 1 && !adds_left && !adds_right {
                    continue;
                }
                let slots = (0..=(radius * 2))
                    .map(|position| {
                        let index = if position <= radius {
                            center_index.checked_sub(radius - position)
                        } else {
                            center_index.checked_add(position - radius)
                        }?;
                        children.get(index).copied()
                    })
                    .collect::<Vec<_>>();
                insert_normalized_structural_window(
                    analysis,
                    digests,
                    sizes,
                    &mut windows,
                    parent_kind,
                    center,
                    radius,
                    &slots,
                );
            }
        }
    }
    windows
}

#[allow(clippy::too_many_arguments)]
fn insert_normalized_structural_window(
    analysis: &Analysis,
    digests: &[[u8; 32]],
    sizes: &[u32],
    windows: &mut HashMap<([u8; 32], u8), Vec<u32>>,
    parent_kind: &[u8],
    center: u32,
    radius: usize,
    slots: &[Option<u32>],
) {
    let center_row = center as usize;
    let center_kind = analysis.strings[analysis.nodes[center_row].kind as usize].as_str();
    if sizes[center_row] < 2 || !exact_window_center_kind(center_kind) {
        return;
    }
    let has_boundary = slots.iter().any(Option::is_none);
    let present = slots.iter().flatten().copied().collect::<Vec<_>>();
    if present.len() < 2
        || (has_boundary
            && present
                .iter()
                .all(|row| digests[*row as usize] == digests[center_row]))
    {
        return;
    }
    let units = u8::try_from(radius * 2 + 1).expect("exact window radius is bounded");
    let mut hasher = Sha256::new();
    hasher.update(b"astdiff/normalized-structural-window/v3");
    hasher.update((parent_kind.len() as u64).to_le_bytes());
    hasher.update(parent_kind);
    hasher.update([units]);
    for &row in slots {
        match row {
            Some(row) => {
                hasher.update([1]);
                hasher.update(digests[row as usize]);
            }
            None => hasher.update([0]),
        }
    }
    windows
        .entry((hasher.finalize().into(), units))
        .or_default()
        .push(center);
}

struct NormalizedRegionFrame {
    row: u32,
    hasher: Sha256,
    size: u32,
    atom: Option<[u8; 32]>,
}

/// Imports have an external identity separate from their freely renamed local
/// alias. Keep the module and exported key even when an identifier plays both
/// roles (an unaliased named import). Raw escape differences conservatively
/// remain different; changing only the quote delimiter is harmless.
fn import_identities(analysis: &Analysis, source: &str) -> Result<Vec<Option<[u8; 32]>>> {
    let mut children = HashMap::<u32, Vec<u32>>::new();
    for (row, node) in analysis.nodes.iter().enumerate() {
        if node.flags & 3 != 1 {
            continue;
        }
        if let Some(parent) = node.parent {
            let kind = analysis.strings[analysis.nodes[parent as usize].kind as usize].as_str();
            if matches!(kind, "import_statement" | "import_specifier") {
                children.entry(parent).or_default().push(row as u32);
            }
        }
    }
    let token = |row: u32| -> Result<&str> {
        let node = &analysis.nodes[row as usize];
        let text = source
            .get(node.start_byte as usize..node.end_byte as usize)
            .ok_or_else(|| anyhow::anyhow!("import token exceeds source bytes"))?;
        if analysis.strings[node.kind as usize] == "string" {
            text.get(1..text.len().saturating_sub(1))
                .ok_or_else(|| anyhow::anyhow!("invalid import string span"))
        } else {
            Ok(text)
        }
    };
    analysis
        .symbols
        .iter()
        .map(|symbol| {
            if symbol.kind != AnalysisSymbolKind::Import {
                return Ok(None);
            }
            let mut row = symbol.declaration_node;
            let mut key = "default";
            let mut namespace = false;
            loop {
                let node = &analysis.nodes[row as usize];
                match analysis.strings[node.kind as usize].as_str() {
                    "import_specifier" => {
                        let imported = children
                            .get(&row)
                            .and_then(|rows| rows.first())
                            .ok_or_else(|| {
                                anyhow::anyhow!("import specifier has no external key")
                            })?;
                        key = token(*imported)?;
                    }
                    "namespace_import" => namespace = true,
                    "import_statement" => {
                        let module = children
                            .get(&row)
                            .and_then(|rows| {
                                rows.iter().find(|child| {
                                    analysis.strings[analysis.nodes[**child as usize].kind as usize]
                                        == "string"
                                })
                            })
                            .ok_or_else(|| anyhow::anyhow!("import has no module string"))?;
                        let mut hasher = Sha256::new();
                        hasher.update(b"astdiff/import-identity/v1");
                        hash_optional_string(&mut hasher, Some(token(*module)?));
                        hasher.update([u8::from(namespace)]);
                        hash_optional_string(&mut hasher, (!namespace).then_some(key));
                        return Ok(Some(hasher.finalize().into()));
                    }
                    _ => {}
                }
                let Some(parent) = node.parent else {
                    return Ok(None);
                };
                row = parent;
            }
        })
        .collect()
}

#[cfg(test)]
fn normalized_subtree_fingerprints(
    analysis: &Analysis,
    source: &str,
) -> Result<(Vec<[u8; 32]>, Vec<u32>)> {
    let imports = import_identities(analysis, source)?;
    normalized_subtree_fingerprints_with_imports(analysis, source, &imports)
}

fn normalized_subtree_fingerprints_with_imports(
    analysis: &Analysis,
    source: &str,
    imports: &[Option<[u8; 32]>],
) -> Result<(Vec<[u8; 32]>, Vec<u32>)> {
    normalized_subtree_fingerprints_mode(analysis, source, imports, false)
}

/// Only the complete AST expression !0/!1 is an alias for a Boolean atom.
/// Identifier `undefined`, property names, strings and arbitrary unary
/// expressions retain their exact token evidence.
fn canonical_boolean_atom(analysis: &Analysis, source: &str, row: usize) -> Option<&'static str> {
    let node = &analysis.nodes[row];
    if analysis.strings[node.kind as usize] != "unary_expression" {
        return None;
    }
    let token = source.get(node.start_byte as usize..node.end_byte as usize)?;
    let mut bytes = token.bytes().filter(|byte| !byte.is_ascii_whitespace());
    match (bytes.next(), bytes.next(), bytes.next()) {
        (Some(b'!'), Some(b'0'), None) => Some("true"),
        (Some(b'!'), Some(b'1'), None) => Some("false"),
        _ => None,
    }
}

fn normalized_subtree_fingerprints_mode(
    analysis: &Analysis,
    source: &str,
    imports: &[Option<[u8; 32]>],
    canonical_booleans: bool,
) -> Result<(Vec<[u8; 32]>, Vec<u32>)> {
    if digest_source(source) != analysis.source_digest {
        bail!("normalized subtree source bytes do not match the analysis");
    }
    let bindings = RegionBindings::new(analysis).by_node;
    let mut has_children = vec![false; analysis.nodes.len()];
    let mut named_child_counts = vec![0u32; analysis.nodes.len()];
    for node in &analysis.nodes {
        if let Some(parent) = node.parent {
            has_children[parent as usize] = true;
            named_child_counts[parent as usize] += u32::from(node.flags & 3 == 1);
        }
    }

    let bytes = source.as_bytes();
    let mut digests = vec![[0u8; 32]; analysis.nodes.len()];
    let mut sizes = vec![0u32; analysis.nodes.len()];
    let mut stack = Vec::<NormalizedRegionFrame>::new();
    for (row, node) in analysis.nodes.iter().enumerate() {
        while stack.last().map(|frame| frame.row) != node.parent {
            finalize_normalized_region(&mut stack, &mut digests, &mut sizes)?;
        }
        let kind = analysis.strings[node.kind as usize].as_bytes();
        let mut hasher = Sha256::new();
        hasher.update((kind.len() as u64).to_le_bytes());
        hasher.update(kind);
        hasher.update([node.flags]);
        if !has_children[row] {
            let external_key = matches!(
                kind,
                b"shorthand_property_identifier" | b"shorthand_property_identifier_pattern"
            ) || node.parent.is_some_and(|parent| {
                matches!(
                    analysis.strings[analysis.nodes[parent as usize].kind as usize].as_str(),
                    "import_specifier" | "export_specifier"
                ) && named_child_counts[parent as usize] == 1
            });
            if bindings[row].is_some() && !external_key {
                hasher.update(b"astdiff/erased-binding/v1");
            } else {
                let start = usize::try_from(node.start_byte)?;
                let end = usize::try_from(node.end_byte)?;
                let token = bytes
                    .get(start..end)
                    .ok_or_else(|| anyhow::anyhow!("syntax token span exceeds source bytes"))?;
                hasher.update((token.len() as u64).to_le_bytes());
                hasher.update(token);
            }
            if let Some(identity) = bindings[row].and_then(|symbol| imports[symbol as usize]) {
                hasher.update(identity);
            }
        }
        stack.push(NormalizedRegionFrame {
            row: row as u32,
            hasher,
            size: 1,
            atom: canonical_booleans
                .then(|| canonical_boolean_atom(analysis, source, row))
                .flatten()
                .map(|literal| {
                    let mut hasher = Sha256::new();
                    hasher.update((literal.len() as u64).to_le_bytes());
                    hasher.update(literal.as_bytes());
                    hasher.update([node.flags]);
                    hasher.update((literal.len() as u64).to_le_bytes());
                    hasher.update(literal.as_bytes());
                    hasher.finalize().into()
                }),
        });
    }
    while !stack.is_empty() {
        finalize_normalized_region(&mut stack, &mut digests, &mut sizes)?;
    }
    Ok((digests, sizes))
}

fn finalize_normalized_region(
    stack: &mut Vec<NormalizedRegionFrame>,
    digests: &mut [[u8; 32]],
    sizes: &mut [u32],
) -> Result<()> {
    let frame = stack.pop().expect("normalized region stack is not empty");
    let digest: [u8; 32] = frame.atom.unwrap_or_else(|| frame.hasher.finalize().into());
    let size = if frame.atom.is_some() { 1 } else { frame.size };
    digests[frame.row as usize] = digest;
    sizes[frame.row as usize] = size;
    if let Some(parent) = stack.last_mut() {
        parent.hasher.update(digest);
        parent.size = parent
            .size
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("normalized syntax subtree is too large"))?;
    }
    Ok(())
}

fn exact_region_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "generator_function_declaration"
            | "generator_function"
            | "method_definition"
            | "class_declaration"
            | "class"
            | "import_statement"
            | "variable_declarator"
            | "expression_statement"
            | "return_statement"
            | "throw_statement"
            | "if_statement"
            | "switch_statement"
            | "switch_case"
            | "for_statement"
            | "for_in_statement"
            | "while_statement"
            | "do_statement"
            | "try_statement"
            | "catch_clause"
            | "finally_clause"
    )
}

fn exact_window_center_kind(kind: &str) -> bool {
    exact_region_kind(kind) || kind == "lexical_declaration"
}

fn finalize_shape(
    stack: &mut Vec<ShapeFrame>,
    digests: &mut [[u8; 32]],
    simhashes: &mut [u64],
    sizes: &mut [u32],
) -> Result<()> {
    let frame = stack.pop().expect("shape stack is not empty");
    let digest: [u8; 32] = frame.hasher.finalize().into();
    let simhash = votes_to_simhash(&frame.votes);
    digests[frame.row as usize] = digest;
    simhashes[frame.row as usize] = simhash;
    sizes[frame.row as usize] = frame.size;
    if let Some(parent) = stack.last_mut() {
        parent.hasher.update(digest);
        parent.size = parent
            .size
            .checked_add(frame.size)
            .ok_or_else(|| anyhow::anyhow!("syntax subtree is too large"))?;
        for (target, source) in parent.votes.iter_mut().zip(frame.votes) {
            *target = target.saturating_add(source);
        }
    }
    Ok(())
}

fn compatible(source: &ContextFingerprint, target: &ContextFingerprint, max_ratio: u32) -> bool {
    if source.kind_class != target.kind_class
        || source.scope_kind != target.scope_kind
        || !same_import_interface(source, target)
    {
        return false;
    }
    compatible_size(source, target, max_ratio)
}

fn compatible_across_owner_levels(
    source: &ContextFingerprint,
    target: &ContextFingerprint,
    max_ratio: u32,
) -> bool {
    source.kind_class == target.kind_class
        && same_import_interface(source, target)
        && compatible_size(source, target, max_ratio)
}

fn same_import_interface(source: &ContextFingerprint, target: &ContextFingerprint) -> bool {
    if source.symbol_kind == AnalysisSymbolKind::Import
        || target.symbol_kind == AnalysisSymbolKind::Import
    {
        // Analysis-only inputs do not retain the module/API tokens. A local
        // alias or structural shape cannot establish an import's identity.
        source.symbol_kind == target.symbol_kind
            && source.import_identity.is_some()
            && source.import_identity == target.import_identity
    } else {
        true
    }
}

fn compatible_size(
    source: &ContextFingerprint,
    target: &ContextFingerprint,
    max_ratio: u32,
) -> bool {
    let small = source.subtree_size.min(target.subtree_size).max(1);
    let large = source.subtree_size.max(target.subtree_size);
    large <= small.saturating_mul(max_ratio)
}

fn score_pair(
    source: &ContextFingerprint,
    target: &ContextFingerprint,
    exact: ExactPairEvidence,
    occurrence_bps: Option<u32>,
    anchored_target_owner: Option<OwnerAnchor>,
    anchor_window: Option<AnchorWindow>,
) -> CandidateScore {
    let shape = hamming_similarity(source.shape_simhash, target.shape_simhash);
    let context = hamming_similarity(source.context_simhash, target.context_simhash);
    let roles = histogram_similarity(&source.roles, &target.roles);
    let size = ratio_similarity(source.subtree_size, target.subtree_size);
    let depth_delta = source.scope_depth.abs_diff(target.scope_depth).min(8);
    let scope = SCORE_SCALE.saturating_sub(depth_delta * 1_250);
    let shared = intersection_count(&source.rare_features, &target.rare_features) as u32;
    let exact_shape = source.shape_digest == target.shape_digest;
    let structural_score = (shape as u64 * 45
        + context as u64 * 20
        + roles as u64 * 15
        + size as u64 * 10
        + scope as u64 * 10)
        / 100;
    // Approximate occurrence evidence may rank fuzzy candidates, but it must
    // never weaken a unique exact/source-map anchor and let a fuzzy rival
    // displace it at the target. Keep the evidence in the report for audit.
    let occurrence_adjusted_score = if exact.unique || exact.source_map {
        structural_score
    } else {
        occurrence_bps.map_or(structural_score, |occurrence| {
            let disagreement = u64::from(SCORE_SCALE.saturating_sub(occurrence));
            structural_score
                .saturating_sub(disagreement * u64::from(OCCURRENCE_PENALTY_PERCENT) / 100)
        })
    };
    let anchored_owner_match =
        anchored_target_owner.map(|expected| target.owner_symbol == Some(expected.target));
    let anchored_owner_exact = anchored_target_owner.map(|anchor| anchor.exact);
    let anchored_owner_strong = anchored_target_owner.map(|anchor| anchor.strong);
    let binding_position_bps = anchored_target_owner.map(|_| binding_position(source, target));
    let anchor_window_match = anchor_window.map(|window| {
        target
            .top_level_ordinal
            .is_some_and(|ordinal| ordinal > window.target_left && ordinal < window.target_right)
    });
    let anchor_position_bps = anchor_window.map(|window| anchor_position(source, target, window));
    let normalized_content = normalized_content_similarity(
        source.normalized_content_features.as_deref(),
        target.normalized_content_features.as_deref(),
    );
    let boolean_content = (source.boolean_content_features.is_some()
        || target.boolean_content_features.is_some())
    .then(|| {
        normalized_content_similarity(
            source
                .boolean_content_features
                .as_deref()
                .or(source.normalized_content_features.as_deref()),
            target
                .boolean_content_features
                .as_deref()
                .or(target.normalized_content_features.as_deref()),
        )
    })
    .flatten();
    // Keep raw anchors and their declaration paths intact. Equivalent Boolean
    // spellings can reduce a fuzzy disagreement penalty, never create an
    // exact region or erase the original evidence channel.
    let effective_content = normalized_content
        .into_iter()
        .chain(boolean_content)
        .max_by_key(|pair| pair.0);
    let base_score = if exact.unique || exact.source_map {
        occurrence_adjusted_score
    } else {
        effective_content.map_or(occurrence_adjusted_score, |(similarity, _)| {
            let disagreement = u64::from(SCORE_SCALE.saturating_sub(similarity));
            occurrence_adjusted_score
                .saturating_sub(disagreement * u64::from(NORMALIZED_CONTENT_PENALTY_PERCENT) / 100)
        })
    };
    let score = if exact.unique || exact.source_map {
        base_score
    } else {
        match (
            anchored_owner_match,
            binding_position_bps,
            anchor_window_match,
            anchor_position_bps,
        ) {
            (Some(true), Some(position), _, _)
                if anchored_owner_exact == Some(true)
                    || (anchored_owner_strong == Some(true)
                        && source.symbol_kind == AnalysisSymbolKind::Parameter
                        && target.symbol_kind == AnalysisSymbolKind::Parameter
                        && position == SCORE_SCALE
                        && source.semantic_container_kind_count
                            == target.semantic_container_kind_count)
                    || exact_shape
                    || strong_normalized_content(normalized_content) =>
            {
                let neighborhood = (SCORE_SCALE as u64 * 20 + position as u64 * 80) / 100;
                (base_score * 55 + neighborhood * 45) / 100
            }
            (Some(_), Some(_), _, _) => base_score * 55 / 100,
            (None, None, Some(true), Some(position)) => {
                (base_score * 60 + position as u64 * 40) / 100
            }
            (None, None, Some(false), Some(_)) => base_score * 55 / 100,
            _ => base_score,
        }
    };
    CandidateScore {
        source: source.symbol_row,
        target: target.symbol_row,
        score: score as u32,
        exact_unique: exact.unique,
        source_map_unique: exact.source_map,
        evidence: MatchEvidence {
            exact_shape,
            shape_bps: shape,
            context_bps: context,
            roles_bps: roles,
            occurrence_bps,
            occurrence_window_bps: None,
            interface_occurrence_anchor_match: None,
            interface_occurrence_source_margin_bps: None,
            interface_occurrence_target_margin_bps: None,
            normalized_content_bps: normalized_content.map(|(similarity, _)| similarity),
            boolean_content_bps: boolean_content.map(|(similarity, _)| similarity),
            shared_boolean_features: boolean_content.map(|(_, shared)| shared),
            use_witness_bps: None,
            shared_use_witnesses: None,
            use_witnesses_incomplete: None,
            shared_normalized_features: normalized_content.map(|(_, shared)| shared),
            normalized_content_anchor_match: None,
            normalized_content_source_margin_bps: None,
            normalized_content_target_margin_bps: None,
            normalized_container_match: None,
            normalized_container_source_margin_bps: None,
            normalized_container_target_margin_bps: None,
            container_position_bps: None,
            size_bps: size,
            scope_bps: scope,
            shared_rare_features: shared,
            occurrence_neighborhood_anchor_match: None,
            occurrence_neighborhood_source_margin_bps: None,
            occurrence_neighborhood_target_margin_bps: None,
            exact_region_match: exact.region.then_some(true),
            exact_owner_local_match: exact.owner_local.then_some(true),
            exact_scope_local_match: exact.scope_local.then_some(true),
            exact_window_match: exact.window.then_some(true),
            exact_window_units: exact.window_units,
            occurrence_consensus_match: exact.occurrence_consensus.then_some(true),
            promoted_owner_match: None,
            promoted_owner_source_margin_bps: None,
            promoted_owner_target_margin_bps: None,
            source_map_origin_match: source
                .source_map_origin
                .zip(target.source_map_origin)
                .map(|(left, right)| left == right),
            anchored_owner_match,
            anchored_owner_exact,
            anchored_owner_strong,
            binding_position_bps,
            anchor_window_match,
            anchor_position_bps,
        },
    }
}

fn binding_position(source: &ContextFingerprint, target: &ContextFingerprint) -> u32 {
    let ordinal = SCORE_SCALE.saturating_sub(
        source
            .owner_ordinal
            .abs_diff(target.owner_ordinal)
            .saturating_mul(2_000),
    );
    if source.binding_path == target.binding_path {
        return ordinal;
    }
    let shared = source
        .binding_path
        .iter()
        .zip(&target.binding_path)
        .take_while(|(left, right)| left == right)
        .count() as u32;
    let longest = source
        .binding_path
        .len()
        .max(target.binding_path.len())
        .max(1) as u32;
    let path = shared.saturating_mul(SCORE_SCALE) / longest;
    ((path as u64 * 70 + ordinal as u64 * 30) / 100) as u32
}

fn anchor_position(
    source: &ContextFingerprint,
    target: &ContextFingerprint,
    window: AnchorWindow,
) -> u32 {
    let Some(source_ordinal) = source.top_level_ordinal else {
        return 0;
    };
    let Some(target_ordinal) = target.top_level_ordinal else {
        return 0;
    };
    let source_width = window.source_right.saturating_sub(window.source_left);
    let target_width = window.target_right.saturating_sub(window.target_left);
    if source_width == 0 || target_width == 0 {
        return 0;
    }
    let source_offset = source_ordinal.saturating_sub(window.source_left);
    let target_offset = target_ordinal.saturating_sub(window.target_left);
    let denominator = source_width as u64 * target_width as u64;
    let left = source_offset as u64 * target_width as u64;
    let right = target_offset as u64 * source_width as u64;
    let delta = left.abs_diff(right).min(denominator);
    SCORE_SCALE.saturating_sub((delta * SCORE_SCALE as u64 / denominator) as u32)
}

fn empty_record(
    source: &Analysis,
    row: usize,
    decision: MatchDecision,
    candidates_truncated: bool,
) -> SymbolMatch {
    SymbolMatch {
        source_row: row as u32,
        source_symbol_id: source.symbols[row].id.to_hex(),
        target_row: None,
        target_symbol_id: None,
        decision,
        confidence: ConfidenceTier::Low,
        score_bps: 0,
        source_margin_bps: 0,
        target_margin_bps: 0,
        candidate_count: 0,
        candidates_truncated,
        evidence: None,
    }
}

fn confidence_tier(
    candidate: &CandidateScore,
    source_margin: u32,
    target_margin: u32,
    grounded_anchor: bool,
) -> ConfidenceTier {
    if candidate.exact_unique || candidate.source_map_unique {
        ConfidenceTier::Exact
    } else if grounded_anchor
        || (candidate.score >= 8_500 && source_margin >= 1_500 && target_margin >= 1_500)
    {
        ConfidenceTier::High
    } else if candidate.score >= 7_200 && source_margin >= 700 && target_margin >= 700 {
        ConfidenceTier::Medium
    } else {
        ConfidenceTier::Low
    }
}

fn symbol_kind_class(kind: AnalysisSymbolKind) -> u8 {
    match kind {
        AnalysisSymbolKind::Var | AnalysisSymbolKind::Let | AnalysisSymbolKind::Const => 1,
        AnalysisSymbolKind::Function => 2,
        AnalysisSymbolKind::Parameter | AnalysisSymbolKind::Catch => 3,
        AnalysisSymbolKind::Class => 4,
        AnalysisSymbolKind::Import => 5,
    }
}

fn feature_hash(parts: &[&[u8]]) -> u64 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("eight-byte digest prefix"))
}

#[cfg(test)]
fn symbol_occurrence_fingerprints(
    analysis: &Analysis,
    source_text: Option<&str>,
) -> Result<Vec<SymbolOccurrenceFingerprint>> {
    let fingerprints = SyntaxFingerprints::build(analysis, source_text)?;
    symbol_occurrence_fingerprints_cached(analysis, &fingerprints)
}

fn symbol_occurrence_fingerprints_cached(
    analysis: &Analysis,
    fingerprints: &SyntaxFingerprints,
) -> Result<Vec<SymbolOccurrenceFingerprint>> {
    let subtree_sizes = &fingerprints.shapes.2;
    let normalized_digests = fingerprints
        .normalized
        .as_ref()
        .map(|(digests, _)| digests.as_slice());
    let mut children = vec![Vec::<u32>::new(); analysis.nodes.len()];
    for (row, node) in analysis.nodes.iter().enumerate() {
        if let Some(parent) = node.parent {
            children[parent as usize].push(row as u32);
        }
    }

    analysis
        .symbols
        .iter()
        .map(|symbol| {
            let start = symbol.reference_first as usize;
            let end = start
                .checked_add(symbol.reference_count as usize)
                .ok_or_else(|| anyhow::anyhow!("symbol reference range overflows"))?;
            let mut occurrences = Vec::with_capacity(symbol.reference_count as usize);
            for reference in &analysis.references[start..end] {
                let mut path_features = Vec::new();
                let mut neighborhood_features = Vec::new();
                let mut normalized_local_features = Vec::new();
                let mut normalized_window_features = Vec::new();
                let mut immediate_parent = 0;
                let mut immediate_ordinal = 0;

                let mut current = reference.node;
                for depth in 0..OCCURRENCE_ANCESTOR_DEPTH {
                    let node = &analysis.nodes[current as usize];
                    let Some(parent_row) = node.parent else { break };
                    let parent = &analysis.nodes[parent_row as usize];
                    let parent_kind = analysis.strings[parent.kind as usize].as_bytes();
                    let ordinal = node.child_ordinal.to_le_bytes();
                    if depth == 0 {
                        immediate_parent = feature_hash(&[b"occurrence-parent-kind", parent_kind]);
                        immediate_ordinal = node.child_ordinal;
                    }
                    path_features.push(feature_hash(&[
                        b"occurrence-parent",
                        &[depth as u8],
                        parent_kind,
                    ]));
                    path_features.push(feature_hash(&[
                        b"occurrence-ordinal",
                        &[depth as u8],
                        &ordinal,
                    ]));
                    path_features.push(feature_hash(&[
                        b"occurrence-path",
                        &[depth as u8],
                        parent_kind,
                        &ordinal,
                    ]));

                    let siblings = &children[parent_row as usize];
                    let position = node.child_ordinal as usize;
                    if siblings.get(position).copied() != Some(current) {
                        bail!("analysis child ordinals are not contiguous");
                    }
                    for distance in 1..=OCCURRENCE_SIBLING_RADIUS {
                        if let Some(left_position) = position.checked_sub(distance) {
                            push_occurrence_sibling_feature(
                                analysis,
                                subtree_sizes,
                                &children,
                                &mut neighborhood_features,
                                &mut normalized_local_features,
                                &mut normalized_window_features,
                                normalized_digests,
                                depth,
                                b"left",
                                distance,
                                siblings[left_position],
                            );
                        }
                        if let Some(&right_row) = siblings.get(position + distance) {
                            push_occurrence_sibling_feature(
                                analysis,
                                subtree_sizes,
                                &children,
                                &mut neighborhood_features,
                                &mut normalized_local_features,
                                &mut normalized_window_features,
                                normalized_digests,
                                depth,
                                b"right",
                                distance,
                                right_row,
                            );
                        }
                    }
                    current = parent_row;
                }

                path_features.sort_unstable();
                path_features.dedup();
                neighborhood_features.sort_unstable();
                neighborhood_features.dedup();
                normalized_local_features.sort_unstable();
                normalized_local_features.dedup();
                normalized_window_features.sort_unstable();
                normalized_window_features.dedup();
                occurrences.push(OccurrenceFingerprint {
                    role: reference.role as u8,
                    immediate_parent,
                    immediate_ordinal,
                    path_features,
                    neighborhood_features,
                    normalized_local_features,
                    normalized_window_features,
                });
            }
            let interface_signatures = occurrences
                .iter()
                .map(|occurrence| &occurrence.normalized_local_features)
                .filter(|signature| !signature.is_empty())
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if occurrences.len() > MAX_OCCURRENCE_FINGERPRINTS {
                let last = occurrences.len() - 1;
                occurrences = (0..MAX_OCCURRENCE_FINGERPRINTS)
                    .map(|slot| {
                        let index = slot * last / (MAX_OCCURRENCE_FINGERPRINTS - 1);
                        occurrences[index].clone()
                    })
                    .collect();
            }
            Ok(SymbolOccurrenceFingerprint {
                interface_signatures,
                occurrence_count: occurrences.len() as u32,
                occurrences,
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn push_occurrence_sibling_feature(
    analysis: &Analysis,
    subtree_sizes: &[u32],
    children: &[Vec<u32>],
    features: &mut Vec<u64>,
    normalized_local_features: &mut Vec<u64>,
    normalized_features: &mut Vec<u64>,
    normalized_digests: Option<&[[u8; 32]]>,
    depth: usize,
    direction: &[u8],
    distance: usize,
    sibling_row: u32,
) {
    let sibling = &analysis.nodes[sibling_row as usize];
    let kind = analysis.strings[sibling.kind as usize].as_bytes();
    let size_bucket = size_bucket(subtree_sizes[sibling_row as usize]);
    features.push(feature_hash(&[
        b"occurrence-sibling-kind",
        &[depth as u8],
        direction,
        &[distance as u8],
        kind,
    ]));
    if let Some(digests) = normalized_digests {
        let normalized = feature_hash(&[
            b"occurrence-sibling-normalized",
            &[depth as u8],
            direction,
            &[distance as u8],
            &digests[sibling_row as usize],
        ]);
        normalized_features.push(normalized);
        if depth == 0 {
            normalized_local_features.push(normalized);
        }
    }
    features.push(feature_hash(&[
        b"occurrence-sibling-size",
        &[depth as u8],
        direction,
        &[distance as u8],
        &[size_bucket],
    ]));
    for (child_ordinal, child_row) in children[sibling_row as usize].iter().take(8).enumerate() {
        let child = &analysis.nodes[*child_row as usize];
        let child_kind = analysis.strings[child.kind as usize].as_bytes();
        features.push(feature_hash(&[
            b"occurrence-sibling-child",
            &[depth as u8],
            direction,
            &[distance as u8],
            &[child_ordinal as u8],
            child_kind,
        ]));
    }
}

fn occurrence_similarity(
    left: &SymbolOccurrenceFingerprint,
    right: &SymbolOccurrenceFingerprint,
) -> u32 {
    occurrence_similarities(left, right).0
}

fn occurrence_similarities(
    left: &SymbolOccurrenceFingerprint,
    right: &SymbolOccurrenceFingerprint,
) -> (u32, Option<u32>) {
    if left.occurrence_count == 0 || right.occurrence_count == 0 {
        return (0, None);
    }
    let weights = left
        .occurrences
        .iter()
        .map(|left_occurrence| {
            right
                .occurrences
                .iter()
                .map(|right_occurrence| {
                    occurrence_pair_similarity(left_occurrence, right_occurrence)
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let pairs = maximum_weight_assignment_pairs(&weights);
    let denominator = u64::from(left.occurrence_count.max(right.occurrence_count));
    let matched_score = pairs
        .iter()
        .map(|(row, column)| u64::from(weights[*row][*column]))
        .sum::<u64>();
    let structural = (matched_score / denominator) as u32;
    let has_normalized_windows = left
        .occurrences
        .iter()
        .any(|occurrence| !occurrence.normalized_window_features.is_empty())
        && right
            .occurrences
            .iter()
            .any(|occurrence| !occurrence.normalized_window_features.is_empty());
    let window = has_normalized_windows.then(|| {
        let matched_score = pairs
            .iter()
            .map(|(row, column)| {
                u64::from(feature_set_similarity(
                    &left.occurrences[*row].normalized_window_features,
                    &right.occurrences[*column].normalized_window_features,
                ))
            })
            .sum::<u64>();
        (matched_score / denominator) as u32
    });
    (structural, window)
}

fn occurrence_pair_similarity(left: &OccurrenceFingerprint, right: &OccurrenceFingerprint) -> u32 {
    let role = u32::from(left.role == right.role) * 500;
    let parent = u32::from(left.immediate_parent == right.immediate_parent) * 1_000;
    let ordinal = u32::from(left.immediate_ordinal == right.immediate_ordinal) * 3_500;
    let path =
        feature_set_similarity(&left.path_features, &right.path_features) * 2_500 / SCORE_SCALE;
    let neighborhood =
        feature_set_similarity(&left.neighborhood_features, &right.neighborhood_features) * 2_500
            / SCORE_SCALE;
    role + parent + ordinal + path + neighborhood
}

fn feature_set_similarity(left: &[u64], right: &[u64]) -> u32 {
    let (mut left_index, mut right_index) = (0, 0);
    let (mut intersection, mut union) = (0u64, 0u64);
    while left_index < left.len() && right_index < right.len() {
        match left[left_index].cmp(&right[right_index]) {
            std::cmp::Ordering::Less => {
                union += 1;
                left_index += 1;
            }
            std::cmp::Ordering::Greater => {
                union += 1;
                right_index += 1;
            }
            std::cmp::Ordering::Equal => {
                intersection += 1;
                union += 1;
                left_index += 1;
                right_index += 1;
            }
        }
    }
    union += (left.len() - left_index + right.len() - right_index) as u64;
    intersection
        .saturating_mul(u64::from(SCORE_SCALE))
        .checked_div(union)
        .map_or(0, |score| score as u32)
}

/// Exact maximum-weight bipartite assignment, with zero-weight dummy rows or
/// columns for unmatched occurrences. This keeps the experiment honest when
/// occurrences move or reorder; a greedy pairing can discard the best global
/// explanation.
#[cfg(test)]
fn maximum_weight_assignment(weights: &[Vec<u32>]) -> u64 {
    maximum_weight_assignment_pairs(weights)
        .iter()
        .map(|(row, column)| u64::from(weights[*row][*column]))
        .sum()
}

fn maximum_weight_assignment_pairs(weights: &[Vec<u32>]) -> Vec<(usize, usize)> {
    let row_count = weights.len();
    let column_count = weights.first().map_or(0, Vec::len);
    let size = row_count.max(column_count);
    if size == 0 {
        return Vec::new();
    }

    let mut row_potential = vec![0i64; size + 1];
    let mut column_potential = vec![0i64; size + 1];
    let mut matched_row = vec![0usize; size + 1];
    let mut predecessor = vec![0usize; size + 1];
    for row in 1..=size {
        matched_row[0] = row;
        let mut column = 0usize;
        let mut minimum = vec![i64::MAX; size + 1];
        let mut used = vec![false; size + 1];
        loop {
            used[column] = true;
            let active_row = matched_row[column];
            let mut delta = i64::MAX;
            let mut next_column = 0usize;
            for candidate_column in 1..=size {
                if used[candidate_column] {
                    continue;
                }
                let weight = if active_row <= row_count && candidate_column <= column_count {
                    weights[active_row - 1][candidate_column - 1]
                } else {
                    0
                };
                let cost = i64::from(SCORE_SCALE - weight)
                    - row_potential[active_row]
                    - column_potential[candidate_column];
                if cost < minimum[candidate_column] {
                    minimum[candidate_column] = cost;
                    predecessor[candidate_column] = column;
                }
                if minimum[candidate_column] < delta {
                    delta = minimum[candidate_column];
                    next_column = candidate_column;
                }
            }
            for candidate_column in 0..=size {
                if used[candidate_column] {
                    row_potential[matched_row[candidate_column]] += delta;
                    column_potential[candidate_column] -= delta;
                } else {
                    minimum[candidate_column] -= delta;
                }
            }
            column = next_column;
            if matched_row[column] == 0 {
                break;
            }
        }
        loop {
            let previous = predecessor[column];
            matched_row[column] = matched_row[previous];
            column = previous;
            if column == 0 {
                break;
            }
        }
    }

    (1..=size)
        .filter_map(|column| {
            let row = matched_row[column];
            (row > 0 && row <= row_count && column <= column_count).then_some((row - 1, column - 1))
        })
        .collect()
}

fn votes_for(feature: u64) -> [i32; 64] {
    let mut votes = [0i32; 64];
    for (bit, vote) in votes.iter_mut().enumerate() {
        *vote = if feature & (1u64 << bit) == 0 { -1 } else { 1 };
    }
    votes
}

fn simhash(features: impl Iterator<Item = u64>) -> u64 {
    let mut votes = [0i32; 64];
    for feature in features {
        for (target, source) in votes.iter_mut().zip(votes_for(feature)) {
            *target = target.saturating_add(source);
        }
    }
    votes_to_simhash(&votes)
}

fn votes_to_simhash(votes: &[i32; 64]) -> u64 {
    votes.iter().enumerate().fold(0u64, |output, (bit, vote)| {
        output | (u64::from(*vote >= 0) << bit)
    })
}

fn simhash_band(value: u64, band: usize) -> u16 {
    ((value >> (band * 16)) & 0xffff) as u16
}

fn hamming_similarity(left: u64, right: u64) -> u32 {
    SCORE_SCALE - (left ^ right).count_ones() * SCORE_SCALE / 64
}

fn histogram_similarity(left: &[u32; 6], right: &[u32; 6]) -> u32 {
    let intersection = left.iter().zip(right).map(|(a, b)| a.min(b)).sum::<u32>();
    let union = left.iter().zip(right).map(|(a, b)| a.max(b)).sum::<u32>();
    u64::from(intersection)
        .saturating_mul(u64::from(SCORE_SCALE))
        .checked_div(u64::from(union))
        .map_or(SCORE_SCALE, |value| value as u32)
}

fn ratio_similarity(left: u32, right: u32) -> u32 {
    let small = left.min(right).max(1);
    let large = left.max(right).max(1);
    small * SCORE_SCALE / large
}

fn normalized_content_similarity(
    left: Option<&[[u8; 32]]>,
    right: Option<&[[u8; 32]]>,
) -> Option<(u32, u32)> {
    let (left, right) = left.zip(right)?;
    let mut left_index = 0;
    let mut right_index = 0;
    let mut shared = 0u32;
    while left_index < left.len() && right_index < right.len() {
        match left[left_index].cmp(&right[right_index]) {
            std::cmp::Ordering::Less => left_index += 1,
            std::cmp::Ordering::Greater => right_index += 1,
            std::cmp::Ordering::Equal => {
                shared = shared.saturating_add(1);
                left_index += 1;
                right_index += 1;
            }
        }
    }
    let denominator = left.len().min(right.len());
    if denominator == 0 {
        return None;
    }
    let similarity = u32::try_from(
        u64::from(shared) * u64::from(SCORE_SCALE) / u64::try_from(denominator).ok()?,
    )
    .ok()?;
    Some((similarity, shared))
}

fn intersection_count(left: &[u64], right: &[u64]) -> usize {
    let (mut i, mut j, mut count) = (0, 0, 0);
    while i < left.len() && j < right.len() {
        match left[i].cmp(&right[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                count += 1;
                i += 1;
                j += 1;
            }
        }
    }
    count
}

fn size_bucket(size: u32) -> u8 {
    (u32::BITS - size.max(1).leading_zeros() - 1) as u8
}

fn neighboring_size_buckets(size: u32) -> BTreeSet<u8> {
    let bucket = size_bucket(size);
    [bucket.saturating_sub(1), bucket, bucket.saturating_add(1)]
        .into_iter()
        .collect()
}

fn bounded_nearby_rows<'a>(
    rows: &'a [u32],
    contexts: &[ContextFingerprint],
    size: u32,
    limit: usize,
) -> Vec<&'a u32> {
    if rows.len() <= limit {
        return rows.iter().collect();
    }
    let split = rows.partition_point(|row| contexts[*row as usize].subtree_size <= size);
    let (mut left, mut right) = (split.checked_sub(1), split);
    let mut output = Vec::with_capacity(limit);
    while output.len() < limit && (left.is_some() || right < rows.len()) {
        let take_left = match (left, rows.get(right)) {
            (Some(left_row), Some(right_row)) => {
                let left_size = contexts[rows[left_row] as usize].subtree_size;
                let right_size = contexts[*right_row as usize].subtree_size;
                size.abs_diff(left_size) <= size.abs_diff(right_size)
            }
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if take_left {
            let index = left.expect("left index exists");
            output.push(&rows[index]);
            left = index.checked_sub(1);
        } else {
            output.push(&rows[right]);
            right += 1;
        }
    }
    output
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn validate_digest(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("expected a lowercase 256-bit hexadecimal value");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::JsParser;

    fn analysis(source: &str) -> Analysis {
        let mut parser = JsParser::new().unwrap();
        let tree = parser.parse(source).unwrap();
        Analysis::from_javascript(source, &tree).unwrap()
    }

    fn symbol_row(analysis: &Analysis, name: &str) -> usize {
        analysis
            .symbols
            .iter()
            .position(|symbol| analysis.strings[symbol.name as usize] == name)
            .unwrap_or_else(|| panic!("missing symbol {name}"))
    }

    fn owner_anchor(target: u32, exact: bool, strong: bool) -> OwnerAnchor {
        OwnerAnchor {
            target,
            exact,
            strong,
            source_margin_bps: SCORE_SCALE,
            target_margin_bps: SCORE_SCALE,
        }
    }

    fn occurrence_score(
        source: &Analysis,
        source_name: &str,
        target: &Analysis,
        target_name: &str,
    ) -> u32 {
        let source_fingerprints = symbol_occurrence_fingerprints(source, None).unwrap();
        let target_fingerprints = symbol_occurrence_fingerprints(target, None).unwrap();
        occurrence_similarity(
            &source_fingerprints[symbol_row(source, source_name)],
            &target_fingerprints[symbol_row(target, target_name)],
        )
    }

    fn occurrence_window_score(
        source_text: &str,
        source_name: &str,
        target_text: &str,
        target_name: &str,
    ) -> u32 {
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_fingerprints =
            symbol_occurrence_fingerprints(&source, Some(source_text)).unwrap();
        let target_fingerprints =
            symbol_occurrence_fingerprints(&target, Some(target_text)).unwrap();
        occurrence_similarities(
            &source_fingerprints[symbol_row(&source, source_name)],
            &target_fingerprints[symbol_row(&target, target_name)],
        )
        .1
        .unwrap()
    }

    #[test]
    fn boolean_content_atoms_preserve_raw_region_paths() {
        let old = "function f(a){if(a){return !0;}return !1;}";
        let new = "function g(b){if(b){return true;}return false;}";
        let a = analysis(old);
        let b = analysis(new);
        let left = SyntaxFingerprints::build(&a, Some(old)).unwrap();
        let right = SyntaxFingerprints::build(&b, Some(new)).unwrap();
        let raw_left = left.normalized.as_ref().unwrap();
        let raw_right = right.normalized.as_ref().unwrap();
        assert_ne!(raw_left.0[0], raw_right.0[0]);
        assert_ne!(raw_left.1[0], raw_right.1[0]);
        let canonical = left.boolean_normalized.as_ref().unwrap();
        assert_eq!(canonical.0[0], raw_right.0[0]);
        assert_eq!(canonical.1[0], raw_right.1[0]);
        assert!(right.boolean_normalized.is_none());
        // The correspondence engine must still walk the original AST extent.
        assert_eq!(raw_left.1[0] as usize, a.nodes.len());
        let anchors = exact_region_symbol_anchors(&a, &b, old, new).unwrap();
        assert_eq!(anchors.declaration_targets[symbol_row(&a, "f")], None);
    }

    #[test]
    fn boolean_normalization_keeps_strings_properties_and_other_tokens_distinct() {
        for (old, new) in [
            ("let a='!0';", "let a='true';"),
            ("let a=object.false;", "let a=object.true;"),
            ("let a=undefined;", "let a=void 0;"),
            ("let a=!2;", "let a=false;"),
            ("let a=!0.0;", "let a=true;"),
        ] {
            let a = analysis(old);
            let b = analysis(new);
            let left =
                normalized_subtree_fingerprints_mode(&a, old, &vec![None; a.symbols.len()], true)
                    .unwrap();
            let right =
                normalized_subtree_fingerprints_mode(&b, new, &vec![None; b.symbols.len()], true)
                    .unwrap();
            assert_ne!(
                left.0[0], right.0[0],
                "{old} must not be canonicalized to {new}"
            );
        }
        let spaced = analysis("let a=! 0;");
        assert!(spaced
            .nodes
            .iter()
            .enumerate()
            .any(|(row, _)| canonical_boolean_atom(&spaced, "let a=! 0;", row) == Some("true")));
    }

    #[test]
    fn normalized_exact_region_maps_every_binding_by_node_path() {
        let source_text =
            "function combine(left, right) { const total = left + right; return total; }";
        let target_text = "function a(x, y) { const z = x + y; return z; }";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();

        for (source_name, target_name) in [
            ("combine", "a"),
            ("left", "x"),
            ("right", "y"),
            ("total", "z"),
        ] {
            assert_eq!(
                anchors.targets[symbol_row(&source, source_name)],
                Some(symbol_row(&target, target_name) as u32),
                "{source_name} should map directly to {target_name}"
            );
            assert_eq!(
                anchors.declaration_targets[symbol_row(&source, source_name)],
                Some(symbol_row(&target, target_name) as u32),
                "{source_name} should be grounded by an unchanged declaration region"
            );
            assert_eq!(
                anchors.region_targets[symbol_row(&source, source_name)],
                Some(symbol_row(&target, target_name) as u32)
            );
            assert_eq!(
                anchors.window_targets[symbol_row(&source, source_name)],
                None
            );
        }
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();
        assert_eq!(report.stats.accepted, 4, "{report:#?}");
        assert!(report.normalized_regions);
        assert!(report.matches.iter().all(|matched| {
            matched
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.exact_region_match)
                == Some(true)
        }));
    }

    #[test]
    fn normalized_region_preserves_non_binding_token_changes() {
        let source_text = "function old(value) { return value + 1; }";
        let target_text = "function new_name(x) { return x + 2; }";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert!(anchors.targets.iter().all(Option::is_none));
    }

    #[test]
    fn normalized_regions_preserve_dual_role_external_keys() {
        for (source_text, target_text) in [
            (
                "import {readFile} from 'fs'",
                "import {writeFile} from 'fs'",
            ),
            (
                "function f(value){return {value}}",
                "function g(x){return {x}}",
            ),
            ("const {value}=input", "const {x}=input"),
            ("let value; export {value}", "let x; export {x}"),
            (
                "let value; export {value /* stable comment */}",
                "let x; export {x /* stable comment */}",
            ),
        ] {
            let source = analysis(source_text);
            let target = analysis(target_text);
            let (left, _) = normalized_subtree_fingerprints(&source, source_text).unwrap();
            let (right, _) = normalized_subtree_fingerprints(&target, target_text).unwrap();
            assert_ne!(left[0], right[0], "{source_text} -> {target_text}");
        }
    }

    #[test]
    fn changed_import_interfaces_never_authorize_name_transfer() {
        for (source_text, target_text) in [
            (
                "import {readFile} from 'fs'; readFile(path,done)",
                "import {writeFile} from 'fs'; writeFile(path,done)",
            ),
            (
                "import {readFile as a} from 'fs'; a(path,done)",
                "import {writeFile as b} from 'fs'; b(path,done)",
            ),
            (
                "import {readFile as a} from 'old-module'; a(path,done)",
                "import {readFile as b} from 'new-module'; b(path,done)",
            ),
            (
                "import a from 'old-module'; a(path,done)",
                "import b from 'new-module'; b(path,done)",
            ),
            (
                "import * as a from 'old-module'; a.run(path,done)",
                "import * as b from 'new-module'; b.run(path,done)",
            ),
        ] {
            let source = analysis(source_text);
            let target = analysis(target_text);
            let report = match_analyses_with_sources(
                &source,
                &target,
                MatcherConfig::default(),
                source_text,
                target_text,
            )
            .unwrap();
            assert_eq!(
                report.stats.accepted, 0,
                "{source_text} -> {target_text}: {report:#?}"
            );
        }
    }

    #[test]
    fn import_identity_survives_alias_changes_and_specifier_reordering() {
        for (source_text, target_text, pairs) in [
            ("import {readFile as read,writeFile as write} from 'fs'; read(path,done); write(path,done)",
             "import {writeFile as x,readFile as y} from \"fs\"; y(path,done); x(path,done)",
             vec![("read", "y"), ("write", "x")]),
            ("import oldDefault from 'module'; use(oldDefault)",
             "import newDefault from \"module\"; use(newDefault)",
             vec![("oldDefault", "newDefault")]),
            ("import * as oldSpace from 'module'; use(oldSpace)",
             "import * as newSpace from \"module\"; use(newSpace)",
             vec![("oldSpace", "newSpace")]),
            ("import {\"external-key\" as oldName} from 'module'; use(oldName)",
             "import {\"external-key\" as newName} from 'module'; use(newName)",
             vec![("oldName", "newName")]),
        ] {
            let source = analysis(source_text);
            let target = analysis(target_text);
            let report = match_analyses_with_sources(
                &source, &target, MatcherConfig::default(), source_text, target_text,
            ).unwrap();
            for (old, new) in pairs {
                let matched = &report.matches[symbol_row(&source, old)];
                assert_eq!(matched.decision, MatchDecision::Accepted, "{source_text}: {report:#?}");
                assert_eq!(matched.target_row, Some(symbol_row(&target, new) as u32));
            }
        }
    }

    #[test]
    fn imports_without_external_identity_remain_ambiguous() {
        let source = analysis("import {readFile} from 'fs'; readFile(path)");
        let target = analysis("import {writeFile} from 'fs'; writeFile(path)");
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        assert_eq!(report.stats.accepted, 0);
    }

    #[test]
    fn equal_source_map_coordinates_cannot_override_changed_import_interfaces() {
        let source_text = "import {readFile as a} from 'fs'; a(path)";
        let target_text = "import {writeFile as b} from 'fs'; b(path)";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let origins = vec![Some([9u8; 32])];
        let report = match_analyses_internal(
            &source,
            &target,
            MatcherConfig::default(),
            Some(&origins),
            Some(&origins),
            Some("55".repeat(32)),
            Some("66".repeat(32)),
            Some((source_text, target_text)),
            None,
        )
        .unwrap()
        .report;
        assert_eq!(report.stats.accepted, 0);
        assert_eq!(report.stats.source_map_unique_anchors, 0);
    }

    #[test]
    fn exact_regions_preserve_consistent_captures_and_shadowing() {
        let source_text = "let outer; function f(a){function nested(b){return pair(a,b)} return pair(outer,nested(a))}";
        let target_text = "let outside; function g(x){function inner(y){return pair(x,y)} return pair(outside,inner(x))}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        for (left, right) in [("f", "g"), ("a", "x"), ("nested", "inner"), ("b", "y")] {
            assert_eq!(
                anchors.region_targets[symbol_row(&source, left)],
                Some(symbol_row(&target, right) as u32)
            );
        }
    }

    #[test]
    fn exact_regions_do_not_erase_binding_rewiring() {
        for (source_text, target_text) in [
            (
                "function f(a,b){return pair(a,a)}",
                "function g(x,y){return pair(x,y)}",
            ),
            (
                "function f(a,b){return pair(a,b)}",
                "function g(x,y){return pair(y,x)}",
            ),
            (
                "let outer; function f(a){return ()=>pair(a,a)}",
                "let outside; function g(x){return ()=>pair(x,outside)}",
            ),
        ] {
            let source = analysis(source_text);
            let target = analysis(target_text);
            let anchors =
                exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
            assert_eq!(
                anchors.region_targets[symbol_row(&source, "f")],
                None,
                "rewired function is not an unchanged region: {source_text}"
            );
        }
    }

    #[test]
    fn normalized_region_follows_a_moved_unique_function() {
        let source_text =
            "function before(){return 0} function stable(value){return wrap(value)+7}";
        let target_text =
            "function a(x){return wrap(x)+7} function after(){return 0} function extra(){return 3}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert_eq!(
            anchors.targets[symbol_row(&source, "stable")],
            Some(symbol_row(&target, "a") as u32)
        );
        assert_eq!(
            anchors.targets[symbol_row(&source, "value")],
            Some(symbol_row(&target, "x") as u32)
        );
    }

    #[test]
    fn repeated_normalized_clones_do_not_become_region_anchors() {
        let source_text =
            "function first(value){return value+1} function second(item){return item+1}";
        let target_text = "function x(a){return a+1} function y(b){return b+1}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert!(
            anchors.targets.iter().all(Option::is_none),
            "{:?}",
            anchors.targets
        );
    }

    #[test]
    fn exact_catch_regions_distinguish_repeated_binding_shapes() {
        let source_text = "try{first()}catch(firstError){handleA(firstError)}\
             try{second()}catch(secondError){handleB(secondError)}";
        let target_text = "try{x()}catch(a){handleB(a)}\
             try{y()}catch(b){handleA(b)}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();

        for (source_name, target_name) in [("firstError", "b"), ("secondError", "a")] {
            let matched = &report.matches[symbol_row(&source, source_name)];
            assert_eq!(matched.decision, MatchDecision::Accepted, "{report:#?}");
            assert_eq!(
                matched.target_row,
                Some(symbol_row(&target, target_name) as u32),
                "{report:#?}"
            );
            assert_eq!(
                matched
                    .evidence
                    .as_ref()
                    .and_then(|evidence| evidence.exact_region_match),
                Some(true)
            );
        }
    }

    #[test]
    fn unique_three_unit_window_maps_a_repeated_declaration() {
        let source_text = "function owner(){oldHead();left();let value=0;right();oldTail()}\
             function clone(){before();let other=0;after()}";
        let target_text = "function renamed(){newHead();left();let x=0;right();newTail()}\
             function copy(){before();let y=0;after()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert_eq!(
            anchors.targets[symbol_row(&source, "value")],
            Some(symbol_row(&target, "x") as u32)
        );
        assert_eq!(
            anchors.declaration_targets[symbol_row(&source, "value")],
            Some(symbol_row(&target, "x") as u32)
        );
        assert_eq!(anchors.region_targets[symbol_row(&source, "value")], None);
        assert_eq!(
            anchors.window_targets[symbol_row(&source, "value")],
            Some(symbol_row(&target, "x") as u32)
        );
        assert_eq!(anchors.window_units[symbol_row(&source, "value")], Some(3));
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();
        assert_eq!(
            report.matches[symbol_row(&source, "value")]
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.exact_window_match),
            Some(true)
        );
        assert_eq!(
            report.matches[symbol_row(&source, "value")]
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.exact_window_units),
            Some(3)
        );
    }

    #[test]
    fn unique_five_unit_window_maps_a_repeated_three_unit_center() {
        let source_text = "function owner() {\n  farLeft();\n  head();\n\n  let value = 0;\n\n  tail();\n  farRight();\n  oldTail();\n}\nfunction clone(){otherLeft();head();let other=0;tail();otherRight();oldClone()}";
        let target_text = "function renamed(){farLeft();head();let x=0;tail();farRight();newTail()}function copy(){otherLeft();head();let y=0;tail();otherRight();newClone()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        let source_row = symbol_row(&source, "value");

        assert_eq!(
            anchors.window_targets[source_row],
            Some(symbol_row(&target, "x") as u32)
        );
        assert_eq!(anchors.window_units[source_row], Some(5));
    }

    #[test]
    fn nested_unique_region_keeps_stronger_evidence_than_its_window() {
        let source_text =
            "function owner(){head();let value=uniqueCall(alpha(),beta());tail();oldTail()}";
        let target_text =
            "function renamed(){head();let x=uniqueCall(alpha(),beta());tail();newTail()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        let source_row = symbol_row(&source, "value");

        assert_eq!(
            anchors.region_targets[source_row],
            Some(symbol_row(&target, "x") as u32)
        );
        assert_eq!(anchors.window_targets[source_row], None);
        assert_eq!(anchors.window_units[source_row], None);
    }

    #[test]
    fn unique_seven_unit_window_maps_a_repeated_five_unit_center() {
        let source_text = "function owner(){farLeft();midLeft();nearLeft();let value=0;nearRight();midRight();farRight();oldTail()}\
             function clone(){otherFarLeft();midLeft();nearLeft();let other=0;nearRight();midRight();otherFarRight();oldClone()}";
        let target_text = "function renamed(){farLeft();midLeft();nearLeft();let x=0;nearRight();midRight();farRight();newTail()}\
             function copy(){otherFarLeft();midLeft();nearLeft();let y=0;nearRight();midRight();otherFarRight();newClone()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        let source_row = symbol_row(&source, "value");

        assert_eq!(
            anchors.window_targets[source_row],
            Some(symbol_row(&target, "x") as u32)
        );
        assert_eq!(anchors.window_units[source_row], Some(7));
    }

    #[test]
    fn repeated_three_unit_windows_remain_ambiguous() {
        let source_text = "function left(){head();let first=0;tail();oldLeft()}\
             function right(){head();let second=0;tail();oldRight()}";
        let target_text = "function a(){head();let x=0;tail();newLeft()}\
             function b(){head();let y=0;tail();newRight()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert_eq!(anchors.targets[symbol_row(&source, "first")], None);
        assert_eq!(anchors.targets[symbol_row(&source, "second")], None);
    }

    #[test]
    fn repeated_seven_unit_windows_remain_ambiguous() {
        let source_text = "function left(){farLeft();midLeft();nearLeft();let first=0;nearRight();midRight();farRight();oldLeft()}\
             function right(){farLeft();midLeft();nearLeft();let second=0;nearRight();midRight();farRight();oldRight()}";
        let target_text = "function a(){farLeft();midLeft();nearLeft();let x=0;nearRight();midRight();farRight();newLeft()}\
             function b(){farLeft();midLeft();nearLeft();let y=0;nearRight();midRight();farRight();newRight()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();

        assert_eq!(anchors.targets[symbol_row(&source, "first")], None);
        assert_eq!(anchors.targets[symbol_row(&source, "second")], None);
    }

    #[test]
    fn structural_boundary_completes_an_edge_window() {
        let source_text = "function owner(){let value=0;stable();oldTail()}\
             function clone(){before();let other=0;after()}";
        let target_text = "function renamed(){let x=0;stable();newTail()}\
             function copy(){before();let y=0;after()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert_eq!(
            anchors.window_targets[symbol_row(&source, "value")],
            Some(symbol_row(&target, "x") as u32)
        );
    }

    #[test]
    fn structural_windows_ignore_physical_line_density() {
        let source_text = "function owner() {\n  oldHead();\n  left();\n\n  let value = 0;\n\n  right();\n  oldTail();\n}\nfunction clone(){before();let other=0;after()}";
        let target_text = "function renamed(){newHead();left();let x=0;right();newTail()}function copy(){before();let y=0;after()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert_eq!(
            anchors.window_targets[symbol_row(&source, "value")],
            Some(symbol_row(&target, "x") as u32)
        );
    }

    #[test]
    fn unique_anonymous_container_maps_same_arity_parameters_by_position() {
        let source_text = "register((first,second)=>{alpha();bravo();charlie();delta();echo();\
             foxtrot();golf();hotel();india();juliet();kilo();lima();mike();november();\
             oscar();papa();quebec();romeo();oldOnly()})";
        let target_text = "register((x,y)=>{alpha();bravo();charlie();delta();echo();foxtrot();\
             golf();hotel();india();juliet();kilo();lima();mike();november();oscar();papa();\
             quebec();romeo();newOnly()})";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();

        for (source_name, target_name) in [("first", "x"), ("second", "y")] {
            let matched = &report.matches[symbol_row(&source, source_name)];
            assert_eq!(matched.decision, MatchDecision::Accepted, "{report:#?}");
            assert_eq!(
                matched.target_row,
                Some(symbol_row(&target, target_name) as u32),
                "{report:#?}"
            );
            assert_eq!(
                matched
                    .evidence
                    .as_ref()
                    .and_then(|evidence| evidence.normalized_container_match),
                Some(true)
            );
        }
    }

    #[test]
    fn repeated_anonymous_container_content_remains_ambiguous() {
        let stable_body = "alpha();bravo();charlie();delta();echo();foxtrot();golf();hotel();\
             india();juliet();kilo();lima();mike();november();oscar();papa();quebec();romeo();";
        let source_text = (0..10)
            .map(|index| format!("register((source{index})=>{{{stable_body}}});"))
            .collect::<String>();
        let target_text = (0..10)
            .map(|index| format!("register((target{index})=>{{{stable_body}}});"))
            .collect::<String>();
        let source = analysis(&source_text);
        let target = analysis(&target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            &source_text,
            &target_text,
        )
        .unwrap();
        let matched = &report.matches[symbol_row(&source, "source5")];

        assert_eq!(matched.decision, MatchDecision::Abstained, "{report:#?}");
        assert_ne!(
            matched
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.normalized_container_match),
            Some(true)
        );
    }

    #[test]
    fn changed_parameter_count_disables_container_position_mapping() {
        let source_text = "register((first,second)=>{alpha();bravo();charlie();delta();echo();\
             foxtrot();golf();hotel();india();juliet();kilo();lima();mike();november();\
             oscar();papa();quebec();romeo();oldOnly()})";
        let target_text = "register((inserted,x,y)=>{alpha();bravo();charlie();delta();echo();\
             foxtrot();golf();hotel();india();juliet();kilo();lima();mike();november();\
             oscar();papa();quebec();romeo();newOnly()})";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();

        for source_name in ["first", "second"] {
            let matched = &report.matches[symbol_row(&source, source_name)];
            assert_eq!(matched.decision, MatchDecision::Abstained, "{report:#?}");
            assert_ne!(
                matched
                    .evidence
                    .as_ref()
                    .and_then(|evidence| evidence.normalized_container_match),
                Some(true)
            );
        }
    }

    #[test]
    fn two_exact_statements_map_a_parameter_inside_a_changed_function() {
        let source_text = "function old(value){keep(value);log(value);oldOnly()}";
        let target_text = "function new_name(x){keep(x);log(x);newOnly()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert_eq!(
            anchors.targets[symbol_row(&source, "value")],
            Some(symbol_row(&target, "x") as u32)
        );
        assert_eq!(
            anchors.declaration_targets[symbol_row(&source, "value")],
            None,
            "occurrence consensus must not make the changed owner exact"
        );
        assert_eq!(
            anchors.occurrence_targets[symbol_row(&source, "value")],
            Some(symbol_row(&target, "x") as u32)
        );
        assert_eq!(anchors.targets[symbol_row(&source, "old")], None);
    }

    #[test]
    fn occurrence_consensus_identifies_but_does_not_ground_a_changed_owner() {
        let source_text = "function old(value){keep(value);oldOnly()} old(1); old(2);";
        let target_text = "function new_name(x){keep(x);newOnly()} new_name(1); new_name(2);";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        let source_row = symbol_row(&source, "old");
        assert_eq!(
            anchors.targets[source_row],
            Some(symbol_row(&target, "new_name") as u32)
        );
        assert_eq!(anchors.declaration_targets[source_row], None);
    }

    #[test]
    fn one_exact_statement_is_not_enough_for_an_occurrence_anchor() {
        let source_text = "function old(value){keep(value);oldOnly()}";
        let target_text = "function new_name(x){keep(x);newOnly()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let anchors =
            exact_region_symbol_anchors(&source, &target, source_text, target_text).unwrap();
        assert_eq!(anchors.targets[symbol_row(&source, "value")], None);
    }

    #[test]
    fn occurrence_structure_identifies_parameter_positions() {
        let source = analysis(
            "function combine(left, right) {\
                 emit(left, right);\
                 record(left, right);\
                 return left - right;\
             }",
        );
        let target = analysis(
            "function a(x, y) {\
                 emit(x, y);\
                 record(x, y);\
                 return x - y;\
             }",
        );

        let left_x = occurrence_score(&source, "left", &target, "x");
        let left_y = occurrence_score(&source, "left", &target, "y");
        let right_y = occurrence_score(&source, "right", &target, "y");
        let right_x = occurrence_score(&source, "right", &target, "x");
        assert_eq!(left_x, SCORE_SCALE);
        assert_eq!(right_y, SCORE_SCALE);
        assert!(
            left_x >= left_y + 2_000,
            "left: correct={left_x}, wrong={left_y}"
        );
        assert!(
            right_y >= right_x + 2_000,
            "right: correct={right_y}, wrong={right_x}"
        );
    }

    #[test]
    fn occurrence_evidence_survives_changed_parameter_declarations() {
        let source = analysis("const old = (name, value) => submit(name, value, 'old');");
        let target = analysis("const fresh = (x, y) => publish(x, y, 'new');");
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();

        for (source_name, target_name) in [("name", "x"), ("value", "y")] {
            let matched = &report.matches[symbol_row(&source, source_name)];
            assert_eq!(matched.decision, MatchDecision::Accepted, "{report:#?}");
            assert_eq!(
                matched.target_row,
                Some(symbol_row(&target, target_name) as u32),
                "{report:#?}"
            );
            let evidence = matched.evidence.as_ref().unwrap();
            assert!(evidence.occurrence_bps.is_some());
            assert_eq!(evidence.exact_region_match, None);
            assert_eq!(evidence.exact_window_match, None);
        }
    }

    #[test]
    fn unchanged_occurrences_outvote_one_rewritten_use() {
        let source = analysis(
            "function combine(left, right) {\
                 emit(left, right);\
                 record(left, right);\
                 return left - right;\
             }",
        );
        let target = analysis(
            "function a(x, y) {\
                 emit(x, y);\
                 record(transform(x), y);\
                 return x - y;\
             }",
        );

        let correct = occurrence_score(&source, "left", &target, "x");
        let wrong = occurrence_score(&source, "left", &target, "y");
        assert!(correct >= 6_000, "stable uses should survive: {correct}");
        assert!(correct >= wrong + 1_000, "correct={correct}, wrong={wrong}");
    }

    #[test]
    fn sparse_occurrence_windows_ignore_physical_line_density() {
        let source = "const commands={attach:handler};function handler(value){return value}";
        let target = "const commands = {\n\n  attach:\n    renamed\n};\n\nfunction renamed(value) {\n  return value\n}";

        assert_eq!(
            occurrence_window_score(source, "handler", target, "renamed"),
            SCORE_SCALE
        );
    }

    #[test]
    fn occurrence_windows_distinguish_preserved_external_keys() {
        let source = "const commands={attach:handler};function handler(value){return value}";
        let target = "const commands={attach:kept,detach:decoy};\
                      function kept(value){return value}\
                      function decoy(value){return value}";
        let correct = occurrence_window_score(source, "handler", target, "kept");
        let wrong = occurrence_window_score(source, "handler", target, "decoy");

        assert!(correct >= 5_000, "correct={correct}, wrong={wrong}");
        assert!(correct >= wrong + 1_000, "correct={correct}, wrong={wrong}");
    }

    #[test]
    fn reciprocal_interface_occurrence_recovers_a_cross_size_facade() {
        let source_text = "function before(value){return value+1}\
             const commands={attach:old};\
             function old(value){prepare();alpha();bravo();charlie();delta();echo();foxtrot();golf();hotel();india();juliet();return value}\
             function after(left,right){return left*right}";
        let target_text = "function a(value){return value+1}\
             const commands={attach:wrapper};\
             function wrapper(value){return implementation(value)}\
             function decoy(value){return stop(value)}\
             function implementation(value){changed();prepare();alpha();bravo();charlie();delta();echo();foxtrot();golf();hotel();india();juliet();return value}\
             function z(left,right){return left*right}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();
        let matched = &report.matches[symbol_row(&source, "old")];

        assert_eq!(matched.decision, MatchDecision::Accepted, "{report:#?}");
        assert_eq!(
            matched.target_row,
            Some(symbol_row(&target, "wrapper") as u32),
            "{report:#?}"
        );
        assert_eq!(
            matched
                .evidence
                .as_ref()
                .unwrap()
                .interface_occurrence_anchor_match,
            Some(true)
        );
    }

    #[test]
    fn repeated_interface_windows_do_not_authorize_a_facade() {
        let source_text = "function before(value){return value+1}\
             const commands={attach:old};\
             function old(value){prepare();alpha();bravo();charlie();delta();echo();foxtrot();golf();hotel();india();juliet();return value}\
             function after(left,right){return left*right}";
        let target_text = "function a(value){return value+1}\
             const commands={attach:wrapper};\
             const aliases={attach:clone};\
             function wrapper(value){return implementation(value)}\
             function clone(value){return implementation(value)}\
             function implementation(value){changed();prepare();alpha();bravo();charlie();delta();echo();foxtrot();golf();hotel();india();juliet();return value}\
             function z(left,right){return left*right}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();
        let matched = &report.matches[symbol_row(&source, "old")];

        assert_ne!(
            matched
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.interface_occurrence_anchor_match),
            Some(true),
            "{report:#?}"
        );
    }

    #[test]
    fn multi_use_competitors_still_make_an_interface_ambiguous() {
        let source_text = "function before(value){return value+1}\
             const commands={attach:old};\
             function old(value){prepare();alpha();bravo();charlie();delta();echo();foxtrot();golf();hotel();india();juliet();return value}\
             function after(left,right){return left*right}";
        let target_text = "function a(value){return value+1}\
             const commands={attach:wrapper};\
             const aliases={attach:clone};register(clone);\
             function wrapper(value){return implementation(value)}\
             function clone(value){return implementation(value)}\
             function implementation(value){changed();prepare();alpha();bravo();charlie();delta();echo();foxtrot();golf();hotel();india();juliet();return value}\
             function z(left,right){return left*right}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();
        let matched = &report.matches[symbol_row(&source, "old")];
        assert_ne!(
            matched
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.interface_occurrence_anchor_match),
            Some(true),
            "{matched:#?}"
        );
    }

    #[test]
    fn interface_uniqueness_includes_uses_outside_the_assignment_sample() {
        let source_text = "const commands={attach:wrapper};function wrapper(){}";
        let many_uses = "register(clone);".repeat(33);
        let target_text =
            format!("{many_uses}const aliases={{attach:clone}};{many_uses}function clone(){{}}");
        let source = analysis(source_text);
        let target = analysis(&target_text);
        let source_occurrences =
            symbol_occurrence_fingerprints(&source, Some(source_text)).unwrap();
        let target_occurrences =
            symbol_occurrence_fingerprints(&target, Some(&target_text)).unwrap();
        let source_symbol = &source_occurrences[symbol_row(&source, "wrapper")];
        let target_symbol = &target_occurrences[symbol_row(&target, "clone")];
        let signature = &source_symbol.occurrences[0].normalized_local_features;
        assert!(!signature.is_empty());
        assert_eq!(target_symbol.occurrences.len(), MAX_OCCURRENCE_FINGERPRINTS);
        assert!(target_symbol
            .occurrences
            .iter()
            .all(|occurrence| &occurrence.normalized_local_features != signature));
        assert!(target_symbol.interface_signatures.contains(signature));
        assert_eq!(
            interface_signature_counts(&target_occurrences).get(signature.as_slice()),
            Some(&1)
        );
    }

    #[test]
    fn reciprocal_multi_use_occurrences_recover_a_changed_local() {
        let source = analysis(
            "function owner(){let value=0;emit(value);save(value);return value;\
             let rival=0;emit(rival);save(rival);return rival}",
        );
        let target = analysis(
            "function changed(){let x=make();emit(x);save(x);return x;\
             let y=make();emit(y);save(y);return y}",
        );
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let source_occurrences = symbol_occurrence_fingerprints(&source, None).unwrap();
        let target_occurrences = symbol_occurrence_fingerprints(&target, None).unwrap();
        let source_row = symbol_row(&source, "value");
        let target_row = symbol_row(&target, "x");
        let target_owner = target_index.contexts[target_row].owner_symbol.unwrap();
        let mut best = score_pair(
            &source_index.contexts[source_row],
            &target_index.contexts[target_row],
            ExactPairEvidence::default(),
            Some(9_833),
            Some(owner_anchor(target_owner, false, true)),
            None,
        );
        best.evidence.shape_bps = 9_688;
        best.evidence.context_bps = SCORE_SCALE;
        best.evidence.roles_bps = SCORE_SCALE;
        let mut rival = score_pair(
            &source_index.contexts[source_row],
            &target_index.contexts[symbol_row(&target, "y")],
            ExactPairEvidence::default(),
            Some(4_392),
            Some(owner_anchor(target_owner, false, true)),
            None,
        );
        rival.evidence.shape_bps = 9_100;
        rival.evidence.context_bps = 9_100;
        rival.evidence.roles_bps = SCORE_SCALE;
        let mut scored = vec![Vec::new(); source.symbols.len()];
        scored[source_row] = vec![best.clone(), rival];
        let target_scores =
            target_occurrence_anchor_scores(&scored, &source_occurrences, &target_occurrences);

        let margins = occurrence_anchor_evidence(
            source_row,
            &best,
            &scored[source_row],
            &target_scores,
            &source_occurrences,
            &target_occurrences,
            &HashSet::new(),
            false,
        )
        .unwrap();
        assert!(margins.0 >= MIN_OCCURRENCE_ANCHOR_MARGIN_BPS);
        assert!(margins.1 >= MIN_OCCURRENCE_ANCHOR_MARGIN_BPS);
        assert!(occurrence_anchor_evidence(
            source_row,
            &best,
            &scored[source_row],
            &target_scores,
            &source_occurrences,
            &target_occurrences,
            &HashSet::from([target_row as u32]),
            false,
        )
        .is_none());

        let mut too_few_uses = target_occurrences.clone();
        too_few_uses[target_row].occurrence_count = MIN_OCCURRENCE_ANCHOR_USES - 1;
        assert!(occurrence_anchor_evidence(
            source_row,
            &best,
            &scored[source_row],
            &target_scores,
            &source_occurrences,
            &too_few_uses,
            &HashSet::new(),
            false,
        )
        .is_none());
    }

    #[test]
    fn another_unchanged_occurrence_survives_an_argument_insertion() {
        let source = analysis(
            "function combine(left, right) {\
                 mix(left, marker, right);\
                 pair(left, right);\
             }",
        );
        let target = analysis(
            "function a(x, y) {\
                 mix(x, added(), marker, y);\
                 pair(x, y);\
             }",
        );

        let correct = occurrence_score(&source, "right", &target, "y");
        let wrong = occurrence_score(&source, "right", &target, "x");
        assert!(correct >= 5_000, "stable uses should survive: {correct}");
        assert!(correct >= wrong + 800, "correct={correct}, wrong={wrong}");
    }

    #[test]
    fn contradictory_reordering_does_not_manufacture_a_large_margin() {
        let source = analysis(
            "function combine(left, right) {\
                 first(left, right);\
                 second(right, left);\
             }",
        );
        let target = analysis(
            "function a(x, y) {\
                 first(x, y);\
                 second(x, y);\
             }",
        );

        let left_x = occurrence_score(&source, "left", &target, "x");
        let left_y = occurrence_score(&source, "left", &target, "y");
        assert!(
            left_x.abs_diff(left_y) <= 500,
            "conflicting evidence should remain ambiguous: x={left_x}, y={left_y}"
        );
    }

    #[test]
    fn unused_parameters_have_no_occurrence_evidence() {
        let source = analysis("function combine(left, right) { return 1; }");
        let target = analysis("function a(x, y) { return 1; }");

        assert_eq!(occurrence_score(&source, "left", &target, "x"), 0);
        assert_eq!(occurrence_score(&source, "left", &target, "y"), 0);
    }

    #[test]
    fn occurrence_assignment_handles_unequal_use_counts() {
        assert_eq!(maximum_weight_assignment(&[vec![1_000, 9_000]]), 9_000);
        assert_eq!(
            maximum_weight_assignment(&[vec![1_000], vec![9_000]]),
            9_000
        );
    }

    #[test]
    fn occurrence_fingerprints_are_bounded_and_deterministic() {
        let uses = (0..64).map(|_| "consume(value);").collect::<String>();
        let analysis = analysis(&format!("function many(value){{{uses}}}"));
        let row = symbol_row(&analysis, "value");
        let first = symbol_occurrence_fingerprints(&analysis, None).unwrap();
        let second = symbol_occurrence_fingerprints(&analysis, None).unwrap();

        assert_eq!(first[row].occurrences.len(), MAX_OCCURRENCE_FINGERPRINTS);
        assert_eq!(
            first[row].occurrence_count,
            MAX_OCCURRENCE_FINGERPRINTS as u32
        );
        assert_eq!(
            occurrence_similarity(&first[row], &second[row]),
            SCORE_SCALE
        );
    }

    #[test]
    fn unique_structural_renames_are_exact_anchors() {
        let source = analysis("function descriptive(value) { return value + 1; }");
        let target = analysis("function a(b) { return b + 1; }");
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        assert_eq!(report.stats.accepted, 2);
        assert!(report.matches.iter().all(|record| {
            record.decision == MatchDecision::Accepted && record.confidence == ConfidenceTier::Exact
        }));
    }

    #[test]
    fn ungrounded_exact_anchor_remains_subject_to_reciprocity() {
        let source = analysis(
            "function exact(value){return value+1}\
             function rival(value){return value+1+0}\
             rival(1);rival(2);rival(3)",
        );
        let target = analysis(
            "function x(value){return value+1}\
             x(1);x(2);x(3)",
        );
        let source_row = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "exact")
            .unwrap();
        let target_row = target
            .symbols
            .iter()
            .position(|symbol| target.strings[symbol.name as usize] == "x")
            .unwrap();
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        let matched = &report.matches[source_row];
        assert_eq!(matched.decision, MatchDecision::Abstained, "{report:#?}");
        assert_eq!(matched.target_row, Some(target_row as u32), "{report:#?}");
        assert_eq!(matched.confidence, ConfidenceTier::Exact);
        assert_eq!(matched.target_margin_bps, 0, "{report:#?}");
    }

    #[test]
    fn aligned_owner_grounds_an_exact_child_anchor() {
        let source = analysis("function owner(){let count=0;return count}");
        let target = analysis("function a(){let x=0;return x}");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let source_row = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "count")
            .unwrap();
        let target_row = target
            .symbols
            .iter()
            .position(|symbol| target.strings[symbol.name as usize] == "x")
            .unwrap();
        let target_owner = target_index.contexts[target_row].owner_symbol.unwrap();
        let unique_candidate = score_pair(
            &source_index.contexts[source_row],
            &target_index.contexts[target_row],
            ExactPairEvidence {
                unique: true,
                ..ExactPairEvidence::default()
            },
            None,
            Some(owner_anchor(target_owner, false, false)),
            None,
        );
        assert!(grounded_exact_anchor(&unique_candidate));

        let repeated_candidate = score_pair(
            &source_index.contexts[source_row],
            &target_index.contexts[target_row],
            ExactPairEvidence::default(),
            None,
            Some(owner_anchor(target_owner, true, true)),
            None,
        );
        assert!(grounded_exact_child(
            &repeated_candidate,
            MatcherConfig::default().min_margin_bps,
            false,
            &MatcherConfig::default(),
        ));
    }

    #[test]
    fn occurrence_evidence_does_not_penalize_an_exact_anchor() {
        let source = analysis("function descriptive(value) { return value + 1; }");
        let target = analysis("function x(y) { return y + 1; }");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let source_row = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "descriptive")
            .unwrap();
        let target_row = target
            .symbols
            .iter()
            .position(|symbol| target.strings[symbol.name as usize] == "x")
            .unwrap();
        let exact = ExactPairEvidence {
            unique: true,
            ..ExactPairEvidence::default()
        };
        let without_occurrences = score_pair(
            &source_index.contexts[source_row],
            &target_index.contexts[target_row],
            exact,
            None,
            None,
            None,
        );
        let conflicting_occurrences = score_pair(
            &source_index.contexts[source_row],
            &target_index.contexts[target_row],
            exact,
            Some(0),
            None,
            None,
        );

        assert_eq!(without_occurrences.score, conflicting_occurrences.score);
        assert_eq!(conflicting_occurrences.evidence.occurrence_bps, Some(0));
    }

    #[test]
    fn normalized_content_disagreement_does_not_penalize_an_exact_anchor() {
        let source_text = "function descriptive(){return alpha()}";
        let target_text = "function x(){return beta()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_without_content = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_without_content = ContextIndex::build(&target, 24, 64, None).unwrap();
        let source_with_content =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_with_content =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let source_row = symbol_row(&source, "descriptive");
        let target_row = symbol_row(&target, "x");
        let exact = ExactPairEvidence {
            unique: true,
            ..ExactPairEvidence::default()
        };
        let baseline = score_pair(
            &source_without_content.contexts[source_row],
            &target_without_content.contexts[target_row],
            exact,
            None,
            None,
            None,
        );
        let with_content = score_pair(
            &source_with_content.contexts[source_row],
            &target_with_content.contexts[target_row],
            exact,
            None,
            None,
            None,
        );

        assert!(with_content.evidence.normalized_content_bps.is_some());
        assert_eq!(with_content.score, baseline.score);
    }

    #[test]
    fn fuzzy_occurrence_evidence_penalizes_only_disagreement() {
        let source = analysis("function descriptive(value) { return value + 1; }");
        let target = analysis("function x(y) { return y + 1; }");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let source_row = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "descriptive")
            .unwrap();
        let target_row = target
            .symbols
            .iter()
            .position(|symbol| target.strings[symbol.name as usize] == "x")
            .unwrap();
        let score = |occurrence_bps| {
            score_pair(
                &source_index.contexts[source_row],
                &target_index.contexts[target_row],
                ExactPairEvidence::default(),
                occurrence_bps,
                None,
                None,
            )
            .score
        };

        assert_eq!(score(Some(SCORE_SCALE)), score(None));
        assert_eq!(
            score(Some(0)),
            score(None).saturating_sub(SCORE_SCALE * OCCURRENCE_PENALTY_PERCENT / 100)
        );
    }

    #[test]
    fn occurrence_evidence_must_be_in_basis_point_range() {
        let source = analysis("function descriptive(value) { return value + 1; }");
        let target = analysis("function x(y) { return y + 1; }");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let mut candidate = score_pair(
            &source_index.contexts[symbol_row(&source, "descriptive")],
            &target_index.contexts[symbol_row(&target, "x")],
            ExactPairEvidence::default(),
            Some(SCORE_SCALE),
            None,
            None,
        );

        assert!(validate_match_evidence(&candidate.evidence, false).is_ok());
        candidate.evidence.occurrence_bps = Some(SCORE_SCALE + 1);
        assert!(validate_match_evidence(&candidate.evidence, false).is_err());
    }

    #[test]
    fn promoted_authority_evidence_requires_paired_bounded_margins() {
        let source = analysis("function descriptive(value) { return value + 1; }");
        let target = analysis("function x(y) { return y + 1; }");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let mut candidate = score_pair(
            &source_index.contexts[symbol_row(&source, "descriptive")],
            &target_index.contexts[symbol_row(&target, "x")],
            ExactPairEvidence::default(),
            Some(SCORE_SCALE),
            None,
            None,
        );

        candidate.evidence.occurrence_neighborhood_anchor_match = Some(true);
        assert!(validate_match_evidence(&candidate.evidence, false).is_err());
        candidate.evidence.occurrence_neighborhood_source_margin_bps = Some(2_000);
        candidate.evidence.occurrence_neighborhood_target_margin_bps = Some(2_000);
        assert!(validate_match_evidence(&candidate.evidence, false).is_ok());
        candidate.evidence.occurrence_neighborhood_target_margin_bps = Some(SCORE_SCALE + 1);
        assert!(validate_match_evidence(&candidate.evidence, false).is_err());

        candidate.evidence.occurrence_neighborhood_anchor_match = None;
        candidate.evidence.occurrence_neighborhood_source_margin_bps = None;
        candidate.evidence.occurrence_neighborhood_target_margin_bps = None;
        candidate.evidence.promoted_owner_match = Some(true);
        candidate.evidence.promoted_owner_source_margin_bps = Some(2_000);
        assert!(validate_match_evidence(&candidate.evidence, false).is_err());
        candidate.evidence.promoted_owner_target_margin_bps = Some(2_000);
        assert!(validate_match_evidence(&candidate.evidence, false).is_ok());
    }

    #[test]
    fn normalized_content_evidence_is_paired_and_bounded() {
        let source_text = "function descriptive(){alpha();bravo();charlie()}";
        let target_text = "function x(){alpha();bravo();delta()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let mut candidate = score_pair(
            &source_index.contexts[symbol_row(&source, "descriptive")],
            &target_index.contexts[symbol_row(&target, "x")],
            ExactPairEvidence::default(),
            None,
            None,
            None,
        );

        assert!(validate_match_evidence(&candidate.evidence, false).is_ok());
        candidate.evidence.shared_normalized_features = None;
        assert!(validate_match_evidence(&candidate.evidence, false).is_err());
        candidate.evidence.shared_normalized_features = Some(1);
        candidate.evidence.normalized_content_bps = Some(SCORE_SCALE + 1);
        assert!(validate_match_evidence(&candidate.evidence, false).is_err());
    }

    #[test]
    fn normalized_content_sketch_is_bounded_and_shared_per_container() {
        let calls = (0..600)
            .map(|index| format!("call{index}();"))
            .collect::<String>();
        let source_text = format!("function many(first,second){{{calls}}}");
        let source = analysis(&source_text);
        let index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(&source_text)).unwrap();
        let first = index.contexts[symbol_row(&source, "first")]
            .normalized_content_features
            .as_ref()
            .unwrap();
        let second = index.contexts[symbol_row(&source, "second")]
            .normalized_content_features
            .as_ref()
            .unwrap();

        assert_eq!(first.len(), MAX_NORMALIZED_CONTENT_FEATURES);
        assert!(Arc::ptr_eq(first, second));
    }

    #[test]
    fn exact_window_evidence_requires_a_supported_odd_width() {
        let source = analysis("function descriptive(value) { return value + 1; }");
        let target = analysis("function x(y) { return y + 1; }");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let mut candidate = score_pair(
            &source_index.contexts[symbol_row(&source, "descriptive")],
            &target_index.contexts[symbol_row(&target, "x")],
            ExactPairEvidence {
                unique: true,
                window: true,
                window_units: Some(5),
                ..ExactPairEvidence::default()
            },
            None,
            None,
            None,
        );

        assert!(validate_match_evidence(&candidate.evidence, false).is_ok());
        candidate.evidence.exact_window_units = None;
        assert!(validate_match_evidence(&candidate.evidence, false).is_err());
        candidate.evidence.exact_window_units = Some(4);
        assert!(validate_match_evidence(&candidate.evidence, false).is_err());
    }

    #[test]
    fn identical_clones_abstain_on_zero_margin() {
        let source = analysis("function a(){return 1} function b(){return 1}");
        let target = analysis("function x(){return 1} function y(){return 1}");
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        assert_eq!(report.stats.accepted, 0);
        assert_eq!(report.stats.abstained, 2);
    }

    #[test]
    fn anchored_owner_and_binding_position_disambiguate_parameters() {
        let source = analysis("function calculate(first,second){return first+second}");
        let target = analysis("function a(x,y){return x+y}");
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        assert_eq!(report.stats.accepted, 3, "{report:#?}");
        let positioned = report
            .matches
            .iter()
            .filter_map(|matched| matched.evidence.as_ref())
            .filter(|evidence| evidence.anchored_owner_match == Some(true))
            .collect::<Vec<_>>();
        assert_eq!(positioned.len(), 2);
        assert!(positioned
            .iter()
            .all(|evidence| evidence.binding_position_bps == Some(SCORE_SCALE)));
    }

    #[test]
    fn anchored_owners_separate_same_shaped_locals_in_different_functions() {
        let source = analysis(
            "function left(){let count=0;return count+1}\
             function right(){let printed=0;if(true)return printed;return 1}",
        );
        let target = analysis(
            "function a(){let x=0;return x+1}\
             function b(){let y=0;if(true)return y;return 1}",
        );
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        assert_eq!(report.stats.accepted, 4, "{report:#?}");
        assert_eq!(
            report
                .matches
                .iter()
                .filter_map(|matched| matched.evidence.as_ref())
                .filter(|evidence| evidence.anchored_owner_match == Some(true))
                .count(),
            2
        );
    }

    #[test]
    fn bidirectional_top_level_anchors_separate_repeated_globals() {
        let source = analysis(
            "function before(value){return value+1}\
             let count=0;\
             function after(left,right){return left*right}",
        );
        let target = analysis(
            "let unrelated=0;\
             function a(x){return x+1}\
             let current=0;\
             function b(x,y){return x*y}",
        );
        let source_row = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "count")
            .unwrap();
        let target_row = target
            .symbols
            .iter()
            .position(|symbol| target.strings[symbol.name as usize] == "current")
            .unwrap();
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        let matched = &report.matches[source_row];
        assert_eq!(matched.decision, MatchDecision::Accepted, "{report:#?}");
        assert_eq!(matched.target_row, Some(target_row as u32), "{report:#?}");
        let evidence = matched.evidence.as_ref().unwrap();
        assert_eq!(evidence.anchor_window_match, Some(true));
        assert_eq!(evidence.anchor_position_bps, Some(SCORE_SCALE));
    }

    #[test]
    fn bidirectional_anchor_windows_survive_reordered_top_level_blocks() {
        let source = analysis(
            "function first(value){return value+1}\
             let leftCounter=0;\
             function second(left,right){return left*right}\
             function third(items){return items.length}\
             let rightCounter=0;\
             function fourth(flag){if(flag)return null;return {}}",
        );
        let target = analysis(
            "function c(items){return items.length}\
             let y=0;\
             function d(flag){if(flag)return null;return {}}\
             function a(value){return value+1}\
             let x=0;\
             function b(left,right){return left*right}",
        );
        let source_rows = ["leftCounter", "rightCounter"].map(|name| {
            source
                .symbols
                .iter()
                .position(|symbol| source.strings[symbol.name as usize] == name)
                .unwrap()
        });
        let target_rows = ["x", "y"].map(|name| {
            target
                .symbols
                .iter()
                .position(|symbol| target.strings[symbol.name as usize] == name)
                .unwrap()
        });

        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        for (source_row, target_row) in source_rows.into_iter().zip(target_rows) {
            let matched = &report.matches[source_row];
            assert_eq!(matched.decision, MatchDecision::Accepted, "{report:#?}");
            assert_eq!(matched.target_row, Some(target_row as u32), "{report:#?}");
            let evidence = matched.evidence.as_ref().unwrap();
            assert_eq!(evidence.anchor_window_match, Some(true));
            assert_eq!(evidence.anchor_position_bps, Some(SCORE_SCALE));
        }
    }

    #[test]
    fn promoted_changed_owner_constrains_its_local_bindings() {
        let source = analysis(
            "function before(value){return value+1}\
             function work(){let count=0;console.log(count)}\
             function after(left,right){return left*right}",
        );
        let target = analysis(
            "function noise(){console.warn('x');let printed=0;console.log(printed)}\
             function a(x){return x+1}\
             function changed(){let current=0;console.log('new',current)}\
             function b(x,y){return x*y}",
        );
        let source_row = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "count")
            .unwrap();
        let target_row = target
            .symbols
            .iter()
            .position(|symbol| target.strings[symbol.name as usize] == "current")
            .unwrap();
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        let matched = &report.matches[source_row];
        assert_eq!(matched.decision, MatchDecision::Accepted, "{report:#?}");
        assert_eq!(matched.target_row, Some(target_row as u32), "{report:#?}");
        let evidence = matched.evidence.as_ref().unwrap();
        assert_eq!(evidence.anchored_owner_match, Some(true));
    }

    #[test]
    fn strong_promoted_owner_is_itself_an_accepted_identity() {
        let source_text = "function before(value){return value+1}\
             function work(){let preload=load();return install(preload)}\
             work();work();\
             function after(left,right){return left*right}";
        let target_text = "function a(x){return x+1}\
             function decoy(){let candidate=load();return patch(candidate,1)}\
             function changed(){prepare();let preload=load();return install(preload)}\
             changed();changed();\
             function b(x,y){return x*y}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();
        let matched = &report.matches[symbol_row(&source, "work")];

        assert_eq!(matched.decision, MatchDecision::Accepted, "{report:#?}");
        assert_eq!(
            matched.target_row,
            Some(symbol_row(&target, "changed") as u32),
            "{report:#?}"
        );
        let evidence = matched.evidence.as_ref().unwrap();
        assert_eq!(evidence.promoted_owner_match, Some(true));
        assert!(
            evidence.promoted_owner_source_margin_bps.unwrap()
                >= MatcherConfig::default().min_margin_bps
        );
        assert!(
            evidence.promoted_owner_target_margin_bps.unwrap()
                >= MatcherConfig::default().min_margin_bps
        );
    }

    #[test]
    fn owner_promotion_cannot_claim_an_exact_anchor_target() {
        let source = analysis(
            "function before(){return 0}\
             function claimed(){return alpha()}\
             function rival(){return beta()}\
             function after(){return 1}",
        );
        let target = analysis(
            "function a(){return 0}\
             function x(){return alpha()}\
             function b(){return 1}",
        );
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let claimed_source = symbol_row(&source, "claimed");
        let rival_source = symbol_row(&source, "rival");
        let claimed_target = symbol_row(&target, "x") as u32;
        let mut exact = vec![None; source.symbols.len()];
        exact[claimed_source] = Some(claimed_target);
        let mut windows = vec![None; source.symbols.len()];
        windows[rival_source] = Some(AnchorWindow {
            source_left: 0,
            source_right: 4,
            target_left: 0,
            target_right: 2,
        });
        let anchors = promote_top_level_anchors(
            &source_index,
            &target_index,
            &exact,
            &windows,
            &MatcherConfig::default(),
        );

        assert_eq!(anchors[claimed_source].unwrap().target, claimed_target);
        assert!(anchors[rival_source].is_none());
    }

    #[test]
    fn promoted_owner_does_not_turn_a_changed_child_into_an_identity() {
        let source = analysis(
            "function before(value){return value+1}\
             function work(){let count=0;return count}\
             function after(left,right){return left*right}",
        );
        let target = analysis(
            "function a(x){return x+1}\
             function changed(){let current=make();return current}\
             function b(x,y){return x*y}",
        );
        let source_row = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "count")
            .unwrap();
        let target_row = target
            .symbols
            .iter()
            .position(|symbol| target.strings[symbol.name as usize] == "current")
            .unwrap();
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        let matched = &report.matches[source_row];
        assert_ne!(matched.decision, MatchDecision::Accepted, "{report:#?}");
        if matched.target_row == Some(target_row as u32) {
            let evidence = matched.evidence.as_ref().unwrap();
            assert_eq!(evidence.anchored_owner_exact, Some(false));
            assert!(!evidence.exact_shape);
        }
    }

    #[test]
    fn strong_owner_alignment_recovers_an_owner_local_exact_declaration() {
        let source_text = "function old(){let kept=stable();consume(kept);oldTail()}\
             function other(){let clone=stable();consume(clone);otherTail()}";
        let target_text = "function changed(){newHead();let x=stable();consume(x);newTail()}\
             function decoy(){let y=stable();consume(y);otherTail()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let source_row = symbol_row(&source, "kept");
        let target_row = symbol_row(&target, "x");
        let source_owner = source_index.contexts[source_row].owner_symbol.unwrap() as usize;
        let mut owners = vec![None; source.symbols.len()];
        owners[source_owner] = Some(owner_anchor(
            symbol_row(&target, "changed") as u32,
            false,
            true,
        ));
        let empty = vec![None; source.symbols.len()];
        let targets = exact_owner_local_targets(
            &source_index,
            &target_index,
            &owners,
            &empty,
            &empty,
            &HashSet::new(),
        );

        assert_eq!(targets[source_row], Some(target_row as u32));
    }

    #[test]
    fn strong_owner_alignment_recovers_an_exact_binding_across_block_levels() {
        let source_text = "function old(){let kept=stable();consume(kept);oldTail()}";
        let target_text =
            "function changed(){for(const item of items){const x=stable();consume(x)}newTail()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let source_row = symbol_row(&source, "kept");
        let target_row = symbol_row(&target, "x");
        let source_owner = source_index.contexts[source_row].owner_symbol.unwrap() as usize;
        let target_owner = target_index.contexts[target_row].owner_symbol.unwrap();
        let mut owners = vec![None; source.symbols.len()];
        owners[source_owner] = Some(owner_anchor(target_owner, false, true));
        let empty = vec![None; source.symbols.len()];
        let targets = exact_owner_local_targets(
            &source_index,
            &target_index,
            &owners,
            &empty,
            &empty,
            &HashSet::new(),
        );

        assert_ne!(
            source_index.contexts[source_row].scope_kind,
            target_index.contexts[target_row].scope_kind
        );
        assert_ne!(
            source_index.contexts[source_row].symbol_kind,
            target_index.contexts[target_row].symbol_kind
        );
        assert!(!compatible(
            &source_index.contexts[source_row],
            &target_index.contexts[target_row],
            MatcherConfig::default().max_size_ratio,
        ));
        assert!(compatible_across_owner_levels(
            &source_index.contexts[source_row],
            &target_index.contexts[target_row],
            MatcherConfig::default().max_size_ratio,
        ));
        assert_eq!(targets[source_row], Some(target_row as u32));
    }

    #[test]
    fn repeated_cross_level_exact_bindings_remain_ambiguous() {
        let source_text =
            "function old(){let first=stable();let second=stable();consume(first,second)}";
        let target_text = "function changed(){for(const item of items){const x=stable();const y=stable();consume(x,y)}}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let source_row = symbol_row(&source, "first");
        let target_row = symbol_row(&target, "x");
        let source_owner = source_index.contexts[source_row].owner_symbol.unwrap() as usize;
        let target_owner = target_index.contexts[target_row].owner_symbol.unwrap();
        let mut owners = vec![None; source.symbols.len()];
        owners[source_owner] = Some(owner_anchor(target_owner, false, true));
        let empty = vec![None; source.symbols.len()];
        let targets = exact_owner_local_targets(
            &source_index,
            &target_index,
            &owners,
            &empty,
            &empty,
            &HashSet::new(),
        );

        assert!(targets.iter().all(Option::is_none));
    }

    #[test]
    fn repeated_exact_declarations_inside_one_owner_remain_ambiguous() {
        let source_text =
            "function old(){let first=stable();let second=stable();consume(first,second)}";
        let target_text =
            "function changed(){let x=stable();let y=stable();consume(x,y);newTail()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let source_row = symbol_row(&source, "first");
        let source_owner = source_index.contexts[source_row].owner_symbol.unwrap() as usize;
        let mut owners = vec![None; source.symbols.len()];
        owners[source_owner] = Some(owner_anchor(
            symbol_row(&target, "changed") as u32,
            false,
            true,
        ));
        let empty = vec![None; source.symbols.len()];
        let targets = exact_owner_local_targets(
            &source_index,
            &target_index,
            &owners,
            &empty,
            &empty,
            &HashSet::new(),
        );

        assert_eq!(targets[symbol_row(&source, "first")], None);
        assert_eq!(targets[symbol_row(&source, "second")], None);
    }

    #[test]
    fn weak_owner_alignment_cannot_authorize_owner_local_exactness() {
        let source_text = "function old(){let kept=stable();consume(kept);oldTail()}";
        let target_text = "function changed(){newHead();let x=stable();consume(x);newTail()}";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let source_row = symbol_row(&source, "kept");
        let source_owner = source_index.contexts[source_row].owner_symbol.unwrap() as usize;
        let mut owners = vec![None; source.symbols.len()];
        owners[source_owner] = Some(owner_anchor(
            symbol_row(&target, "changed") as u32,
            false,
            false,
        ));
        let empty = vec![None; source.symbols.len()];
        let targets = exact_owner_local_targets(
            &source_index,
            &target_index,
            &owners,
            &empty,
            &empty,
            &HashSet::new(),
        );

        assert_eq!(targets[source_row], None);
    }

    #[test]
    fn exact_import_specifier_maps_inside_the_global_scope_bucket() {
        let source_text = "import {readFile as oldRead,readdirSync as oldDir} from 'node:fs';";
        let target_text = "import {statSync as z,readFile as a,readdirSync as b} from 'node:fs';";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let empty = vec![None; source.symbols.len()];
        let targets = exact_scope_local_targets(
            &source_index,
            &target_index,
            &empty,
            &empty,
            &HashSet::new(),
        );

        assert_eq!(
            targets[symbol_row(&source, "oldDir")],
            Some(symbol_row(&target, "b") as u32)
        );
    }

    #[test]
    fn repeated_import_specifiers_remain_ambiguous_in_the_scope_bucket() {
        let source_text = "import {readdirSync as first,readdirSync as second} from 'node:fs';";
        let target_text = "import {readdirSync as x,readdirSync as y} from 'node:fs';";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let empty = vec![None; source.symbols.len()];
        let targets = exact_scope_local_targets(
            &source_index,
            &target_index,
            &empty,
            &empty,
            &HashSet::new(),
        );

        assert_eq!(targets[symbol_row(&source, "first")], None);
        assert_eq!(targets[symbol_row(&source, "second")], None);
    }

    #[test]
    fn scope_bucket_recomputes_uniqueness_after_stronger_claims() {
        let source_text = "import {readdirSync as first,readdirSync as second} from 'node:fs';";
        let target_text = "import {readdirSync as x,readdirSync as y} from 'node:fs';";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_index =
            ContextIndex::build_with_source(&source, 24, 64, None, Some(source_text)).unwrap();
        let target_index =
            ContextIndex::build_with_source(&target, 24, 64, None, Some(target_text)).unwrap();
        let mut exact = vec![None; source.symbols.len()];
        let claimed_target = symbol_row(&target, "y") as u32;
        exact[symbol_row(&source, "second")] = Some(claimed_target);
        let targets = exact_scope_local_targets(
            &source_index,
            &target_index,
            &exact,
            &vec![None; source.symbols.len()],
            &HashSet::from([claimed_target]),
        );

        assert_eq!(
            targets[symbol_row(&source, "first")],
            Some(symbol_row(&target, "x") as u32)
        );
    }

    #[test]
    fn exact_owner_precedence_controls_cross_owner_normalized_targets() {
        let source = analysis("function old(){let kept=0;return kept}");
        let target = analysis("function changed(){let x=0;return x}");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let source_context = &source_index.contexts[symbol_row(&source, "kept")];
        let mut target_context = target_index.contexts[symbol_row(&target, "x")].clone();
        let actual_owner = target_context.owner_symbol.unwrap();
        let other_owner = actual_owner.saturating_add(1);

        assert!(normalized_target_allowed(
            source_context,
            &target_context,
            Some(owner_anchor(actual_owner, true, true))
        ));
        assert!(!normalized_target_allowed(
            source_context,
            &target_context,
            Some(owner_anchor(other_owner, true, true))
        ));
        assert!(normalized_target_allowed(
            source_context,
            &target_context,
            Some(owner_anchor(other_owner, false, true))
        ));
        assert!(!normalized_target_allowed(
            source_context,
            &target_context,
            Some(owner_anchor(other_owner, false, false))
        ));

        target_context.roles = [0; 6];
        assert!(!normalized_target_allowed(
            source_context,
            &target_context,
            Some(owner_anchor(other_owner, false, true))
        ));
    }

    #[test]
    fn direct_exact_identity_score_survives_an_owner_mismatch() {
        let source = analysis("function old(){let kept=0;return kept}");
        let target = analysis("function changed(){let x=0;return x}");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let source_context = &source_index.contexts[symbol_row(&source, "kept")];
        let target_context = &target_index.contexts[symbol_row(&target, "x")];
        let exact = ExactPairEvidence {
            unique: true,
            ..ExactPairEvidence::default()
        };
        let baseline = score_pair(source_context, target_context, exact, None, None, None);
        let mismatched = score_pair(
            source_context,
            target_context,
            exact,
            None,
            Some(owner_anchor(
                target_context.owner_symbol.unwrap().saturating_add(1),
                false,
                true,
            )),
            None,
        );

        assert_eq!(baseline.score, mismatched.score);
        assert_eq!(mismatched.evidence.anchored_owner_match, Some(false));
    }

    #[test]
    fn weak_role_agreement_rejects_a_non_exact_top_level_window_match() {
        let source = analysis(
            "function before(value){return value+1}\
             function old(){return 1}old();\
             function after(left,right){return left*right}",
        );
        let target = analysis(
            "function a(x){return x+1}\
             function replacement(){return 1+2}\
             function b(x,y){return x*y}",
        );
        let source_row = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "old")
            .unwrap();
        let output = match_analyses_with_diagnostics(
            &source,
            &target,
            MatcherConfig::default(),
            DiagnosticConfig {
                top_k: 2,
                max_rows: source.symbols.len(),
            },
        )
        .unwrap();
        assert_eq!(
            output.report.matches[source_row].decision,
            MatchDecision::Abstained,
            "{:#?}",
            output.report
        );
        let diagnostic = output
            .diagnostics
            .unwrap()
            .rows
            .into_iter()
            .find(|row| row.source_row == source_row as u32)
            .unwrap();
        assert!(diagnostic
            .rejection_reasons
            .contains(&RejectionReason::NeighborhoodEvidenceInsufficient));
    }

    #[test]
    fn candidate_absence_without_alignment_remains_ambiguous() {
        let source = analysis("let removed=1");
        let target = analysis("");
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        assert_eq!(report.stats.source_without_candidates, 1);
        assert_eq!(report.source_lineage[0].state, LineageState::Ambiguous);
        assert_eq!(report.source_lineage[0].basis, LineageBasis::Unresolved);
        assert_eq!(report.lineage_stats.source_deleted, 0);
    }

    #[test]
    fn complete_anchor_windows_confirm_deleted_and_new_symbols() {
        let source = analysis(
            "function before(value){return value+1}\
             let removed=0;\
             function after(left,right){return left*right}",
        );
        let target = analysis(
            "function a(x){return x+1}\
             class Added{}\
             function b(x,y){return x*y}",
        );
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        let removed = source
            .symbols
            .iter()
            .position(|symbol| source.strings[symbol.name as usize] == "removed")
            .unwrap();
        let added = target
            .symbols
            .iter()
            .position(|symbol| target.strings[symbol.name as usize] == "Added")
            .unwrap();
        assert_eq!(report.source_lineage[removed].state, LineageState::Deleted);
        assert_eq!(report.target_lineage[added].state, LineageState::New);
        assert_eq!(
            report.source_lineage[removed].basis,
            LineageBasis::CompleteAnchorWindow
        );
        assert_eq!(
            report.target_lineage[added].basis,
            LineageBasis::CompleteAnchorWindow
        );
        assert_eq!(report.lineage_stats.source_deleted, 1);
        assert_eq!(report.lineage_stats.target_new, 1);
    }

    #[test]
    fn candidate_outside_an_anchor_window_prevents_false_absence() {
        let source = analysis("let moved=0");
        let target = analysis("let relocated=0");
        let source_index = ContextIndex::build(&source, 24, 64, None).unwrap();
        let target_index = ContextIndex::build(&target, 24, 64, None).unwrap();
        let candidate = score_pair(
            &source_index.contexts[0],
            &target_index.contexts[0],
            ExactPairEvidence::default(),
            None,
            None,
            None,
        );
        let matched = SymbolMatch {
            source_row: 0,
            source_symbol_id: source.symbols[0].id.to_hex(),
            target_row: Some(0),
            target_symbol_id: Some(target.symbols[0].id.to_hex()),
            decision: MatchDecision::Abstained,
            confidence: ConfidenceTier::Low,
            score_bps: candidate.score,
            source_margin_bps: 0,
            target_margin_bps: 0,
            candidate_count: 1,
            candidates_truncated: false,
            evidence: Some(candidate.evidence.clone()),
        };
        let window = Some(AnchorWindow {
            source_left: 0,
            source_right: 2,
            target_left: 0,
            target_right: 2,
        });
        let (source_lineage, target_lineage) = classify_lineage(
            &source,
            &target,
            &source_index,
            &target_index,
            &[matched],
            &[false],
            &[window],
            &[window],
            &[vec![candidate]],
        )
        .unwrap();
        assert_eq!(source_lineage[0].state, LineageState::Ambiguous);
        assert_eq!(target_lineage[0].state, LineageState::Ambiguous);
    }

    #[test]
    fn shared_source_map_origin_classifies_split_and_merge() {
        let split_source = analysis("let original=1");
        let split_target = analysis("let left=1,right=1");
        let origin = [7u8; 32];
        let source_origins = vec![Some(origin)];
        let target_origins = vec![Some(origin); 2];
        let split = match_analyses_internal(
            &split_source,
            &split_target,
            MatcherConfig::default(),
            Some(&source_origins),
            Some(&target_origins),
            Some("11".repeat(32)),
            Some("22".repeat(32)),
            None,
            None,
        )
        .unwrap()
        .report;
        split.validate().unwrap();
        assert_eq!(split.source_lineage[0].state, LineageState::Split);
        assert_eq!(split.source_lineage[0].counterparts.len(), 2);
        assert!(split
            .target_lineage
            .iter()
            .all(|relation| relation.state == LineageState::Split));

        let merge_source = analysis("let left=1,right=1");
        let merge_target = analysis("let combined=1");
        let source_origins = vec![Some(origin); 2];
        let target_origins = vec![Some(origin)];
        let merged = match_analyses_internal(
            &merge_source,
            &merge_target,
            MatcherConfig::default(),
            Some(&source_origins),
            Some(&target_origins),
            Some("33".repeat(32)),
            Some("44".repeat(32)),
            None,
            None,
        )
        .unwrap()
        .report;
        merged.validate().unwrap();
        assert!(merged
            .source_lineage
            .iter()
            .all(|relation| relation.state == LineageState::Merged));
        assert_eq!(merged.target_lineage[0].state, LineageState::Merged);
        assert_eq!(merged.target_lineage[0].counterparts.len(), 2);
    }

    #[test]
    fn unique_source_map_origin_is_a_persistent_identity_anchor() {
        let source = analysis("function old(){return 1}");
        let target = analysis("function changed(){if(flag)return make();return fallback()}");
        let source_origins = vec![Some([9u8; 32])];
        let target_origins = vec![Some([9u8; 32])];
        let report = match_analyses_internal(
            &source,
            &target,
            MatcherConfig::default(),
            Some(&source_origins),
            Some(&target_origins),
            Some("55".repeat(32)),
            Some("66".repeat(32)),
            None,
            None,
        )
        .unwrap()
        .report;
        assert_eq!(report.stats.accepted, 1, "{report:#?}");
        assert_eq!(report.stats.source_map_unique_anchors, 1);
        assert_eq!(report.source_lineage[0].state, LineageState::Persistent);
        assert_eq!(
            report.matches[0]
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.source_map_origin_match),
            Some(true)
        );
    }

    #[test]
    fn bounded_diagnostics_explain_and_sample_failed_candidates() {
        let source = analysis("function a(){return 1} function b(){return 1}");
        let target = analysis("function x(){return 1} function y(){return 1}");
        let config = MatcherConfig::default();
        let baseline = match_analyses(&source, &target, config.clone()).unwrap();
        let output = match_analyses_with_diagnostics(
            &source,
            &target,
            config,
            DiagnosticConfig {
                top_k: 2,
                max_rows: 1,
            },
        )
        .unwrap();
        assert_eq!(output.report, baseline);
        let diagnostics = output.diagnostics.unwrap();
        diagnostics.validate().unwrap();
        assert_eq!(diagnostics.eligible_rows, 2);
        assert_eq!(diagnostics.sampled_rows, 1);
        assert_eq!(diagnostics.rows.len(), 1);
        assert_eq!(diagnostics.rows[0].candidates.len(), 2);
        assert_eq!(
            diagnostics
                .primary_rejection_counts
                .get(&RejectionReason::SourceMarginBelowMinimum),
            Some(&2)
        );
        assert!(diagnostics.rows[0]
            .rejection_reasons
            .contains(&RejectionReason::SourceMarginBelowMinimum));
        assert!(diagnostics.rows[0]
            .candidates
            .iter()
            .all(|candidate| candidate.target_rank > 0));

        let second = match_analyses_with_diagnostics(
            &source,
            &target,
            MatcherConfig::default(),
            DiagnosticConfig {
                top_k: 2,
                max_rows: 1,
            },
        )
        .unwrap()
        .diagnostics
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&diagnostics).unwrap(),
            serde_json::to_vec(&second).unwrap()
        );
    }

    #[test]
    fn repeated_exact_shapes_do_not_expand_into_all_pairs() {
        let source_text = (0..256)
            .map(|index| format!("function source_{index}(){{return 1}}"))
            .collect::<String>();
        let target_text = (0..256)
            .map(|index| format!("function target_{index}(){{return 1}}"))
            .collect::<String>();
        let source = analysis(&source_text);
        let target = analysis(&target_text);
        let config = MatcherConfig {
            max_candidates: 8,
            ..MatcherConfig::default()
        };
        let report = match_analyses(&source, &target, config).unwrap();
        assert!(
            report.stats.candidate_pairs
                <= report.stats.source_symbols * report.config.max_candidates as u64,
            "non-unique exact postings expanded beyond the candidate cap: {:#?}",
            report.stats
        );
        assert!(
            report.stats.candidate_pairs
                < report.stats.source_symbols * report.stats.target_symbols
        );
    }

    #[test]
    fn inserted_unrelated_symbols_do_not_break_exact_matches() {
        let source = analysis("function a(x){return x+1} function b(x){return x*2}");
        let target = analysis(
            "function noise(){return null} function q(y){return y+1} function r(y){return y*2}",
        );
        let report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        assert_eq!(report.stats.accepted, 4, "{report:#?}");
        assert!(report.stats.target_without_candidates >= 1);
        assert!(report
            .target_lineage
            .iter()
            .any(|relation| relation.state == LineageState::Ambiguous));
        assert!(report.stats.expensive_comparisons < 25);
    }

    #[test]
    fn report_is_byte_deterministic() {
        let source = analysis("const value = 1; function read(){ return value; }");
        let target = analysis("const a = 1; function b(){ return a; }");
        let first = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        let second = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&second).unwrap()
        );
    }

    #[test]
    fn report_validation_binds_rows_to_stable_ids() {
        let source = analysis("function descriptive(value) { return value + 1; }");
        let target = analysis("function a(b) { return b + 1; }");
        let mut report = match_analyses(&source, &target, MatcherConfig::default()).unwrap();
        report.validate_against(&source, &target).unwrap();
        report.matches[0].source_symbol_id = "00".repeat(32);
        assert!(report.validate_against(&source, &target).is_err());
    }

    #[test]
    fn normalized_region_report_requires_exact_source_bytes() {
        let source_text = "function descriptive(value) { return value + 1; }";
        let target_text = "function a(b) { return b + 1; }";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let report = match_analyses_with_sources(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
        )
        .unwrap();
        report
            .validate_against_with_sources(&source, &target, source_text, target_text)
            .unwrap();
        assert!(report.validate_against(&source, &target).is_err());
        assert!(report
            .validate_against_with_sources(
                &source,
                &target,
                "function forged(value) { return value + 1; }",
                target_text,
            )
            .is_err());
    }

    #[test]
    fn source_maps_bind_raw_digests_and_gate_impossible_origins() {
        let source_text = "function descriptive(value) { return value + 1; }";
        let target_text = "function a(b) { return b + 1; }";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let source_map = SourceMap::parse(
            br#"{"version":3,"sources":["original.js"],"names":[],"mappings":"AAAA"}"#,
            crate::sourcemap::SourceMapLimits::default(),
        )
        .unwrap();
        let target_map = SourceMap::parse(
            br#"{"version":3,"sources":["original.js"],"names":[],"mappings":"AAAA"}"#,
            crate::sourcemap::SourceMapLimits::default(),
        )
        .unwrap();
        let report = match_analyses_with_source_maps(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
            &source_map,
            &target_map,
        )
        .unwrap();
        let source_map_digest = hex(&source_map.digest());
        assert_eq!(
            report.source_map_source_digest.as_deref(),
            Some(source_map_digest.as_str())
        );
        assert!(report.matches.iter().any(|matched| {
            matched
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.source_map_origin_match)
                == Some(true)
        }));
        report
            .validate_against_with_source_maps(
                &source,
                &target,
                source_text,
                target_text,
                &source_map,
                &target_map,
            )
            .unwrap();

        let mismatched_target_map = SourceMap::parse(
            br#"{"version":3,"sources":["original.js"],"names":[],"mappings":"AACA"}"#,
            crate::sourcemap::SourceMapLimits::default(),
        )
        .unwrap();
        let gated = match_analyses_with_source_maps(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
            &source_map,
            &mismatched_target_map,
        )
        .unwrap();
        assert!(gated.stats.accepted <= report.stats.accepted);
        assert!(gated.matches.iter().all(|matched| {
            matched
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.source_map_origin_match)
                != Some(true)
        }));
    }

    #[test]
    fn source_map_validation_rejects_wrong_generated_bytes_or_map() {
        let source_text = "function a(value) { return value; }";
        let target_text = "function b(other) { return other; }";
        let source = analysis(source_text);
        let target = analysis(target_text);
        let map = SourceMap::parse(
            br#"{"version":3,"sources":["original.js"],"names":[],"mappings":"AAAA"}"#,
            crate::sourcemap::SourceMapLimits::default(),
        )
        .unwrap();
        let report = match_analyses_with_source_maps(
            &source,
            &target,
            MatcherConfig::default(),
            source_text,
            target_text,
            &map,
            &map,
        )
        .unwrap();
        assert!(report
            .validate_against_with_source_maps(
                &source,
                &target,
                "function forged(value) { return value; }",
                target_text,
                &map,
                &map,
            )
            .is_err());
        assert!(report.validate_against(&source, &target).is_err());
    }
}
