//! Reviewable parameter display names under an explicit assignment model.
//!
//! These are proposals only. No lineage match, name approval, or JavaScript
//! binding is changed by this module.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ambiguity::{solve, validate_domain_size, AmbiguityStatus, CandidateDomain};
use crate::analysis::{Analysis, AnalysisSymbolKind, StableId};
use crate::lineage::{semantic_container, LineageReport, MatchDecision};
use crate::naming::{NameState, SemanticNameDocument};

pub const PARAMETER_PROPOSAL_FORMAT: &str = "astdiff.parameter-name-proposals.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedParameterEdge {
    pub source_symbol_id: String,
    pub target_symbol_id: String,
    /// Human-review or independent witness reference supplied by the caller.
    pub evidence_reference: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParameterCandidateEdge {
    pub source_symbol_id: String,
    pub target_symbol_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerCandidateDomain {
    pub source_owner_id: String,
    pub target_owner_id: String,
    /// The complete admissible set for this owner pair. An empty set is valid.
    pub edges: Vec<ParameterCandidateEdge>,
    pub complete: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParameterNamingOptions {
    /// User-selected assumption, not a fact inferred from the minified code.
    #[serde(default)]
    pub all_old_survive: bool,
    /// These are independent evidence, not accepted matcher hypotheses.
    #[serde(default)]
    pub confirmed_edges: Vec<ConfirmedParameterEdge>,
    /// Omit for all compatible parameter pairs in an owner group.
    #[serde(default)]
    pub candidate_domains: Vec<OwnerCandidateDomain>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProposalBasis {
    IndependentlyConfirmed,
    CanonicalPolicy,
    CanonicalUnassigned,
    NewUnderSurvivalAssumption,
    Unresolved,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParameterNameProposal {
    pub target_row: u32,
    pub target_symbol_id: String,
    pub target_slot: usize,
    pub proposed_name: Option<String>,
    pub basis: ProposalBasis,
    /// A policy representative never confirms the historical source binding.
    pub historical_identity_confirmed: bool,
    pub representative_source_symbol_id: Option<String>,
    pub possible_source_symbol_ids: Vec<String>,
    pub possibly_new_under_assumption: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParameterOwnerProposal {
    pub source_owner_id: String,
    pub target_owner_id: String,
    pub owner_match_conditional: bool,
    pub candidate_domain_origin: String,
    pub candidate_edge_count: usize,
    pub status: AmbiguityStatus,
    pub source_parameter_ids: Vec<String>,
    pub target_parameter_ids: Vec<String>,
    pub confirmed_edges: Vec<ConfirmedParameterEdge>,
    pub forced_under_assumption: Vec<ParameterCandidateEdge>,
    pub proposals: Vec<ParameterNameProposal>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParameterNameProposalDocument {
    pub format: String,
    pub lineage_algorithm: String,
    pub lineage_config_digest: String,
    /// SHA-256 of the deterministic JSON serialization of each exact input.
    pub lineage_report_digest: String,
    pub source_analysis_digest: String,
    pub target_analysis_digest: String,
    pub source_naming_document_digest: String,
    pub options_digest: String,
    pub source_digest: String,
    pub target_digest: String,
    pub source_name_revision: u64,
    pub all_old_survive_assumption: bool,
    pub owners: Vec<ParameterOwnerProposal>,
    pub skipped_owner_count: usize,
}

impl ParameterNameProposalDocument {
    /// Verify both input binding and the complete deterministic proposal body.
    /// This does not promote a policy edge into confirmed lineage.
    pub fn validate_replay(
        &self,
        source: &Analysis,
        target: &Analysis,
        report: &LineageReport,
        source_names: &SemanticNameDocument,
        options: &ParameterNamingOptions,
    ) -> Result<()> {
        if self != &propose_parameter_names(source, target, report, source_names, options)? {
            bail!("parameter proposal differs from replayed inputs");
        }
        Ok(())
    }
}

fn digest_serialized<T: Serialize>(value: &T) -> Result<String> {
    let bytes = serde_json::to_vec(value)?;
    Ok(StableId(Sha256::digest(&bytes).into()).to_hex())
}

/// The caller must have fully validated reports bound to JavaScript bytes and
/// source maps with their corresponding validation API. This function checks
/// the report structure, digests, and rows, but cannot reconstruct missing
/// source text or source-map inputs from an `Analysis` alone.
pub fn propose_parameter_names(
    source: &Analysis,
    target: &Analysis,
    report: &LineageReport,
    source_names: &SemanticNameDocument,
    options: &ParameterNamingOptions,
) -> Result<ParameterNameProposalDocument> {
    source.validate()?;
    target.validate()?;
    report.validate()?;
    source_names.validate_against(source)?;
    if report.source_digest != StableId(source.source_digest).to_hex()
        || report.target_digest != StableId(target.source_digest).to_hex()
        || report.matches.len() != source.symbols.len()
    {
        bail!("lineage report is not bound to these analyses");
    }
    for entry in &report.matches {
        let source_symbol = source
            .symbols
            .get(entry.source_row as usize)
            .ok_or_else(|| anyhow::anyhow!("lineage source row is out of range"))?;
        if entry.source_symbol_id != source_symbol.id.to_hex() {
            bail!("lineage source ID mismatch");
        }
        if let Some(target_row) = entry.target_row {
            let target_symbol = target
                .symbols
                .get(target_row as usize)
                .ok_or_else(|| anyhow::anyhow!("lineage target row is out of range"))?;
            if entry.target_symbol_id.as_deref() != Some(target_symbol.id.to_hex().as_str()) {
                bail!("lineage target ID mismatch");
            }
        }
    }
    let source_rows = id_rows(source);
    let target_rows = id_rows(target);
    let source_parameter_groups = parameter_groups(source);
    let target_parameter_groups = parameter_groups(target);
    let approved_names = source_names
        .symbols
        .iter()
        .filter(|entry| entry.state == NameState::Approved)
        .filter_map(|entry| {
            entry
                .semantic_name
                .as_ref()
                .map(|name| (entry.symbol_id.clone(), name.clone()))
        })
        .collect::<HashMap<_, _>>();
    let approved_name_values = approved_names.values().cloned().collect::<HashSet<_>>();
    // A globally reserved set is conservative: it avoids proposing a display
    // name that would obviously collide with an existing generated binding.
    let generated_names = target
        .symbols
        .iter()
        .map(|symbol| target.strings[symbol.name as usize].clone())
        .collect::<HashSet<_>>();
    let mut used_proposals = HashSet::<String>::new();
    let mut owner_domains = BTreeMap::<(String, String), &OwnerCandidateDomain>::new();
    for domain in &options.candidate_domains {
        if owner_domains
            .insert(
                (
                    domain.source_owner_id.clone(),
                    domain.target_owner_id.clone(),
                ),
                domain,
            )
            .is_some()
        {
            bail!("duplicate owner candidate domain");
        }
    }
    for pin in &options.confirmed_edges {
        if pin.evidence_reference.trim().is_empty()
            || pin.evidence_reference.len() > 256
            || pin.evidence_reference.chars().any(char::is_control)
        {
            bail!("confirmed parameter edge requires a short evidence reference");
        }
    }
    let mut used_domains = BTreeSet::new();
    let mut used_pins = BTreeSet::new();
    let mut owners = Vec::new();
    let mut skipped = 0;
    for match_row in &report.matches {
        if match_row.decision != MatchDecision::Accepted || match_row.candidates_truncated {
            continue;
        }
        let Some(target_owner_row) = match_row.target_row else {
            continue;
        };
        let source_owner_row = match_row.source_row;
        if source.symbols[source_owner_row as usize].kind != AnalysisSymbolKind::Function
            || target.symbols[target_owner_row as usize].kind != AnalysisSymbolKind::Function
        {
            continue;
        }
        let source_owner_node = semantic_container(
            source,
            source.symbols[source_owner_row as usize].declaration_node as usize,
        );
        let target_owner_node = semantic_container(
            target,
            target.symbols[target_owner_row as usize].declaration_node as usize,
        );
        if source.strings[source.nodes[source_owner_node].kind as usize] != "function_declaration"
            || target.strings[target.nodes[target_owner_node].kind as usize]
                != "function_declaration"
        {
            skipped += 1;
            continue;
        }
        let old = source_parameter_groups
            .get(&source_owner_node)
            .cloned()
            .unwrap_or_default();
        let new = target_parameter_groups
            .get(&target_owner_node)
            .cloned()
            .unwrap_or_default();
        // A destructuring/default/rest formal can bind several names or has
        // behavior beyond a simple positional binding. The current solver's
        // vertices are simple formals only; do not mislabel binding rows as
        // independent JavaScript argument slots.
        if !simple_formals(source, source_owner_node, &old)
            || !simple_formals(target, target_owner_node, &new)
        {
            skipped += 1;
            continue;
        }
        if old.is_empty() && new.is_empty() {
            continue;
        }
        let owner_key = (
            match_row.source_symbol_id.clone(),
            match_row.target_symbol_id.clone().expect("accepted target"),
        );
        let supplied = owner_domains.get(&owner_key).copied();
        if supplied.is_some() {
            used_domains.insert(owner_key.clone());
        }
        // Check the complete dense-domain size before constructing its
        // quadratic edge vector or converting a supplied edge list.
        bounded_edge_count(
            old.len(),
            new.len(),
            supplied.map(|domain| domain.edges.len()),
        )?;
        let old_ids = old
            .iter()
            .map(|&r| source.symbols[r].id.to_hex())
            .collect::<Vec<_>>();
        let new_ids = new
            .iter()
            .map(|&r| target.symbols[r].id.to_hex())
            .collect::<Vec<_>>();
        let old_slot = old_ids
            .iter()
            .enumerate()
            .map(|(i, id)| (id.clone(), i))
            .collect::<HashMap<_, _>>();
        let new_slot = new_ids
            .iter()
            .enumerate()
            .map(|(i, id)| (id.clone(), i))
            .collect::<HashMap<_, _>>();
        let edges = if let Some(domain) = supplied {
            let mut result = Vec::with_capacity(domain.edges.len());
            for edge in &domain.edges {
                let s = *old_slot
                    .get(&edge.source_symbol_id)
                    .ok_or_else(|| anyhow::anyhow!("candidate source is outside owner"))?;
                let t = *new_slot
                    .get(&edge.target_symbol_id)
                    .ok_or_else(|| anyhow::anyhow!("candidate target is outside owner"))?;
                result.push((s, t));
            }
            result
        } else {
            (0..old.len())
                .flat_map(|s| (0..new.len()).map(move |t| (s, t)))
                .collect()
        };
        let mut pins = Vec::new();
        for pin in &options.confirmed_edges {
            if let (Some(&s), Some(&t)) = (
                old_slot.get(&pin.source_symbol_id),
                new_slot.get(&pin.target_symbol_id),
            ) {
                if !used_pins.insert((pin.source_symbol_id.clone(), pin.target_symbol_id.clone())) {
                    bail!("duplicate confirmed parameter edge");
                }
                pins.push((s, t));
            }
        }
        let candidate_edge_count = edges.len();
        let solution = solve(&CandidateDomain {
            source_count: old.len(),
            target_count: new.len(),
            edges,
            confirmed: pins.clone(),
            all_old_survive: options.all_old_survive,
            complete: supplied.is_none_or(|domain| domain.complete),
        })?;
        let representative = solution
            .canonical_representative
            .iter()
            .map(|&(s, t)| (t, s))
            .collect::<HashMap<_, _>>();
        let confirmed = pins.iter().map(|&(s, t)| (t, s)).collect::<HashMap<_, _>>();
        let mut possible_by_target = vec![Vec::new(); new.len()];
        for &(s, t) in &solution.possible_edges {
            possible_by_target[t].push(old_ids[s].clone());
        }
        let mut proposals = Vec::with_capacity(new.len());
        let mut owner_used = HashSet::new();
        for (slot, &target_row) in new.iter().enumerate() {
            let source_slot = confirmed
                .get(&slot)
                .copied()
                .or_else(|| representative.get(&slot).copied());
            let possible_source_symbol_ids = if let Some(&s) = confirmed.get(&slot) {
                vec![old_ids[s].clone()]
            } else {
                possible_by_target[slot].clone()
            };
            let basis = if confirmed.contains_key(&slot) {
                ProposalBasis::IndependentlyConfirmed
            } else if source_slot.is_some() {
                ProposalBasis::CanonicalPolicy
            } else if solution.status != AmbiguityStatus::ResolvedUnderAssumption {
                ProposalBasis::Unresolved
            } else if solution.forced_new_targets.contains(&slot) {
                ProposalBasis::NewUnderSurvivalAssumption
            } else {
                ProposalBasis::CanonicalUnassigned
            };
            let desired = source_slot.and_then(|s| approved_names.get(&old_ids[s]).cloned());
            let proposed_name = if basis == ProposalBasis::Unresolved {
                None
            } else {
                let preferred = desired
                    .filter(|name| !generated_names.contains(name) && !owner_used.contains(name));
                let name = preferred.unwrap_or_else(|| {
                    let mut index = slot + 1;
                    loop {
                        let candidate = format!("arg{index}");
                        if !generated_names.contains(&candidate)
                            && !used_proposals.contains(&candidate)
                            && !owner_used.contains(&candidate)
                            && !approved_name_values.contains(&candidate)
                        {
                            break candidate;
                        }
                        index += 1;
                    }
                });
                owner_used.insert(name.clone());
                used_proposals.insert(name.clone());
                Some(name)
            };
            proposals.push(ParameterNameProposal {
                target_row: target_row as u32,
                target_symbol_id: new_ids[slot].clone(),
                target_slot: slot,
                proposed_name,
                basis,
                historical_identity_confirmed: confirmed.contains_key(&slot),
                representative_source_symbol_id: source_slot.map(|s| old_ids[s].clone()),
                possible_source_symbol_ids,
                possibly_new_under_assumption: (solution.status
                    == AmbiguityStatus::ResolvedUnderAssumption)
                    .then(|| solution.possibly_new_targets.contains(&slot)),
            });
        }
        owners.push(ParameterOwnerProposal {
            source_owner_id: owner_key.0,
            target_owner_id: owner_key.1,
            owner_match_conditional: true,
            candidate_domain_origin: if supplied.is_some() {
                "supplied"
            } else {
                "all_compatible"
            }
            .into(),
            candidate_edge_count,
            status: solution.status,
            source_parameter_ids: old_ids,
            target_parameter_ids: new_ids,
            confirmed_edges: options
                .confirmed_edges
                .iter()
                .filter(|pin| {
                    old_slot.contains_key(&pin.source_symbol_id)
                        && new_slot.contains_key(&pin.target_symbol_id)
                })
                .cloned()
                .collect(),
            forced_under_assumption: solution
                .forced_edges
                .iter()
                .filter(|edge| !pins.contains(edge))
                .map(|&(s, t)| ParameterCandidateEdge {
                    source_symbol_id: source.symbols[old[s]].id.to_hex(),
                    target_symbol_id: target.symbols[new[t]].id.to_hex(),
                })
                .collect(),
            proposals,
        });
    }
    if used_domains.len() != owner_domains.len() {
        bail!("candidate domain does not name an eligible accepted function owner");
    }
    if used_pins.len() != options.confirmed_edges.len() {
        bail!("confirmed parameter edge does not belong to an eligible accepted function owner");
    }
    // Id sets are independently checked above; this keeps accidental reuse of
    // the same identifier in multiple owner domains from passing unnoticed.
    if source_rows.len() != source.symbols.len() || target_rows.len() != target.symbols.len() {
        bail!("duplicate stable symbol ID");
    }
    owners.sort_by(|a, b| a.target_owner_id.cmp(&b.target_owner_id));
    Ok(ParameterNameProposalDocument {
        format: PARAMETER_PROPOSAL_FORMAT.to_string(),
        lineage_algorithm: report.algorithm.clone(),
        lineage_config_digest: report.config_digest.clone(),
        lineage_report_digest: digest_serialized(report)?,
        source_analysis_digest: digest_serialized(source)?,
        target_analysis_digest: digest_serialized(target)?,
        source_naming_document_digest: digest_serialized(source_names)?,
        options_digest: digest_serialized(options)?,
        source_digest: report.source_digest.clone(),
        target_digest: report.target_digest.clone(),
        source_name_revision: source_names.revision,
        all_old_survive_assumption: options.all_old_survive,
        owners,
        skipped_owner_count: skipped,
    })
}

fn id_rows(analysis: &Analysis) -> HashMap<String, usize> {
    analysis
        .symbols
        .iter()
        .enumerate()
        .map(|(row, s)| (s.id.to_hex(), row))
        .collect()
}

fn bounded_edge_count(
    source_count: usize,
    target_count: usize,
    supplied: Option<usize>,
) -> Result<usize> {
    let count = match supplied {
        Some(count) => count,
        None => source_count
            .checked_mul(target_count)
            .ok_or_else(|| anyhow::anyhow!("candidate domain edge count overflows"))?,
    };
    validate_domain_size(source_count, target_count, count)?;
    Ok(count)
}
fn parameter_groups(analysis: &Analysis) -> HashMap<usize, Vec<usize>> {
    let mut groups = HashMap::<usize, Vec<usize>>::new();
    for (row, symbol) in analysis.symbols.iter().enumerate() {
        if symbol.kind == AnalysisSymbolKind::Parameter {
            groups
                .entry(semantic_container(
                    analysis,
                    symbol.declaration_node as usize,
                ))
                .or_default()
                .push(row);
        }
    }
    for rows in groups.values_mut() {
        rows.sort_by_key(|&row| {
            (
                analysis.nodes[analysis.symbols[row].declaration_node as usize].start_byte,
                row,
            )
        });
    }
    groups
}

fn simple_formals(analysis: &Analysis, owner: usize, rows: &[usize]) -> bool {
    let owner_end = analysis.nodes[owner].end_byte;
    let Some(formals) = ((owner + 1)..analysis.nodes.len())
        .take_while(|&node| analysis.nodes[node].start_byte < owner_end)
        .find(|&node| {
            analysis.nodes[node].parent == Some(owner as u32)
                && analysis.strings[analysis.nodes[node].kind as usize] == "formal_parameters"
        })
    else {
        return false;
    };
    let formals_end = analysis.nodes[formals].end_byte;
    let direct_formals = ((formals + 1)..analysis.nodes.len())
        .take_while(|&node| analysis.nodes[node].start_byte < formals_end)
        .filter(|&node| {
            analysis.nodes[node].parent == Some(formals as u32)
                && analysis.nodes[node].flags & 1 != 0
        })
        .collect::<Vec<_>>();
    direct_formals.len() == rows.len()
        && direct_formals.iter().zip(rows).all(|(&node, &row)| {
            analysis.strings[analysis.nodes[node].kind as usize] == "identifier"
                && analysis.symbols[row].declaration_node == node as u32
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lineage::{match_analyses_with_sources, MatcherConfig};
    use crate::naming::NameProvenance;
    use crate::parser::JsParser;

    fn analyze(text: &str) -> Analysis {
        let mut parser = JsParser::new().unwrap();
        let tree = parser.parse(text).unwrap();
        Analysis::from_javascript(text, &tree).unwrap()
    }

    #[test]
    fn policy_is_separate_from_confirmed_identity_and_preserves_slots() {
        let old_text = "function compute(first,second){return first+second}";
        let new_text = "function compute(a,b){return a+b}";
        let old = analyze(old_text);
        let new = analyze(new_text);
        let report =
            match_analyses_with_sources(&old, &new, MatcherConfig::default(), old_text, new_text)
                .unwrap();
        let mut names = SemanticNameDocument::from_analysis(&old, false).unwrap();
        let old_params = old
            .symbols
            .iter()
            .filter(|s| s.kind == AnalysisSymbolKind::Parameter)
            .collect::<Vec<_>>();
        let provenance = NameProvenance {
            origin: "test".into(),
            actor: None,
            evidence_digest: None,
        };
        names
            .suggest(
                &old_params[0].id.to_hex(),
                "firstInput".into(),
                provenance.clone(),
            )
            .unwrap();
        names
            .transition(&old_params[0].id.to_hex(), NameState::Approved, provenance)
            .unwrap();
        let unresolved = propose_parameter_names(
            &old,
            &new,
            &report,
            &names,
            &ParameterNamingOptions::default(),
        )
        .unwrap();
        let owner = unresolved
            .owners
            .iter()
            .find(|owner| owner.source_parameter_ids.len() == 2)
            .unwrap();
        assert_eq!(owner.status, AmbiguityStatus::OpenWorldUnknown);
        assert!(owner
            .proposals
            .iter()
            .all(|entry| entry.proposed_name.is_none()));
        let chosen = propose_parameter_names(
            &old,
            &new,
            &report,
            &names,
            &ParameterNamingOptions {
                all_old_survive: true,
                ..Default::default()
            },
        )
        .unwrap();
        let owner = chosen
            .owners
            .iter()
            .find(|owner| owner.source_parameter_ids.len() == 2)
            .unwrap();
        assert_eq!(owner.proposals.len(), 2);
        assert_eq!(
            owner.proposals[0].proposed_name.as_deref(),
            Some("firstInput")
        );
        assert_eq!(owner.proposals[0].basis, ProposalBasis::CanonicalPolicy);
        assert!(!owner.proposals[0].historical_identity_confirmed);
        assert_eq!(owner.proposals[0].possible_source_symbol_ids.len(), 2);
        assert_eq!(owner.proposals[0].target_slot, 0);
        assert_eq!(owner.proposals[1].target_slot, 1);
    }

    #[test]
    fn independent_pin_is_not_inferred_from_accepted_parameter_match() {
        let old_text = "function compute(first,second){return first+second}";
        let new_text = "function compute(a,b){return a+b}";
        let old = analyze(old_text);
        let new = analyze(new_text);
        let report =
            match_analyses_with_sources(&old, &new, MatcherConfig::default(), old_text, new_text)
                .unwrap();
        let names = SemanticNameDocument::from_analysis(&old, false).unwrap();
        let old_params = old
            .symbols
            .iter()
            .filter(|s| s.kind == AnalysisSymbolKind::Parameter)
            .collect::<Vec<_>>();
        let new_params = new
            .symbols
            .iter()
            .filter(|s| s.kind == AnalysisSymbolKind::Parameter)
            .collect::<Vec<_>>();
        let options = ParameterNamingOptions {
            all_old_survive: true,
            confirmed_edges: vec![ConfirmedParameterEdge {
                source_symbol_id: old_params[0].id.to_hex(),
                target_symbol_id: new_params[1].id.to_hex(),
                evidence_reference: "fixture:reviewed-edge".into(),
            }],
            candidate_domains: vec![],
        };
        let document = propose_parameter_names(&old, &new, &report, &names, &options).unwrap();
        let owner = document
            .owners
            .iter()
            .find(|owner| owner.source_parameter_ids.len() == 2)
            .unwrap();
        assert_eq!(
            owner.proposals[1].basis,
            ProposalBasis::IndependentlyConfirmed
        );
        assert!(owner.proposals[1].historical_identity_confirmed);
        assert_eq!(owner.proposals[0].basis, ProposalBasis::CanonicalPolicy);
        assert!(!owner.proposals[0].historical_identity_confirmed);
        assert!(owner
            .proposals
            .iter()
            .all(|proposal| proposal.proposed_name.is_some()));
        let open = propose_parameter_names(
            &old,
            &new,
            &report,
            &names,
            &ParameterNamingOptions {
                all_old_survive: false,
                ..options
            },
        )
        .unwrap();
        let open_owner = open
            .owners
            .iter()
            .find(|owner| owner.source_parameter_ids.len() == 2)
            .unwrap();
        assert_eq!(open_owner.status, AmbiguityStatus::OpenWorldUnknown);
        assert!(open_owner.proposals[1].historical_identity_confirmed);
        assert_eq!(
            open_owner.proposals[1]
                .representative_source_symbol_id
                .as_deref(),
            Some(old_params[0].id.to_hex().as_str())
        );
        assert_eq!(open_owner.proposals[0].basis, ProposalBasis::Unresolved);
        assert!(open_owner.proposals[0].proposed_name.is_none());
        assert_eq!(
            open_owner.confirmed_edges[0].evidence_reference,
            "fixture:reviewed-edge"
        );
    }

    #[test]
    fn complex_formals_are_not_treated_as_independent_call_slots() {
        for text in [
            "function f(a,b){return a+b}",
            "function f(a=1,b){return a+b}",
            "function f(...rest){return rest.length}",
            "function f({left,right}){return left+right}",
            "function f([]){return 1}",
        ] {
            let analysis = analyze(text);
            let owner = analysis
                .symbols
                .iter()
                .find(|symbol| symbol.kind == AnalysisSymbolKind::Function)
                .unwrap();
            let container = semantic_container(&analysis, owner.declaration_node as usize);
            let parameters = parameter_groups(&analysis)
                .remove(&container)
                .unwrap_or_default();
            assert_eq!(
                simple_formals(&analysis, container, &parameters),
                text.starts_with("function f(a,b)"),
                "{text}"
            );
        }
    }

    #[test]
    fn appended_slot_is_only_canonically_unassigned_when_old_identity_is_ambiguous() {
        let old_text = "function compute(value){return value}";
        let new_text = "function compute(value,extra){return value}";
        let old = analyze(old_text);
        let new = analyze(new_text);
        let report =
            match_analyses_with_sources(&old, &new, MatcherConfig::default(), old_text, new_text)
                .unwrap();
        let names = SemanticNameDocument::from_analysis(&old, false).unwrap();
        let document = propose_parameter_names(
            &old,
            &new,
            &report,
            &names,
            &ParameterNamingOptions {
                all_old_survive: true,
                ..Default::default()
            },
        )
        .unwrap();
        let owner = document
            .owners
            .iter()
            .find(|owner| owner.source_parameter_ids.len() == 1)
            .unwrap();
        assert_eq!(owner.proposals[0].basis, ProposalBasis::CanonicalPolicy);
        assert_eq!(owner.proposals[1].basis, ProposalBasis::CanonicalUnassigned);
        assert_eq!(owner.proposals[1].possible_source_symbol_ids.len(), 1);
        assert_eq!(owner.proposals[1].possibly_new_under_assumption, Some(true));
    }

    #[test]
    fn replay_binding_changes_with_report_names_and_options() {
        let old_text = "function compute(first,second){return first+second}";
        let new_text = "function compute(a,b){return a+b}";
        let old = analyze(old_text);
        let new = analyze(new_text);
        let config = MatcherConfig::default();
        let report =
            match_analyses_with_sources(&old, &new, config.clone(), old_text, new_text).unwrap();
        let mut names = SemanticNameDocument::from_analysis(&old, false).unwrap();
        let options = ParameterNamingOptions {
            all_old_survive: true,
            ..Default::default()
        };
        let original = propose_parameter_names(&old, &new, &report, &names, &options).unwrap();
        assert_eq!(
            original.source_analysis_digest,
            names.analysis.analysis_digest
        );
        assert_eq!(
            original.target_analysis_digest,
            digest_serialized(&new).unwrap()
        );
        original
            .validate_replay(&old, &new, &report, &names, &options)
            .unwrap();
        let mut tampered = original.clone();
        tampered.skipped_owner_count += 1;
        assert!(tampered
            .validate_replay(&old, &new, &report, &names, &options)
            .is_err());

        let mut changed_config = config;
        changed_config.min_score_bps += 1;
        let other_report =
            match_analyses_with_sources(&old, &new, changed_config, old_text, new_text).unwrap();
        let with_report =
            propose_parameter_names(&old, &new, &other_report, &names, &options).unwrap();
        assert_ne!(
            original.lineage_report_digest,
            with_report.lineage_report_digest
        );
        assert!(original
            .validate_replay(&old, &new, &other_report, &names, &options)
            .is_err());

        let parameter_id = old
            .symbols
            .iter()
            .find(|s| s.kind == AnalysisSymbolKind::Parameter)
            .unwrap()
            .id
            .to_hex();
        names
            .suggest(
                &parameter_id,
                "meaningfulValue".into(),
                NameProvenance {
                    origin: "test".into(),
                    actor: None,
                    evidence_digest: None,
                },
            )
            .unwrap();
        let with_names = propose_parameter_names(&old, &new, &report, &names, &options).unwrap();
        assert_ne!(
            original.source_naming_document_digest,
            with_names.source_naming_document_digest
        );
        assert!(original
            .validate_replay(&old, &new, &report, &names, &options)
            .is_err());

        let other_options = ParameterNamingOptions::default();
        let with_options =
            propose_parameter_names(&old, &new, &report, &names, &other_options).unwrap();
        assert_ne!(with_names.options_digest, with_options.options_digest);
        assert!(with_names
            .validate_replay(&old, &new, &report, &names, &other_options)
            .is_err());
    }

    #[test]
    fn dense_candidate_preflight_rejects_before_allocation() {
        assert!(bounded_edge_count(257, 256, None).is_err());
        assert!(bounded_edge_count(256, 257, None).is_err());
        assert!(bounded_edge_count(256, 256, Some(65_537)).is_err());
        assert_eq!(bounded_edge_count(256, 256, None).unwrap(), 65_536);
    }
}
