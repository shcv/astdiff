use super::{state::*, store::Snapshot};
use crate::{
    analysis::Analysis,
    lineage::{self, ConfidenceTier, LineageReport, MatchDecision, MatcherConfig},
    witnesses::{WitnessDocument, WitnessLimits},
};
use anyhow::Result;

fn large_literal(source: &str, analysis: &Analysis, row: usize) -> Option<String> {
    let declaration = &analysis.nodes[analysis.symbols[row].declaration_node as usize];
    let parent = declaration.parent?;
    if analysis.strings[analysis.nodes[parent as usize].kind as usize] != "variable_declarator" {
        return None;
    }
    let literal = analysis.nodes.iter().find(|node| {
        node.parent == Some(parent)
            && matches!(
                analysis.strings[node.kind as usize].as_str(),
                "string" | "template_string"
            )
    })?;
    let mut payload = Vec::new();
    for node in &analysis.nodes {
        if node.start_byte >= literal.start_byte
            && node.end_byte <= literal.end_byte
            && matches!(
                analysis.strings[node.kind as usize].as_str(),
                "string_fragment" | "escape_sequence"
            )
        {
            payload.extend_from_slice(
                &source.as_bytes()[node.start_byte as usize..node.end_byte as usize],
            );
        }
    }
    (payload.len() >= 128).then(|| hash(payload))
}

pub fn update(
    previous: &Snapshot,
    source: &str,
    analysis: &Analysis,
) -> Result<(State, LineageReport)> {
    // Generated maps carry our hypotheses; they are deliberately never supplied
    // to the matcher as independent original-source provenance.
    let report = lineage::match_analyses_with_sources(
        &previous.analysis,
        analysis,
        MatcherConfig::default(),
        &previous.source,
        source,
    )?;
    let mut state = State::new(source, analysis)?;
    state.previous_source_sha256 = Some(previous.state.source_sha256.clone());
    state.previous_state_sha256 = Some(value_hash(&previous.state)?);
    state.decisions = previous.state.decisions.clone();
    let old_witnesses = WitnessDocument::extract(
        &previous.analysis,
        &previous.source,
        WitnessLimits::default(),
    )?;
    let new_witnesses = WitnessDocument::extract(analysis, source, WitnessLimits::default())?;
    for matched in &report.matches {
        if matched.decision != MatchDecision::Accepted {
            continue;
        }
        let Some(target_row) = matched.target_row.map(|r| r as usize) else {
            continue;
        };
        let old_row = matched.source_row as usize;
        let old = &previous.state.bindings[old_row];
        let new = &mut state.bindings[target_row];
        let container = lineage::semantic_container(
            &previous.analysis,
            previous.analysis.symbols[old_row].declaration_node as usize,
        );
        let node = &previous.analysis.nodes[container];
        let (source_context, context_truncated) = clip(
            &previous.source,
            node.start_byte as usize,
            node.end_byte as usize,
            3000,
        );
        new.prior = Some(Prior {
            source_sha256: previous.state.source_sha256.clone(),
            symbol_id: old.symbol_id.clone(),
            persistent_id: old.persistent_id.clone(),
            label: old.label.clone(),
            score_bps: matched.score_bps,
            confidence: format!("{:?}", matched.confidence).to_lowercase(),
            source_context,
            context_truncated,
        });
        let supported = matched.evidence.as_ref().is_some_and(|e| {
            e.anchored_owner_match == Some(true)
                || e.promoted_owner_match == Some(true)
                || e.shared_use_witnesses.unwrap_or(0) > 0
                || e.exact_region_match == Some(true)
                || e.exact_window_match == Some(true)
        });
        let strong = matches!(
            matched.confidence,
            ConfidenceTier::Exact | ConfidenceTier::High
        ) && supported;
        if strong {
            new.persistent_id = old.persistent_id.clone();
        }
        let literal_changed = match (
            large_literal(&previous.source, &previous.analysis, old_row),
            large_literal(source, analysis, target_row),
        ) {
            (Some(a), Some(b)) => a != b,
            (Some(_), None) | (None, Some(_)) => true,
            _ => false,
        };
        let role_changed = matched.evidence.as_ref().is_some_and(|e| {
            e.roles_bps < 10000
                || (e.shared_use_witnesses == Some(0)
                    && e.use_witness_bps.is_some_and(|score| score < 8000))
        });
        let use_context_changed =
            old_witnesses.symbols[old_row].full != new_witnesses.symbols[target_row].full;
        new.label = old.label.clone();
        new.active = strong && old.active && !literal_changed && !role_changed;
        new.review_reason = if !strong {
            Some("ambiguous_transfer".into())
        } else if literal_changed {
            Some("changed_literal_payload".into())
        } else if role_changed {
            Some("changed_role".into())
        } else if old.label.is_none() || !old.active {
            Some("unnamed".into())
        } else if use_context_changed {
            Some("changed_use_context".into())
        } else {
            None
        };
    }
    Ok((state, report))
}
