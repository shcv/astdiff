//! Strict migration of a semantic-name review across Analysis versions of the
//! exact same source bytes. This is an explicit operation; existing documents
//! are never rewritten in place.

use std::collections::HashMap;

use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};

use crate::analysis::{Analysis, AnalysisSymbol};
use crate::naming::{NameEvent, NameProvenance, SemanticNameDocument};

/// Rebase an existing review after an analyzer change on unchanged source.
///
/// Every old binding must retain a unique stable ID, exact declaration-token
/// byte span and kind, symbol kind, and generated spelling. This deliberately
/// fails closed instead of silently transferring a reviewed name through a
/// missing or repurposed binding. Newly analyzed bindings begin unknown.
pub fn migrate_name_document_same_source(
    previous: &SemanticNameDocument,
    previous_analysis: &Analysis,
    current_analysis: &Analysis,
    source_bytes: &[u8],
) -> Result<SemanticNameDocument> {
    previous.validate_against(previous_analysis)?;
    current_analysis.validate()?;
    let source_digest: [u8; 32] = Sha256::digest(source_bytes).into();
    if previous_analysis.source_digest != source_digest
        || current_analysis.source_digest != source_digest
        || previous_analysis.source_length != source_bytes.len() as u64
        || current_analysis.source_length != source_bytes.len() as u64
    {
        bail!("name migration requires both analyses of the exact supplied source bytes");
    }
    validate_binding_spellings(previous_analysis, source_bytes)?;
    validate_binding_spellings(current_analysis, source_bytes)?;

    // Idempotence also avoids manufacturing a second migration event for an
    // already-current document.
    let mut output = SemanticNameDocument::from_analysis(current_analysis, !previous.redacted)?;
    if previous.analysis.analysis_digest == output.analysis.analysis_digest {
        previous.validate_against(current_analysis)?;
        return Ok(previous.clone());
    }

    let old = unique_symbols(previous_analysis)?;
    let new = unique_symbols(current_analysis)?;
    for (id, source_binding) in &old {
        let target_binding = new
            .get(id)
            .ok_or_else(|| anyhow!("name migration lost an existing binding {id}"))?;
        if !same_binding(
            previous_analysis,
            source_binding,
            current_analysis,
            target_binding,
            source_bytes,
        ) {
            bail!("name migration found a changed binding at stable ID {id}");
        }
    }
    if previous.symbols.len() != old.len() {
        bail!("name migration source document has incomplete bindings");
    }

    let reviewed = previous
        .symbols
        .iter()
        .filter(|entry| entry.provenance.is_some())
        .map(|entry| entry.symbol_id.clone())
        .collect::<Vec<_>>();
    let old_entries = previous
        .symbols
        .iter()
        .map(|entry| (entry.symbol_id.as_str(), entry))
        .collect::<HashMap<_, _>>();
    for entry in &mut output.symbols {
        if let Some(old_entry) = old_entries.get(entry.symbol_id.as_str()) {
            entry.state = old_entry.state;
            entry.semantic_name = old_entry.semantic_name.clone();
            entry.provenance = old_entry.provenance.clone();
        }
    }
    // IDs are unchanged, so prior event IDs and original review provenance
    // remain valid verbatim. The explicit same-state event records the rebase.
    output.events = previous.events.clone();
    output.revision = previous.revision;
    let mut evidence = Sha256::new();
    evidence.update(b"astdiff.analysis_migration.v1");
    evidence.update(previous.analysis.analysis_digest.as_bytes());
    evidence.update(output.analysis.analysis_digest.as_bytes());
    let migration_provenance = NameProvenance {
        origin: "analysis_migration".to_string(),
        actor: None,
        evidence_digest: Some(hex(&evidence.finalize().into())),
    };
    for id in reviewed {
        let entry = output
            .symbols
            .iter_mut()
            .find(|entry| entry.symbol_id == id)
            .expect("old binding was mapped above");
        let operation_id = operation_id(
            &id,
            entry.state as u8,
            entry.semantic_name.as_deref(),
            &migration_provenance,
        );
        if output
            .events
            .iter()
            .any(|event| event.operation_id == operation_id)
        {
            bail!("name migration event identity collides with review history");
        }
        let revision = output
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow!("name migration revision overflow"))?;
        output.events.push(NameEvent {
            operation_id,
            revision,
            symbol_id: id,
            previous_state: entry.state,
            previous_name: entry.semantic_name.clone(),
            new_state: entry.state,
            new_name: entry.semantic_name.clone(),
            provenance: migration_provenance.clone(),
        });
        entry.provenance = Some(migration_provenance.clone());
        output.revision = revision;
    }
    output.validate_against(current_analysis)?;
    Ok(output)
}

fn unique_symbols(analysis: &Analysis) -> Result<HashMap<String, &AnalysisSymbol>> {
    let mut symbols = HashMap::with_capacity(analysis.symbols.len());
    for symbol in &analysis.symbols {
        let id = symbol.id.to_hex();
        if symbols.insert(id.clone(), symbol).is_some() {
            bail!("name migration analysis has a duplicate binding ID {id}");
        }
    }
    Ok(symbols)
}

fn validate_binding_spellings(analysis: &Analysis, source_bytes: &[u8]) -> Result<()> {
    for symbol in &analysis.symbols {
        let node = &analysis.nodes[symbol.declaration_node as usize];
        let generated = analysis.strings[symbol.name as usize].as_bytes();
        if source_bytes[node.start_byte as usize..node.end_byte as usize] != *generated {
            bail!(
                "name migration analysis has a declaration spelling inconsistent with source bytes"
            );
        }
    }
    Ok(())
}

fn same_binding(
    old: &Analysis,
    left: &AnalysisSymbol,
    new: &Analysis,
    right: &AnalysisSymbol,
    source_bytes: &[u8],
) -> bool {
    let old_node = &old.nodes[left.declaration_node as usize];
    let new_node = &new.nodes[right.declaration_node as usize];
    let old_spelling = old.strings[left.name as usize].as_bytes();
    let new_spelling = new.strings[right.name as usize].as_bytes();
    let old_span = &source_bytes[old_node.start_byte as usize..old_node.end_byte as usize];
    let new_span = &source_bytes[new_node.start_byte as usize..new_node.end_byte as usize];
    left.kind == right.kind
        && old_node.start_byte == new_node.start_byte
        && old_node.end_byte == new_node.end_byte
        && old.strings[old_node.kind as usize] == new.strings[new_node.kind as usize]
        && old_spelling == new_spelling
        && old_spelling == old_span
        && new_spelling == new_span
}

fn operation_id(
    symbol_id: &str,
    state: u8,
    name: Option<&str>,
    provenance: &NameProvenance,
) -> String {
    let mut hasher = Sha256::new();
    for value in [
        symbol_id.as_bytes(),
        &[state],
        name.unwrap_or("").as_bytes(),
        provenance.origin.as_bytes(),
        provenance.actor.as_deref().unwrap_or("").as_bytes(),
        provenance
            .evidence_digest
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
    ] {
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    }
    hex(&hasher.finalize().into())
}

fn hex(bytes: &[u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::AnalysisSymbolKind;
    use crate::naming::NameState;
    use crate::parser::JsParser;

    const SOURCE: &str =
        "function count(items) { let total = 0; for (const item of items) {} return total; }";

    fn analyze(source: &str) -> Analysis {
        let mut parser = JsParser::new().unwrap();
        let tree = parser.parse(source).unwrap();
        Analysis::from_javascript(source, &tree).unwrap()
    }

    fn prior_without_unreferenced_loop_binding(current: &Analysis) -> Analysis {
        let mut prior = current.clone();
        let row = prior
            .symbols
            .iter()
            .position(|symbol| prior.strings[symbol.name as usize] == "item")
            .expect("loop binder is tracked by current analyzer");
        assert_eq!(prior.symbols[row].reference_count, 0);
        assert_eq!(row, prior.symbols.len() - 1);
        prior.symbols.pop();
        prior.validate().unwrap();
        prior
    }

    fn approved_total(prior: &Analysis) -> SemanticNameDocument {
        let id = prior
            .symbols
            .iter()
            .find(|symbol| prior.strings[symbol.name as usize] == "total")
            .unwrap()
            .id
            .to_hex();
        let provenance = NameProvenance {
            origin: "reviewer".to_string(),
            actor: Some("person.v1".to_string()),
            evidence_digest: None,
        };
        let mut names = SemanticNameDocument::from_analysis(prior, false).unwrap();
        names
            .suggest(&id, "running_total".to_string(), provenance.clone())
            .unwrap();
        names
            .transition(&id, NameState::Approved, provenance)
            .unwrap();
        names
    }

    #[test]
    fn preserves_review_history_and_leaves_new_loop_binding_unknown() {
        let current = analyze(SOURCE);
        let prior = prior_without_unreferenced_loop_binding(&current);
        let names = approved_total(&prior);
        let migrated =
            migrate_name_document_same_source(&names, &prior, &current, SOURCE.as_bytes()).unwrap();
        migrated.validate_against(&current).unwrap();
        assert_eq!(migrated.events[..2], names.events);
        assert_eq!(migrated.revision, names.revision + 1);
        assert_eq!(migrated.events[2].provenance.origin, "analysis_migration");
        let total = migrated
            .symbols
            .iter()
            .find(|entry| entry.semantic_name.as_deref() == Some("running_total"))
            .unwrap();
        assert_eq!(total.state, NameState::Approved);
        let loop_id = current
            .symbols
            .iter()
            .find(|symbol| current.strings[symbol.name as usize] == "item")
            .unwrap()
            .id
            .to_hex();
        let loop_name = migrated
            .symbols
            .iter()
            .find(|entry| entry.symbol_id == loop_id)
            .unwrap();
        assert_eq!(loop_name.state, NameState::Unknown);
        assert_eq!(loop_name.semantic_name, None);
        assert_eq!(loop_name.provenance, None);
        assert_eq!(
            current
                .symbols
                .iter()
                .filter(|s| s.kind == AnalysisSymbolKind::Const)
                .count(),
            1
        );
    }

    #[test]
    fn rejects_changed_source_forged_document_and_missing_binding() {
        let current = analyze(SOURCE);
        let prior = prior_without_unreferenced_loop_binding(&current);
        let names = approved_total(&prior);
        assert!(
            migrate_name_document_same_source(&names, &prior, &current, b"different source")
                .is_err()
        );
        let mut forged = names.clone();
        forged.symbols[0].usage.read += 1;
        assert!(
            migrate_name_document_same_source(&forged, &prior, &current, SOURCE.as_bytes())
                .is_err()
        );
        let mut forged_history = names.clone();
        forged_history.events[1].previous_state = NameState::Unknown;
        assert!(migrate_name_document_same_source(
            &forged_history,
            &prior,
            &current,
            SOURCE.as_bytes(),
        )
        .is_err());
        let current_names = SemanticNameDocument::from_analysis(&current, false).unwrap();
        assert!(migrate_name_document_same_source(
            &current_names,
            &current,
            &prior,
            SOURCE.as_bytes(),
        )
        .is_err());
    }

    #[test]
    fn rejects_ambiguous_or_repurposed_binding() {
        let current = analyze(SOURCE);
        let prior = prior_without_unreferenced_loop_binding(&current);
        let names = SemanticNameDocument::from_analysis(&prior, true).unwrap();
        let mut ambiguous = current.clone();
        ambiguous.symbols[1].id = ambiguous.symbols[0].id;
        assert!(
            migrate_name_document_same_source(&names, &prior, &ambiguous, SOURCE.as_bytes())
                .is_err()
        );

        let mut respelled = current.clone();
        let row = respelled
            .symbols
            .iter()
            .position(|symbol| respelled.strings[symbol.name as usize] == "total")
            .unwrap();
        let name_row = respelled.symbols[row].name as usize;
        respelled.strings[name_row] = "other".to_string();
        respelled.validate().unwrap();
        assert!(
            migrate_name_document_same_source(&names, &prior, &respelled, SOURCE.as_bytes())
                .is_err()
        );

        // New, unreviewed loop binders must also describe the source bytes.
        let mut forged_new = current.clone();
        let name_row = forged_new
            .symbols
            .iter()
            .find(|symbol| forged_new.strings[symbol.name as usize] == "item")
            .unwrap()
            .name as usize;
        forged_new.strings[name_row] = "forged".to_string();
        forged_new.validate().unwrap();
        assert!(
            migrate_name_document_same_source(&names, &prior, &forged_new, SOURCE.as_bytes(),)
                .is_err()
        );
    }
}
