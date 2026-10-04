//! Static checks for restoring names in one JavaScript source artifact.
//!
//! This checks the lexical model emitted by `Analysis`; it is not a runtime
//! equivalence proof. In particular the model does not resolve dynamic scope,
//! temporal dead zones, assignments, or dynamic call targets.

use crate::analysis::{Analysis, AnalysisCallKind, AnalysisResolution};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

fn text(analysis: &Analysis, index: u32) -> Result<&str> {
    analysis
        .strings
        .get(index as usize)
        .map(String::as_str)
        .context("analysis string index out of bounds")
}

fn node_kind(analysis: &Analysis, index: usize) -> Result<&str> {
    text(analysis, analysis.nodes[index].kind)
}

fn source_span(source: &str, start: u64, end: u64) -> Result<&[u8]> {
    let bytes = source.as_bytes();
    let start = usize::try_from(start).context("node offset exceeds usize")?;
    let end = usize::try_from(end).context("node offset exceeds usize")?;
    ensure!(start <= end, "node has reversed source span");
    bytes
        .get(start..end)
        .context("node source span out of bounds")
}

fn bound_source(source: &str, analysis: &Analysis) -> Result<()> {
    let digest: [u8; 32] = Sha256::digest(source.as_bytes()).into();
    ensure!(
        analysis.source_digest == digest && analysis.source_length == source.len() as u64,
        "analysis is not bound to supplied source bytes"
    );
    Ok(())
}

fn binding_nodes(analysis: &Analysis) -> Result<HashSet<u32>> {
    let mut nodes = analysis
        .symbols
        .iter()
        .map(|symbol| symbol.declaration_node)
        .collect::<HashSet<_>>();
    for edge in &analysis.def_uses {
        if edge.resolution == AnalysisResolution::Resolved && edge.symbol.is_some() {
            let reference = analysis
                .references
                .get(edge.reference as usize)
                .context("def-use reference out of bounds")?;
            nodes.insert(reference.node);
        }
    }
    Ok(nodes)
}

fn edges_by_node(analysis: &Analysis) -> Result<HashMap<u32, (AnalysisResolution, Option<u32>)>> {
    let mut result = HashMap::new();
    for edge in &analysis.def_uses {
        let reference = analysis
            .references
            .get(edge.reference as usize)
            .context("def-use reference out of bounds")?;
        let declaration = edge
            .symbol
            .map(|index| {
                analysis
                    .symbols
                    .get(index as usize)
                    .map(|symbol| symbol.declaration_node)
                    .context("def-use symbol out of bounds")
            })
            .transpose()?;
        ensure!(
            result
                .insert(reference.node, (edge.resolution, declaration))
                .is_none(),
            "multiple def-use rows at one reference node"
        );
    }
    Ok(result)
}

fn externally_observable_identifier(
    analysis: &Analysis,
    index: usize,
    children: &[Vec<usize>],
    declarations: &HashSet<u32>,
) -> Result<bool> {
    let Some(parent) = analysis.nodes[index].parent else {
        return Ok(false);
    };
    let parent = parent as usize;
    let kind = node_kind(analysis, parent)?;
    if kind == "import_specifier" || kind == "export_specifier" {
        let identifiers = children[parent]
            .iter()
            .copied()
            .filter(|child| node_kind(analysis, *child).ok() == Some("identifier"))
            .collect::<Vec<_>>();
        if identifiers.len() == 1 {
            return Ok(true); // One token is both local binding and public name.
        }
        if kind == "import_specifier" {
            return Ok(identifiers.first() == Some(&index));
        }
        return Ok(identifiers.last() == Some(&index));
    }
    if declarations.contains(&(index as u32)) {
        let mut ancestor = Some(parent);
        while let Some(current) = ancestor {
            if node_kind(analysis, current)? == "export_statement" {
                return Ok(true); // `export const name` publishes the declaration spelling.
            }
            ancestor = analysis.nodes[current].parent.map(|value| value as usize);
        }
    }
    Ok(false)
}

/// Symbol IDs whose generated spellings must be kept before attempting a render.
///
/// This is a conservative prefilter for syntax that carries a public name as
/// well as a lexical binding. It does not grant safety to names absent from
/// the set: the complete rendered source still needs `validate_reconstruction`.
/// Any direct `eval` or `with` blocks all renames in this artifact because the
/// analysis does not model their dynamic lookup rules.
pub fn unsafe_rename_symbols(analysis: &Analysis) -> HashSet<String> {
    let all_ids = || {
        analysis
            .symbols
            .iter()
            .map(|symbol| symbol.id.to_hex())
            .collect::<HashSet<_>>()
    };
    let dynamic_with = analysis
        .nodes
        .iter()
        .any(|node| text(analysis, node.kind).ok() == Some("with_statement"));
    let dynamic_eval = analysis.calls.iter().any(|call| {
        call.kind == AnalysisCallKind::Direct
            && call
                .callee_reference
                .and_then(|index| analysis.references.get(index as usize))
                .and_then(|reference| analysis.strings.get(reference.name as usize))
                .is_some_and(|name| name == "eval")
    });
    if dynamic_with || dynamic_eval {
        return all_ids();
    }

    let mut children = vec![Vec::new(); analysis.nodes.len()];
    for (index, node) in analysis.nodes.iter().enumerate() {
        if let Some(parent) = node.parent {
            let Some(siblings) = children.get_mut(parent as usize) else {
                return all_ids();
            };
            siblings.push(index);
        }
    }
    let declarations = analysis
        .symbols
        .iter()
        .map(|symbol| symbol.declaration_node)
        .collect::<HashSet<_>>();
    let observable = |node: u32| -> Result<bool> {
        let index = node as usize;
        let kind = node_kind(analysis, index)?;
        if kind != "identifier" {
            return Ok(true); // Includes shorthand property and pattern identifiers.
        }
        externally_observable_identifier(analysis, index, &children, &declarations)
    };

    let mut unsafe_ids = HashSet::new();
    for symbol in &analysis.symbols {
        if observable(symbol.declaration_node).unwrap_or(true) {
            unsafe_ids.insert(symbol.id.to_hex());
        }
    }
    for edge in &analysis.def_uses {
        if edge.resolution != AnalysisResolution::Resolved {
            continue;
        }
        let Some(symbol_index) = edge.symbol else {
            continue;
        };
        let Some(symbol) = analysis.symbols.get(symbol_index as usize) else {
            return all_ids();
        };
        let Some(reference) = analysis.references.get(edge.reference as usize) else {
            return all_ids();
        };
        if observable(reference.node).unwrap_or(true) {
            unsafe_ids.insert(symbol.id.to_hex());
        }
    }

    // Multiple declarations of one spelling in one scope are an ambiguous
    // partition when the graph also has an unresolved/ambiguous use of it.
    let mut groups = HashMap::<(u32, String), Vec<String>>::new();
    for symbol in &analysis.symbols {
        if let Some(name) = analysis.strings.get(symbol.name as usize) {
            groups
                .entry((symbol.scope, name.clone()))
                .or_default()
                .push(symbol.id.to_hex());
        }
    }
    let unresolved_names = analysis
        .def_uses
        .iter()
        .filter(|edge| edge.resolution != AnalysisResolution::Resolved)
        .filter_map(|edge| analysis.references.get(edge.reference as usize))
        .filter_map(|reference| analysis.strings.get(reference.name as usize))
        .collect::<HashSet<_>>();
    for ((_, name), ids) in groups {
        if ids.len() > 1 && unresolved_names.contains(&name) {
            unsafe_ids.extend(ids);
        }
    }
    unsafe_ids
}

/// Rejects a reconstructed JavaScript source when its syntax or lexical
/// relationships differ beyond safe resolved-binding renames.
pub fn validate_reconstruction(
    original_source: &str,
    rendered_source: &str,
    original: &Analysis,
    rendered: &Analysis,
) -> Result<()> {
    bound_source(original_source, original)?;
    bound_source(rendered_source, rendered)?;
    ensure!(
        original.language == rendered.language
            && original.profile == rendered.profile
            && original.frontend == rendered.frontend
            && original.frontend_version == rendered.frontend_version,
        "analysis parser profile differs"
    );
    ensure!(
        original.nodes.iter().all(|node| node.flags & 0x0c == 0)
            && rendered.nodes.iter().all(|node| node.flags & 0x0c == 0),
        "original or rendered syntax contains an error or missing node"
    );
    ensure!(
        original.nodes.len() == rendered.nodes.len(),
        "syntax node counts differ"
    );
    for (index, (old, new)) in original.nodes.iter().zip(&rendered.nodes).enumerate() {
        ensure!(
            old.parent == new.parent
                && old.child_ordinal == new.child_ordinal
                && node_kind(original, index)? == node_kind(rendered, index)?
                && old.flags == new.flags,
            "syntax node layout differs at row {index}"
        );
    }
    ensure!(
        original.scopes.len() == rendered.scopes.len(),
        "scope counts differ"
    );
    for (index, (old, new)) in original.scopes.iter().zip(&rendered.scopes).enumerate() {
        ensure!(
            old.parent == new.parent && old.kind == new.kind && old.depth == new.depth,
            "scope layout differs at row {index}"
        );
    }

    let old_symbols = original
        .symbols
        .iter()
        .map(|symbol| (symbol.declaration_node, symbol))
        .collect::<HashMap<_, _>>();
    let new_symbols = rendered
        .symbols
        .iter()
        .map(|symbol| (symbol.declaration_node, symbol))
        .collect::<HashMap<_, _>>();
    ensure!(
        old_symbols.len() == original.symbols.len()
            && new_symbols.len() == rendered.symbols.len()
            && old_symbols.keys().collect::<HashSet<_>>()
                == new_symbols.keys().collect::<HashSet<_>>(),
        "binding declaration-node sets differ"
    );
    for (node, old) in &old_symbols {
        let new = new_symbols[node];
        ensure!(
            old.scope == new.scope && old.kind == new.kind,
            "binding declaration shape differs at node {node}"
        );
    }

    let old_refs = original
        .references
        .iter()
        .map(|reference| (reference.node, reference))
        .collect::<HashMap<_, _>>();
    let new_refs = rendered
        .references
        .iter()
        .map(|reference| (reference.node, reference))
        .collect::<HashMap<_, _>>();
    ensure!(
        old_refs.len() == original.references.len()
            && new_refs.len() == rendered.references.len()
            && old_refs.keys().collect::<HashSet<_>>() == new_refs.keys().collect::<HashSet<_>>(),
        "reference-node sets differ"
    );
    for (node, old) in &old_refs {
        let new = new_refs[node];
        ensure!(
            old.scope == new.scope && old.role == new.role,
            "reference shape differs at node {node}"
        );
    }
    let old_edges = edges_by_node(original)?;
    let new_edges = edges_by_node(rendered)?;
    let mut changed_edges = old_edges
        .iter()
        .filter(|(node, edge)| new_edges.get(node) != Some(edge))
        .map(|(node, edge)| (*node, edge))
        .collect::<Vec<_>>();
    changed_edges.sort_by_key(|(node, _)| *node);
    let mut seen_changes = HashSet::new();
    changed_edges.retain(|(node, edge)| {
        seen_changes.insert((edge.1, new_edges.get(node).and_then(|e| e.1)))
    });
    let edge_detail = changed_edges
        .iter()
        .take(8)
        .map(|(node, edge)| {
            let target = |declaration: Option<u32>| {
                declaration
                    .and_then(|declaration| {
                        original
                            .symbols
                            .iter()
                            .position(|s| s.declaration_node == declaration)
                    })
                    .map(|row| format!("B{row}"))
            };
            let output = &rendered.nodes[*node as usize];
            format!(
                "input byte {}: {:?} expected {:?}, resolved to {:?}",
                original.nodes[*node as usize].start_byte,
                &rendered_source[output.start_byte as usize..output.end_byte as usize],
                target(edge.1),
                new_edges.get(node).and_then(|edge| target(edge.1))
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    ensure!(
        old_edges == new_edges,
        "resolved def-use associations differ: {edge_detail}"
    );
    for (node, old) in &old_refs {
        if matches!(
            old_edges.get(node),
            Some((
                AnalysisResolution::Unresolved | AnalysisResolution::Ambiguous,
                _
            ))
        ) {
            let new = new_refs[node];
            ensure!(
                text(original, old.name)? == text(rendered, new.name)?,
                "unresolved or ambiguous reference spelling changed at node {node}"
            );
        }
    }

    // Every leaf except a resolved, plain identifier binding keeps its exact
    // bytes. Shorthand keys, property names, and external import/export names
    // therefore remain observable even when they also contain a lexical use.
    let old_allowed = binding_nodes(original)?;
    let new_allowed = binding_nodes(rendered)?;
    let mut children = vec![Vec::new(); original.nodes.len()];
    for (index, node) in original.nodes.iter().enumerate() {
        if let Some(parent) = node.parent {
            children
                .get_mut(parent as usize)
                .context("node parent out of bounds")?
                .push(index);
        }
    }
    let old_declarations = original
        .symbols
        .iter()
        .map(|symbol| symbol.declaration_node)
        .collect::<HashSet<_>>();
    let new_declarations = rendered
        .symbols
        .iter()
        .map(|symbol| symbol.declaration_node)
        .collect::<HashSet<_>>();
    for (index, (old, new)) in original.nodes.iter().zip(&rendered.nodes).enumerate() {
        if !children[index].is_empty() {
            continue;
        }
        if node_kind(original, index)? == "identifier"
            && node_kind(rendered, index)? == "identifier"
            && old_allowed.contains(&(index as u32))
            && new_allowed.contains(&(index as u32))
            && !externally_observable_identifier(original, index, &children, &old_declarations)?
            && !externally_observable_identifier(rendered, index, &children, &new_declarations)?
        {
            continue;
        }
        ensure!(
            source_span(original_source, old.start_byte, old.end_byte)?
                == source_span(rendered_source, new.start_byte, new.end_byte)?,
            "nonbinding syntax leaf changed at node {index} ({})",
            node_kind(original, index)?
        );
    }

    let mut old_to_new = HashMap::<(u32, String), String>::new();
    let mut new_to_old = HashMap::<(u32, String), String>::new();
    for (node, old) in old_symbols {
        let new = new_symbols[&node];
        let old_name = text(original, old.name)?.to_owned();
        let new_name = text(rendered, new.name)?.to_owned();
        let old_key = (old.scope, old_name.clone());
        let new_key = (new.scope, new_name.clone());
        if let Some(previous) = old_to_new.insert(old_key, new_name.clone()) {
            ensure!(
                previous == new_name,
                "same-scope original name group split at node {node}"
            );
        }
        if let Some(previous) = new_to_old.insert(new_key, old_name.clone()) {
            ensure!(
                previous == old_name,
                "distinct same-scope names merged at node {node}"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::JsParser;

    fn analyze(source: &str) -> Analysis {
        let tree = JsParser::new().unwrap().parse(source).unwrap();
        Analysis::from_javascript(source, &tree).unwrap()
    }

    fn check(original: &str, rendered: &str) -> Result<()> {
        validate_reconstruction(original, rendered, &analyze(original), &analyze(rendered))
    }

    fn blocked_names(source: &str) -> HashSet<String> {
        let analysis = analyze(source);
        let ids = unsafe_rename_symbols(&analysis);
        analysis
            .symbols
            .iter()
            .filter(|symbol| ids.contains(&symbol.id.to_hex()))
            .map(|symbol| analysis.strings[symbol.name as usize].clone())
            .collect()
    }

    #[test]
    fn accepts_safe_renames_including_unicode_and_formatting() {
        check(
            "const alpha=1;const zeta=2;use(alpha,zeta);",
            "const α = 1; const beta = 2; use(α, beta);",
        )
        .unwrap();
        check(
            "import {readFileSync as read} from 'fs';read('x');",
            "import {readFileSync as load} from 'fs';load('x');",
        )
        .unwrap();
        check(
            "const local=1;export {local as publicName};",
            "const item=1;export {item as publicName};",
        )
        .unwrap();
    }

    #[test]
    fn rejects_same_scope_merge_and_lexical_capture() {
        assert!(check(
            "const first=1;const second=2;",
            "const first=1;const first=2;"
        )
        .is_err());
        assert!(check(
            "function f(){for(let x=0;;)break;for(let x=0;;)break}",
            "function f(){for(let count=0;;)break;for(let x=0;;)break}"
        )
        .is_err());
        assert!(check(
            "const outer=1;function f(){const inner=2;return outer+inner;}",
            "const inner=1;function f(){const inner=2;return inner+inner;}"
        )
        .is_err());
    }

    #[test]
    fn rejects_external_and_dual_role_spelling_changes() {
        for (old, new) in [
            ("extern();", "different();"),
            (
                "const obj={keep:1};use(obj.keep);",
                "const obj={changed:1};use(obj.changed);",
            ),
            ("const value=1;use({value});", "const item=1;use({item});"),
            (
                "import {readFileSync} from 'fs';readFileSync('x');",
                "import {load} from 'fs';load('x');",
            ),
            (
                "const value=1;export {value};",
                "const item=1;export {item};",
            ),
            ("export const value=1;", "export const item=1;"),
        ] {
            assert!(
                check(old, new).is_err(),
                "unexpectedly accepted {old} -> {new}"
            );
        }
    }

    #[test]
    fn rejects_changed_analysis_binding_and_parse_errors() {
        let old = "const alpha=1;use(alpha);";
        let new = "const beta=1;use(beta);";
        let mut wrong = analyze(old);
        wrong.source_length += 1;
        assert!(validate_reconstruction(old, new, &wrong, &analyze(new)).is_err());
        assert!(JsParser::new()
            .unwrap()
            .parse("const beta=;use(beta);")
            .is_err());
    }

    #[test]
    fn prefilter_keeps_ordinary_locals_available() {
        let names =
            blocked_names("function ordinary(arg){const local=arg;return local;} ordinary(1);");
        assert!(!names.contains("ordinary"));
        assert!(!names.contains("arg"));
        assert!(!names.contains("local"));
        let property = blocked_names("const object={keep:1};object.keep;");
        assert!(!property.contains("object"));
    }

    #[test]
    fn prefilter_guards_shorthand_and_public_import_export_names() {
        let shorthand = blocked_names("const value=1;use({value});");
        assert!(shorthand.contains("value"));
        let pattern = blocked_names("const {value}=source;use(value);");
        assert!(pattern.contains("value"));
        let imported = blocked_names("import {readFileSync} from 'fs';");
        assert!(imported.contains("readFileSync"));
        let aliased = blocked_names("import {readFileSync as load} from 'fs';");
        assert!(!aliased.contains("load"));
        let exported = blocked_names("const value=1;export {value};");
        assert!(exported.contains("value"));
        let explicit = blocked_names("const local=1;export {local as publicName};");
        assert!(!explicit.contains("local"));
        let direct = blocked_names("export function published(){}");
        assert!(direct.contains("published"));
        let analysis =
            analyze("function a(){const x=1;use({x});}function b(){const x=2;return x;}");
        let unsafe_ids = unsafe_rename_symbols(&analysis);
        let blocked_x_count = analysis
            .symbols
            .iter()
            .filter(|symbol| {
                analysis.strings[symbol.name as usize] == "x"
                    && unsafe_ids.contains(&symbol.id.to_hex())
            })
            .count();
        assert_eq!(
            blocked_x_count, 1,
            "unrelated same-name local must stay eligible"
        );
    }

    #[test]
    fn prefilter_blocks_dynamic_scope_and_ambiguous_duplicate_groups() {
        let eval = blocked_names("const local=1;eval('local');");
        assert!(eval.contains("local"));
        let with_scope = blocked_names("const local=1;with(object){use(local);}");
        assert!(with_scope.contains("local"));
        let repeated =
            blocked_names("function f(){for(let x=0;x<2;x++)use(x);for(let x=0;x<2;x++)use(x)}");
        assert!(repeated.contains("x"));
    }
}
