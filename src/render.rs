//! Deterministic reconstruction of a target JavaScript artifact.
//!
//! Rendering is deliberately a separate output step.  The source artifact and
//! its analysis remain immutable; this module applies only approved semantic
//! names to lexical symbol occurrences and optionally reflows the resulting
//! JavaScript into a conservative, parse-checked format.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};

use crate::analysis::Analysis;
use crate::naming::{NameState, SemanticNameDocument};
use crate::parser::JsParser;

mod map;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderFormat {
    Preserve,
    Pretty,
}

/// Reconstructed text and a Source Map v3 from the original minified input
/// (`file`) to the reconstructed text (`sources[0]`).
#[derive(Debug, Clone)]
pub struct MappedRender {
    pub code: String,
    pub source_map: serde_json::Value,
}

#[derive(Debug, Clone)]
struct Replacement {
    start: usize,
    end: usize,
    text: String,
}

/// Recreate a target artifact from an approved semantic-name document.
///
/// The input bytes are never changed.  The returned string is a new artifact
/// containing replacements for declarations and resolved references belonging
/// to approved target symbols.  Pretty output is generated from that renamed
/// string and parsed again before it is returned.
pub fn render_semantic_names(
    document: &SemanticNameDocument,
    analysis: &Analysis,
    source: &str,
    format: RenderFormat,
) -> Result<String> {
    document.validate_against(analysis)?;
    let renamed = apply_approved_names(document, analysis, source)?;
    match format {
        RenderFormat::Preserve => {
            let mut parser = JsParser::new()?;
            parser.parse(&renamed)?;
            Ok(renamed)
        }
        RenderFormat::Pretty => {
            let mut parser = JsParser::new()?;
            let tree = parser.parse(&renamed)?;
            crate::pretty::format(&tree, &renamed)
        }
    }
}

/// Render and emit a standard source map in the reverse restoration direction:
/// generated positions are in `source`, original positions are in `code`.
/// Every syntax leaf is mapped; declaration and resolved-reference tokens have
/// a named segment. The same shorthand safety guard as ordinary rendering
/// applies before the map is constructed.
pub fn render_semantic_names_with_map(
    document: &SemanticNameDocument,
    analysis: &Analysis,
    source: &str,
    format: RenderFormat,
    generated_file: &str,
    restored_file: &str,
) -> Result<MappedRender> {
    if <[u8; 32]>::from(Sha256::digest(source.as_bytes())) != analysis.source_digest {
        bail!("source bytes do not match the bound analysis artifact");
    }
    let code = render_semantic_names(document, analysis, source, format)?;
    let source_map = map::build_source_map(
        document,
        analysis,
        source,
        &code,
        generated_file,
        restored_file,
    )?;
    Ok(MappedRender { code, source_map })
}

/// Write a reconstructed artifact with the same atomic publication rule used
/// by the review documents.  The target input is never used as the output
/// path implicitly; callers must provide an explicit destination.
pub fn write_output(path: &Path, contents: &str) -> Result<()> {
    crate::atomic_file::write(path, &[contents.as_bytes()])
}

fn apply_approved_names(
    document: &SemanticNameDocument,
    analysis: &Analysis,
    source: &str,
) -> Result<String> {
    if source.len() as u64 != analysis.source_length {
        bail!("target source length does not match its analysis artifact");
    }
    let mut symbols_by_id = HashMap::with_capacity(analysis.symbols.len());
    for (row, symbol) in analysis.symbols.iter().enumerate() {
        symbols_by_id.insert(symbol.id.to_hex(), row);
    }

    let mut replacements = Vec::new();
    for entry in &document.symbols {
        if entry.state != NameState::Approved {
            continue;
        }
        let name = entry
            .semantic_name
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("approved symbol has no semantic name"))?;
        let row = *symbols_by_id
            .get(&entry.symbol_id)
            .ok_or_else(|| anyhow::anyhow!("semantic-name symbol is not in the target analysis"))?;
        let symbol = &analysis.symbols[row];
        let generated_name = analysis.strings[symbol.name as usize].as_str();
        add_replacement(
            &mut replacements,
            analysis,
            source,
            &analysis.nodes[symbol.declaration_node as usize],
            generated_name,
            name,
        )?;
        let first = symbol.reference_first as usize;
        let end = first
            .checked_add(symbol.reference_count as usize)
            .ok_or_else(|| anyhow::anyhow!("symbol reference range overflows"))?;
        for reference in &analysis.references[first..end] {
            let generated_reference = analysis.strings[reference.name as usize].as_str();
            add_replacement(
                &mut replacements,
                analysis,
                source,
                &analysis.nodes[reference.node as usize],
                generated_reference,
                name,
            )?;
        }
    }

    replacements.sort_by_key(|replacement| (replacement.start, replacement.end));
    let mut previous_end = 0;
    let mut output = String::with_capacity(source.len());
    for replacement in replacements {
        if replacement.start < previous_end {
            bail!("approved symbol replacements overlap");
        }
        output.push_str(&source[previous_end..replacement.start]);
        output.push_str(&replacement.text);
        previous_end = replacement.end;
    }
    output.push_str(&source[previous_end..]);
    Ok(output)
}

fn add_replacement(
    replacements: &mut Vec<Replacement>,
    analysis: &Analysis,
    source: &str,
    node: &crate::analysis::AnalysisNode,
    generated_name: &str,
    semantic_name: &str,
) -> Result<()> {
    let start = usize::try_from(node.start_byte)?;
    let end = usize::try_from(node.end_byte)?;
    let actual = source
        .get(start..end)
        .ok_or_else(|| anyhow::anyhow!("symbol span is not valid UTF-8 source"))?;
    if actual != generated_name {
        bail!("symbol span contains {actual:?}, expected generated identifier {generated_name:?}");
    }
    let kind = analysis.strings[node.kind as usize].as_str();
    if semantic_name != generated_name
        && matches!(
            kind,
            "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
        )
    {
        bail!("cannot rename {kind} without changing its property key");
    }
    replacements.push(Replacement {
        start,
        end,
        text: semantic_name.to_string(),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Analysis;
    use crate::naming::SemanticNameDocument;
    use crate::parser::JsParser;
    use crate::sourcemap::{GeneratedPosition, SourceMap, SourceMapLimits};

    fn analysis(source: &str) -> Analysis {
        let mut parser = JsParser::new().unwrap();
        let tree = parser.parse(source).unwrap();
        Analysis::from_javascript(source, &tree).unwrap()
    }

    #[test]
    fn approved_names_are_recreated_without_mutating_the_input() {
        let source = "function a(b){const c=b+1;return c}";
        let analysis = analysis(source);
        let mut document = SemanticNameDocument::from_analysis(&analysis, true).unwrap();
        let ids = analysis
            .symbols
            .iter()
            .map(|symbol| {
                (
                    analysis.strings[symbol.name as usize].clone(),
                    symbol.id.to_hex(),
                )
            })
            .collect::<HashMap<_, _>>();
        for (generated, semantic) in [("a", "calculate_total"), ("b", "items"), ("c", "total")] {
            let id = ids.get(generated).unwrap();
            document
                .suggest(id, semantic.to_string(), provenance())
                .unwrap();
            document
                .transition(id, NameState::Approved, provenance())
                .unwrap();
        }
        let rendered =
            render_semantic_names(&document, &analysis, source, RenderFormat::Pretty).unwrap();
        assert_eq!(source, "function a(b){const c=b+1;return c}");
        assert_eq!(
            rendered,
            "function calculate_total(items) {\n  const total = items + 1;\n  return total\n}\n"
        );
        assert!(rendered.contains("calculate_total"));
        assert!(rendered.contains("const total = items + 1;"));
        assert!(!rendered.contains("function a"));
    }

    fn approved_document(
        source: &str,
        generated: &str,
        semantic: &str,
    ) -> (Analysis, SemanticNameDocument) {
        let analysis = analysis(source);
        let symbol = analysis
            .symbols
            .iter()
            .find(|symbol| analysis.strings[symbol.name as usize] == generated)
            .unwrap();
        let mut document = SemanticNameDocument::from_analysis(&analysis, false).unwrap();
        document
            .suggest(&symbol.id.to_hex(), semantic.to_string(), provenance())
            .unwrap();
        document
            .transition(&symbol.id.to_hex(), NameState::Approved, provenance())
            .unwrap();
        (analysis, document)
    }

    #[test]
    fn changed_object_shorthand_reference_is_rejected() {
        let source = "function f(){const t=1;return {t}}";
        let (analysis, document) = approved_document(source, "t", "theme");
        let symbol = analysis
            .symbols
            .iter()
            .find(|symbol| analysis.strings[symbol.name as usize] == "t")
            .unwrap();
        assert!(analysis.references[symbol.reference_first as usize
            ..(symbol.reference_first + symbol.reference_count) as usize]
            .iter()
            .any(|reference| analysis.strings
                [analysis.nodes[reference.node as usize].kind as usize]
                == "shorthand_property_identifier"));
        let error = render_semantic_names(&document, &analysis, source, RenderFormat::Preserve)
            .unwrap_err();
        assert!(error.to_string().contains("shorthand_property_identifier"));
    }

    #[test]
    fn changed_destructuring_shorthand_declaration_is_rejected() {
        let source = "function f(input){const {t}=input;return t}";
        let (analysis, document) = approved_document(source, "t", "theme");
        let symbol = analysis
            .symbols
            .iter()
            .find(|symbol| analysis.strings[symbol.name as usize] == "t")
            .unwrap();
        assert_eq!(
            analysis.strings[analysis.nodes[symbol.declaration_node as usize].kind as usize],
            "shorthand_property_identifier_pattern"
        );
        let error = render_semantic_names(&document, &analysis, source, RenderFormat::Preserve)
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("shorthand_property_identifier_pattern"));
    }

    #[test]
    fn unchanged_shorthand_name_and_explicit_key_alias_are_allowed() {
        let shorthand = "function f(){const t=1;return {t}}";
        let (analysis, document) = approved_document(shorthand, "t", "t");
        assert_eq!(
            render_semantic_names(&document, &analysis, shorthand, RenderFormat::Preserve).unwrap(),
            shorthand
        );

        let explicit = "function f(input){const {key:t}=input;return {key:t}}";
        let (analysis, document) = approved_document(explicit, "t", "theme");
        assert_eq!(
            render_semantic_names(&document, &analysis, explicit, RenderFormat::Preserve).unwrap(),
            "function f(input){const {key:theme}=input;return {key:theme}}"
        );
    }

    fn position(text: &str, byte: usize) -> GeneratedPosition {
        let prefix = &text[..byte];
        GeneratedPosition {
            line: prefix.bytes().filter(|byte| *byte == b'\n').count() as u32,
            column: prefix.rsplit('\n').next().unwrap().encode_utf16().count() as u32,
        }
    }

    fn parsed_map(value: &serde_json::Value) -> SourceMap {
        let limits = SourceMapLimits {
            allow_sources_content: true,
            ..Default::default()
        };
        SourceMap::parse(&serde_json::to_vec(value).unwrap(), limits).unwrap()
    }

    #[test]
    fn mapped_preserve_tracks_renamed_tokens_and_nonbinding_punctuation() {
        let source = "function f(a){return a+1}";
        let (analysis, document) = approved_document(source, "a", "argument");
        let rendered = render_semantic_names_with_map(
            &document,
            &analysis,
            source,
            RenderFormat::Preserve,
            "minified.js",
            "restored.js",
        )
        .unwrap();
        assert_eq!(rendered.code, "function f(argument){return argument+1}");
        assert_eq!(rendered.source_map["version"], 3);
        assert_eq!(rendered.source_map["file"], "minified.js");
        assert_eq!(
            rendered.source_map["sources"],
            serde_json::json!(["restored.js"])
        );
        assert_eq!(
            rendered.source_map["sourcesContent"],
            serde_json::json!([rendered.code])
        );
        let map = parsed_map(&rendered.source_map);
        for (old_byte, new_byte) in [
            (
                source.find("a)").unwrap(),
                rendered.code.find("argument)").unwrap(),
            ),
            (
                source.find("a+").unwrap(),
                rendered.code.find("argument+").unwrap(),
            ),
            (source.find('+').unwrap(), rendered.code.find('+').unwrap()),
        ] {
            let found = map.lookup(position(source, old_byte)).unwrap();
            let expected = position(&rendered.code, new_byte);
            assert_eq!((found.line, found.column), (expected.line, expected.column));
            assert_eq!(found.source.as_deref(), Some("restored.js"));
            if source.as_bytes()[old_byte] == b'a' {
                assert_eq!(found.name.as_deref(), Some("argument"));
            } else {
                assert_eq!(found.name, None);
            }
        }
    }

    #[test]
    fn mapped_pretty_uses_utf16_columns_and_reflowed_lines() {
        let source = "const emoji='😀';function f(a){\nreturn a+emoji}";
        let (analysis, document) = approved_document(source, "a", "argument");
        let rendered = render_semantic_names_with_map(
            &document,
            &analysis,
            source,
            RenderFormat::Pretty,
            "minified.js",
            "readable.js",
        )
        .unwrap();
        let map = parsed_map(&rendered.source_map);
        for (old_byte, new_text) in [
            (source.find("function").unwrap(), "function"),
            (source.find("a)").unwrap(), "argument)"),
            (source.find("return").unwrap(), "return"),
            (source.find("a+").unwrap(), "argument +"),
        ] {
            let new_byte = rendered.code.find(new_text).unwrap();
            let found = map.lookup(position(source, old_byte)).unwrap();
            let expected = position(&rendered.code, new_byte);
            assert_eq!((found.line, found.column), (expected.line, expected.column));
        }
        assert_eq!(position(source, source.find("function").unwrap()).line, 0);
        assert_eq!(
            position(source, source.find("function").unwrap()).column,
            17
        );
        assert_eq!(position(source, source.find("return").unwrap()).line, 1);
        assert!(rendered.code.contains("return argument + emoji"));
    }

    #[test]
    fn mapped_render_rejects_same_length_source_drift() {
        let source = "function f(a){return a+1}";
        let changed = "function f(a){return a-1}";
        assert_eq!(source.len(), changed.len());
        let (analysis, document) = approved_document(source, "a", "argument");
        let error = render_semantic_names_with_map(
            &document,
            &analysis,
            changed,
            RenderFormat::Preserve,
            "minified.js",
            "restored.js",
        )
        .unwrap_err();
        assert!(error.to_string().contains("source bytes do not match"));
    }

    #[test]
    fn mapped_explicit_property_keys_do_not_acquire_binding_names() {
        let source = "function f(input){const {key:t}=input;return {key:t}}";
        let (analysis, document) = approved_document(source, "t", "theme");
        let rendered = render_semantic_names_with_map(
            &document,
            &analysis,
            source,
            RenderFormat::Preserve,
            "minified.js",
            "restored.js",
        )
        .unwrap();
        let map = parsed_map(&rendered.source_map);
        assert!(!rendered.source_map["names"]
            .as_array()
            .unwrap()
            .iter()
            .any(|name| name == "key"));
        for old_byte in [source.find("key:").unwrap(), source.rfind("key:").unwrap()] {
            let found = map.lookup_exact_all(position(source, old_byte));
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].name, None);
        }
        for old_byte in [source.find("t}").unwrap(), source.rfind("t}").unwrap()] {
            let found = map.lookup_exact_all(position(source, old_byte));
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].name.as_deref(), Some("theme"));
        }
    }

    #[test]
    fn mapped_comments_templates_crlf_and_unicode_are_stable() {
        let source =
            "const face='😀';\r\n/* note 😀 */const text=`x${face}`;function f(a){return a+text}";
        let (analysis, document) = approved_document(source, "a", "argument");
        let render = || {
            render_semantic_names_with_map(
                &document,
                &analysis,
                source,
                RenderFormat::Pretty,
                "minified.js",
                "restored.js",
            )
            .unwrap()
        };
        let first = render();
        let second = render();
        assert_eq!(first.code, second.code);
        assert_eq!(first.source_map, second.source_map);
        let map = parsed_map(&first.source_map);
        for token in ["/* note 😀 */", "`", "face}", "function", "return"] {
            let old_byte = source.find(token).unwrap();
            let new_byte = first.code.find(token).unwrap();
            let found = map.lookup_exact_all(position(source, old_byte));
            assert_eq!(found.len(), 1, "missing exact map for {token}");
            let expected = position(&first.code, new_byte);
            assert_eq!(
                (found[0].line, found[0].column),
                (expected.line, expected.column)
            );
        }
        assert_eq!(position(source, source.find("/* note").unwrap()).line, 1);
        assert_eq!(position(source, source.find("/* note").unwrap()).column, 0);
        assert_eq!(position(source, source.find("function").unwrap()).line, 1);
        assert_eq!(
            position(source, source.find("function").unwrap()).column,
            35
        );
    }

    fn provenance() -> crate::naming::NameProvenance {
        crate::naming::NameProvenance {
            origin: "test".to_string(),
            actor: None,
            evidence_digest: None,
        }
    }
}
