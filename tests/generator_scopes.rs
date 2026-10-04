//! Generator bindings must participate in the same lexical graph as functions.
use astdiff::{
    analysis::{Analysis, AnalysisResolution, AnalysisScopeKind, AnalysisSymbolKind},
    parser::JsParser,
};

fn analyze(source: &str) -> Analysis {
    let tree = JsParser::new().unwrap().parse(source).unwrap();
    assert!(!tree.root_node().has_error());
    Analysis::from_javascript(source, &tree).unwrap()
}

fn target(analysis: &Analysis, byte: usize) -> (AnalysisResolution, Option<u32>) {
    let edge = analysis
        .def_uses
        .iter()
        .find(|edge| {
            let reference = &analysis.references[edge.reference as usize];
            analysis.nodes[reference.node as usize].start_byte == byte as u64
        })
        .expect("expected a reference edge at the requested source byte");
    (edge.resolution, edge.symbol)
}

#[test]
fn async_generator_declaration_and_parameter_resolve() {
    let source = "async function* stream(value){let local=value;yield local;}stream(1);";
    let analysis = analyze(source);
    let (resolution, called) = target(&analysis, source.rfind("stream(").unwrap());
    assert_eq!(resolution, AnalysisResolution::Resolved);
    let function = &analysis.symbols[called.unwrap() as usize];
    assert_eq!(function.kind, AnalysisSymbolKind::Function);
    assert_eq!(
        analysis.scopes[function.scope as usize].kind,
        AnalysisScopeKind::Global
    );

    let (resolution, parameter) = target(&analysis, source.find("=value").unwrap() + 1);
    assert_eq!(resolution, AnalysisResolution::Resolved);
    let parameter = &analysis.symbols[parameter.unwrap() as usize];
    assert_eq!(parameter.kind, AnalysisSymbolKind::Parameter);
    assert_eq!(
        analysis.scopes[parameter.scope as usize].kind,
        AnalysisScopeKind::Function
    );
    let (_, local) = target(&analysis, source.find("yield local").unwrap() + 6);
    assert_eq!(
        analysis.symbols[local.unwrap() as usize].scope,
        parameter.scope,
        "generator body must not introduce a redundant block scope"
    );
}

#[test]
fn named_generator_expression_self_binding_stays_inside() {
    let source = "const make=function* inner(value){yield inner;yield value;};inner;";
    let analysis = analyze(source);
    let (resolution, self_binding) = target(&analysis, source.find("yield inner").unwrap() + 6);
    assert_eq!(resolution, AnalysisResolution::Resolved);
    let self_binding = &analysis.symbols[self_binding.unwrap() as usize];
    assert_eq!(self_binding.kind, AnalysisSymbolKind::Function);
    assert_eq!(
        analysis.scopes[self_binding.scope as usize].kind,
        AnalysisScopeKind::Function
    );
    let (resolution, parameter) = target(&analysis, source.find("yield value").unwrap() + 6);
    assert_eq!(resolution, AnalysisResolution::Resolved);
    assert_eq!(
        analysis.symbols[parameter.unwrap() as usize].scope,
        self_binding.scope
    );
    assert_eq!(
        target(&analysis, source.rfind("inner;").unwrap()),
        (AnalysisResolution::Unresolved, None)
    );
}

#[test]
fn generator_parameter_shadowing_changes_capture_edge() {
    let original = "const outer=1;function* values(inner){yield outer;yield inner;}";
    let captured = "const inner=1;function* values(inner){yield inner;yield inner;}";
    let before = analyze(original);
    let after = analyze(captured);
    let first_yield = original.find("yield ").unwrap() + 6;
    let (resolution, original_target) = target(&before, first_yield);
    assert_eq!(resolution, AnalysisResolution::Resolved);
    let original_target = &before.symbols[original_target.unwrap() as usize];
    assert_eq!(original_target.kind, AnalysisSymbolKind::Const);
    let (resolution, captured_target) = target(&after, first_yield);
    assert_eq!(resolution, AnalysisResolution::Resolved);
    let captured_target = &after.symbols[captured_target.unwrap() as usize];
    assert_eq!(captured_target.kind, AnalysisSymbolKind::Parameter);
    assert_ne!(
        original_target.declaration_node, captured_target.declaration_node,
        "renaming the outer binding must expose the new generator-parameter capture"
    );
    let (_, second_yield_target) = target(&before, original.rfind("yield ").unwrap() + 6);
    assert_eq!(
        before.symbols[second_yield_target.unwrap() as usize].kind,
        AnalysisSymbolKind::Parameter
    );
}
