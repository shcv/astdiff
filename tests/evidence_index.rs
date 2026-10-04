use astdiff::evidence_index::EvidenceIndex;

#[test]
fn resolved_uses_respect_shadowing_and_unresolved_dependencies() {
    let source =
        "const x = 1; function f(x) { return {value: x, missing: external}; } const y = x;";
    let index = EvidenceIndex::build(source).unwrap();
    let xs: Vec<_> = index
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| symbol.name == "x")
        .collect();
    assert_eq!(xs.len(), 2);
    let outer = xs
        .iter()
        .find(|(_, symbol)| symbol.kind == "const")
        .unwrap();
    let parameter = xs
        .iter()
        .find(|(_, symbol)| symbol.kind == "parameter")
        .unwrap();
    assert_eq!(outer.1.reference_count, 1);
    assert_eq!(parameter.1.reference_count, 1);
    assert_eq!(outer.1.uses[0].target, Some(outer.0 as u32));
    assert_eq!(parameter.1.uses[0].target, Some(parameter.0 as u32));
    assert!(parameter.1.uses[0]
        .relation
        .starts_with("returned_property:value"));
    let f = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "f")
        .unwrap();
    let owner = &index.owners[f.owner as usize];
    assert!(owner
        .dependencies
        .iter()
        .any(|use_row| use_row.spelling == "external" && use_row.target.is_none()));
    assert!(!owner
        .dependencies
        .iter()
        .any(|use_row| use_row.spelling == "x"));
    assert!(owner
        .anchors
        .iter()
        .any(|anchor| anchor == "property:value"));
    assert!(parameter.1.lexical_scope_path.len() > outer.1.lexical_scope_path.len());
}

#[test]
fn top_level_initializer_captures_external_binding() {
    let source = "const source = 1; const result = transform(source);";
    let index = EvidenceIndex::build(source).unwrap();
    let result = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "result")
        .unwrap();
    let owner = &index.owners[result.owner as usize];
    assert_eq!(owner.kind, "variable_declarator");
    assert!(owner
        .dependencies
        .iter()
        .any(|use_row| use_row.spelling == "source" && use_row.target.is_some()));
    assert!(owner
        .dependencies
        .iter()
        .any(|use_row| use_row.spelling == "transform" && use_row.target.is_none()));
}

#[test]
fn imports_have_exact_statement_owner_and_stable_imported_identity() {
    let source = "import { original as local } from 'pkg'; function* generate() { yield local; }";
    let index = EvidenceIndex::build(source).unwrap();
    let local = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "local")
        .unwrap();
    assert_eq!(local.import_identity.as_deref(), Some("pkg::original"));
    let owner = &index.owners[local.owner as usize];
    assert_eq!(owner.kind, "import_statement");
    assert_eq!(
        &source[owner.span.start..owner.span.end],
        "import { original as local } from 'pkg';"
    );
    let generate = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "generate")
        .unwrap();
    assert!(index.owners[generate.owner as usize]
        .dependencies
        .iter()
        .any(|use_row| use_row.spelling == "local" && use_row.target.is_some()));
}

#[test]
fn quoted_import_names_normalize_and_computed_keys_remain_dynamic() {
    let source = "import { 'a-b' as local } from \"pkg\"; function get(key, value) { return {[key]: value, ['literal']: local, fixed: local}; }";
    let index = EvidenceIndex::build(source).unwrap();
    let local = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "local")
        .unwrap();
    assert_eq!(local.import_identity.as_deref(), Some("pkg::a-b"));
    let value = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "value")
        .unwrap();
    assert!(value
        .uses
        .iter()
        .any(|usage| usage.relation == "computed_property_dynamic"));
    assert!(!value
        .uses
        .iter()
        .any(|usage| usage.relation.starts_with("returned_property:")));
    assert!(local
        .uses
        .iter()
        .any(|usage| usage.relation == "returned_property:fixed"));
    assert!(local
        .uses
        .iter()
        .any(|usage| usage.relation == "returned_property:literal"));
}

#[test]
fn source_digest_and_schema_invalidate_serialized_cache() {
    let source = "const value = 1; console.log(value);";
    let index = EvidenceIndex::build(source).unwrap();
    let encoded = serde_json::to_vec(&index).unwrap();
    let decoded: EvidenceIndex = serde_json::from_slice(&encoded).unwrap();
    decoded.validate_source(source).unwrap();
    assert!(decoded
        .validate_source("const value = 2; console.log(value);")
        .is_err());
    let mut changed = decoded;
    changed.version += 1;
    assert!(changed.validate_source(source).is_err());
    let mut forged_name = index.clone();
    forged_name.symbols[0].name = "other".into();
    assert!(forged_name.validate_source(source).is_err());
    let mut forged_use = index;
    let value = forged_use.symbol_row_by_name("value").unwrap() as usize;
    forged_use.symbols[value].uses[0].spelling = "other".into();
    assert!(forged_use.validate_source(source).is_err());
}

#[test]
fn exact_import_identity_abstains_on_escaped_spelling() {
    let source = "import {'a-b' as one} from 'pkg'; import {\"a-b\" as two} from \"pkg\"; import {'a\\u002db' as three} from 'pkg'; one(); two(); three();";
    let index = EvidenceIndex::build(source).unwrap();
    let identity = |name| {
        index
            .symbols
            .iter()
            .find(|symbol| symbol.name == name)
            .unwrap()
            .import_identity
            .as_deref()
    };
    assert_eq!(identity("one"), Some("pkg::a-b"));
    assert_eq!(identity("two"), Some("pkg::a-b"));
    assert_eq!(identity("three"), None);
}

#[test]
fn branch_guards_are_source_bound_and_stop_at_function_boundary() {
    let source = "const match = 7; function run(match, printed) { if (match > 0) { return printed ? match : 0; } const later = () => printed; return printed; }";
    let index = EvidenceIndex::build(source).unwrap();
    let matches: Vec<_> = index
        .symbols
        .iter()
        .filter(|symbol| symbol.name == "match")
        .collect();
    assert_eq!(matches.len(), 2);
    let parameter = matches
        .into_iter()
        .find(|symbol| symbol.kind == "parameter")
        .unwrap();
    assert!(parameter.uses.iter().any(|usage| usage
        .guards
        .iter()
        .map(|guard| (
            &source[guard.span.start..guard.span.end],
            guard.branch.as_str()
        ))
        .collect::<Vec<_>>()
        == vec![("(match > 0)", "then"), ("printed", "then")]));
    let printed = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "printed")
        .unwrap();
    assert!(printed.uses.iter().any(|usage| usage.guards.is_empty()));
    assert!(printed.uses.iter().any(|usage| usage.guards.len() == 1
        && &source[usage.guards[0].span.start..usage.guards[0].span.end] == "(match > 0)"));
    index.validate_source(source).unwrap();
}

#[test]
fn argument_context_keeps_callee_and_local_context_stays_in_function() {
    let source = "function before(){return 1} function target(Q,W){if(Q!==0){W.indexOf(Q)}else{Q++}return Q} function after(){return 2}";
    let index = EvidenceIndex::build(source).unwrap();
    let w = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "W")
        .unwrap();
    let call = w
        .uses
        .iter()
        .find(|usage| usage.relation == "call_argument:0");
    assert!(call.is_none());
    let q = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "Q")
        .unwrap();
    let argument = q
        .uses
        .iter()
        .find(|usage| usage.relation == "call_argument:0")
        .unwrap();
    assert!(source[argument.context.start..argument.context.end].contains("W.indexOf(Q)"));
    let update = q
        .uses
        .iter()
        .find(|usage| usage.role == "read_write")
        .unwrap();
    let excerpt = &source[update.context.start..update.context.end];
    assert!(excerpt.contains("Q++"));
    assert!(!excerpt.contains("function after"));
    assert!(update
        .guards
        .iter()
        .any(|guard| guard.branch == "else"
            && &source[guard.span.start..guard.span.end] == "(Q!==0)"));
}

#[test]
fn bounded_uses_report_truncation() {
    let source = format!("const value = 0; {}", "console.log(value);".repeat(140));
    let index = EvidenceIndex::build(&source).unwrap();
    let value = index
        .symbols
        .iter()
        .find(|symbol| symbol.name == "value")
        .unwrap();
    assert_eq!(value.reference_count, 140);
    assert_eq!(value.uses.len(), 128);
    assert!(value.uses_truncated);
    index.validate_source(&source).unwrap();
}
