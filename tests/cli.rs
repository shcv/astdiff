use std::process::Command;

use tempfile::tempdir;

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_astdiff"))
}

#[test]
fn malformed_javascript_fails_with_a_diagnostic() {
    let directory = tempdir().unwrap();
    let old = directory.path().join("old.js");
    let new = directory.path().join("new.js");
    std::fs::write(&old, "function broken( {").unwrap();
    std::fs::write(&new, "function valid() {}").unwrap();

    let output = command().arg(old).arg(new).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("syntax error"));
}

#[test]
fn removed_no_op_flags_are_not_advertised() {
    let output = command().arg("--help").output().unwrap();
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(!help.contains("--map1"));
    assert!(!help.contains("--map2"));
    assert!(!help.contains("--report-path"));
}

#[test]
fn rename_export_is_written_in_old_to_new_direction() {
    let directory = tempdir().unwrap();
    let old = directory.path().join("old.js");
    let new = directory.path().join("new.js");
    let mappings = directory.path().join("renames.yaml");
    std::fs::write(&old, "function oldName(){return 1}").unwrap();
    std::fs::write(&new, "function newName(){return 1}").unwrap();

    let output = command()
        .arg(&old)
        .arg(&new)
        .arg("--compact")
        .arg("--export-mappings")
        .arg(&mappings)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: std::collections::HashMap<String, String> =
        serde_yaml::from_str(&std::fs::read_to_string(mappings).unwrap()).unwrap();
    assert_eq!(parsed.get("oldName").map(String::as_str), Some("newName"));
}

#[test]
fn dump_cli_round_trip_preserves_unchanged_matches() {
    let directory = tempdir().unwrap();
    let old = directory.path().join("old.js");
    let new = directory.path().join("new.js");
    let dump = directory.path().join("analysis.astdump");
    std::fs::write(&old, "function oldName(){return 1}").unwrap();
    std::fs::write(&new, "function newName(){return 1}").unwrap();

    let create = command()
        .arg(&old)
        .arg(&new)
        .arg("--compact")
        .arg("--dump")
        .arg(&dump)
        .output()
        .unwrap();
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );

    let load = command().arg("load").arg(&dump).output().unwrap();
    assert!(
        load.status.success(),
        "{}",
        String::from_utf8_lossy(&load.stderr)
    );
    assert!(String::from_utf8_lossy(&load.stdout).contains("Total matches: 1"));

    let query = command()
        .arg("query")
        .arg(&dump)
        .arg("match")
        .arg("oldName")
        .output()
        .unwrap();
    assert!(
        query.status.success(),
        "{}",
        String::from_utf8_lossy(&query.stderr)
    );
    assert!(String::from_utf8_lossy(&query.stdout).contains("-> newName"));
}

#[test]
fn dump_with_an_empty_side_loads_and_queries_without_panicking() {
    let directory = tempdir().unwrap();
    let old = directory.path().join("old.js");
    let new = directory.path().join("new.js");
    let dump = directory.path().join("analysis.astdump");
    std::fs::write(&old, "function removed(){return 1}").unwrap();
    std::fs::write(&new, "").unwrap();

    let create = command()
        .arg(&old)
        .arg(&new)
        .arg("--compact")
        .arg("--dump")
        .arg(&dump)
        .output()
        .unwrap();
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );
    let query = command()
        .arg("query")
        .arg(&dump)
        .arg("find")
        .arg("removed")
        .output()
        .unwrap();
    assert!(
        query.status.success(),
        "{}",
        String::from_utf8_lossy(&query.stderr)
    );
    assert!(String::from_utf8_lossy(&query.stdout).contains("old.js"));
}

#[test]
fn lineage_and_semantic_names_work_end_to_end_without_leaking_default_names() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("source.js");
    let target = directory.path().join("target.js");
    let lineage = directory.path().join("lineage.json");
    let names = directory.path().join("names.json");
    let propagated = directory.path().join("propagated.json");
    let propagated_js = directory.path().join("propagated.js");
    std::fs::write(
        &source,
        "function sentinelGeneratedName(value) { return value + 1; }",
    )
    .unwrap();
    std::fs::write(&target, "function a(b) { return b + 1; }").unwrap();

    let first = command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("--output")
        .arg(&lineage)
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_bytes = std::fs::read(&lineage).unwrap();
    let summary: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert!(summary["accepted"].as_u64().unwrap() >= 1);
    assert!(summary["source_lineage"]["persistent"].as_u64().unwrap() >= 1);
    assert_eq!(summary["target_lineage"]["new"], 0);
    assert!(!String::from_utf8_lossy(&first.stdout).contains("sentinelGeneratedName"));
    assert!(!String::from_utf8_lossy(&first.stdout).contains(source.to_str().unwrap()));

    let second = command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("--output")
        .arg(&lineage)
        .output()
        .unwrap();
    assert!(second.status.success());
    assert_eq!(first_bytes, std::fs::read(&lineage).unwrap());

    let export = command()
        .arg("names")
        .arg("export")
        .arg(&source)
        .arg("--output")
        .arg(&names)
        .output()
        .unwrap();
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&names).unwrap()).unwrap();
    assert_eq!(document["redacted"], true);
    assert!(!document.to_string().contains("sentinelGeneratedName"));
    let symbol_id = document["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["kind"] == "function")
        .unwrap()["symbol_id"]
        .as_str()
        .unwrap()
        .to_string();

    let set = command()
        .arg("names")
        .arg("set")
        .arg(&names)
        .arg(&symbol_id)
        .arg("increment_value")
        .arg("--expected-revision")
        .arg("0")
        .arg("--origin")
        .arg("agent")
        .output()
        .unwrap();
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );
    let stale = command()
        .arg("names")
        .arg("clear")
        .arg(&names)
        .arg(&symbol_id)
        .arg("--expected-revision")
        .arg("0")
        .output()
        .unwrap();
    assert!(!stale.status.success());
    let approve = command()
        .arg("names")
        .arg("approve")
        .arg(&names)
        .arg(&symbol_id)
        .arg("--expected-revision")
        .arg("1")
        .output()
        .unwrap();
    assert!(
        approve.status.success(),
        "{}",
        String::from_utf8_lossy(&approve.stderr)
    );

    let propagate = command()
        .arg("names")
        .arg("propagate")
        .arg(&names)
        .arg(&lineage)
        .arg(&source)
        .arg(&target)
        .arg("--output")
        .arg(&propagated)
        .arg("--render-output")
        .arg(&propagated_js)
        .output()
        .unwrap();
    assert!(
        propagate.status.success(),
        "{}",
        String::from_utf8_lossy(&propagate.stderr)
    );
    let propagation_summary: serde_json::Value = serde_json::from_slice(&propagate.stdout).unwrap();
    assert_eq!(propagation_summary["naming_required"], 0);
    assert_eq!(propagation_summary["lineage_unresolved"], 0);
    let propagated: serde_json::Value =
        serde_json::from_slice(&std::fs::read(propagated).unwrap()).unwrap();
    assert_eq!(propagated["redacted"], true);
    assert!(propagated["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| {
            entry["semantic_name"] == "increment_value"
                && entry["state"] == "approved"
                && entry["lineage"]["state"] == "persistent"
                && entry["lineage"]["basis"] == "accepted_match"
        }));
    assert_eq!(propagated["events"].as_array().unwrap().len(), 1);
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "function a(b) { return b + 1; }"
    );
    assert_eq!(
        std::fs::read_to_string(propagated_js).unwrap(),
        "function increment_value(b) {\n  return b + 1;\n}\n"
    );
}

#[test]
fn lineage_writes_bounded_redacted_candidate_diagnostics() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("source.js");
    let target = directory.path().join("target.js");
    let lineage = directory.path().join("lineage.json");
    let diagnostics = directory.path().join("diagnostics.json");
    std::fs::write(
        &source,
        "function sentinelSourceOne(){return 1} function sentinelSourceTwo(){return 1}",
    )
    .unwrap();
    std::fs::write(
        &target,
        "function sentinelTargetOne(){return 1} function sentinelTargetTwo(){return 1}",
    )
    .unwrap();

    let first = command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("--output")
        .arg(&lineage)
        .arg("--diagnostics-output")
        .arg(&diagnostics)
        .arg("--diagnostic-top-k")
        .arg("2")
        .arg("--diagnostic-max-rows")
        .arg("1")
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_bytes = std::fs::read(&diagnostics).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&first_bytes).unwrap();
    assert_eq!(value["format"], "astdiff.lineage-diagnostics.v1");
    assert_eq!(value["eligible_rows"], 2);
    assert_eq!(value["sampled_rows"], 1);
    assert_eq!(value["rows"].as_array().unwrap().len(), 1);
    assert_eq!(value["rows"][0]["candidates"].as_array().unwrap().len(), 2);
    let serialized = String::from_utf8(first_bytes).unwrap();
    for forbidden in [
        "sentinelSourceOne",
        "sentinelSourceTwo",
        "sentinelTargetOne",
        "sentinelTargetTwo",
        source.to_str().unwrap(),
        target.to_str().unwrap(),
    ] {
        assert!(!serialized.contains(forbidden));
    }

    let second = command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("--output")
        .arg(&lineage)
        .arg("--diagnostics-output")
        .arg(&diagnostics)
        .arg("--diagnostic-top-k")
        .arg("2")
        .arg("--diagnostic-max-rows")
        .arg("1")
        .output()
        .unwrap();
    assert!(second.status.success());
    assert_eq!(serialized.as_bytes(), std::fs::read(&diagnostics).unwrap());
}

#[test]
fn names_render_recreates_a_minified_target_with_variable_names() {
    let directory = tempdir().unwrap();
    let target = directory.path().join("target.js");
    let names = directory.path().join("target.names.json");
    let rendered = directory.path().join("target-readable.js");
    let original = "function a(b){const c=b+1;return c}";
    std::fs::write(&target, original).unwrap();

    let export = command()
        .arg("names")
        .arg("export")
        .arg(&target)
        .arg("--output")
        .arg(&names)
        .arg("--include-generated-names")
        .output()
        .unwrap();
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&names).unwrap()).unwrap();
    let names_by_generated = document["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["generated_name"].as_str().unwrap().to_string(),
                entry["symbol_id"].as_str().unwrap().to_string(),
            )
        })
        .collect::<std::collections::HashMap<_, _>>();

    let mut revision = 0;
    for (generated, semantic) in [("a", "calculate_total"), ("b", "items"), ("c", "total")] {
        let symbol_id = names_by_generated.get(generated).unwrap();
        let set = command()
            .arg("names")
            .arg("set")
            .arg(&names)
            .arg(symbol_id)
            .arg(semantic)
            .arg("--expected-revision")
            .arg(revision.to_string())
            .arg("--origin")
            .arg("test")
            .output()
            .unwrap();
        assert!(
            set.status.success(),
            "{}",
            String::from_utf8_lossy(&set.stderr)
        );
        revision += 1;
        let approve = command()
            .arg("names")
            .arg("approve")
            .arg(&names)
            .arg(symbol_id)
            .arg("--expected-revision")
            .arg(revision.to_string())
            .arg("--origin")
            .arg("test")
            .output()
            .unwrap();
        assert!(
            approve.status.success(),
            "{}",
            String::from_utf8_lossy(&approve.stderr)
        );
        revision += 1;
    }

    let render = command()
        .arg("names")
        .arg("render")
        .arg(&names)
        .arg(&target)
        .arg("--output")
        .arg(&rendered)
        .output()
        .unwrap();
    assert!(
        render.status.success(),
        "{}",
        String::from_utf8_lossy(&render.stderr)
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
    assert_eq!(
        std::fs::read_to_string(rendered).unwrap(),
        "function calculate_total(items) {\n  const total = items + 1;\n  return total\n}\n"
    );
    let overwrite = command()
        .arg("names")
        .arg("render")
        .arg(&names)
        .arg(&target)
        .arg("--output")
        .arg(&target)
        .output()
        .unwrap();
    assert!(!overwrite.status.success());
    assert_eq!(std::fs::read_to_string(target).unwrap(), original);
}

#[test]
fn semantic_name_propagation_rejects_a_forged_lineage_binding() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("source.js");
    let target = directory.path().join("target.js");
    let lineage = directory.path().join("lineage.json");
    let names = directory.path().join("names.json");
    let output = directory.path().join("output.json");
    std::fs::write(&source, "function sourceName(x) { return x; }").unwrap();
    std::fs::write(&target, "function a(y) { return y; }").unwrap();
    assert!(command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("-o")
        .arg(&lineage)
        .output()
        .unwrap()
        .status
        .success());
    assert!(command()
        .arg("names")
        .arg("export")
        .arg(&source)
        .arg("-o")
        .arg(&names)
        .output()
        .unwrap()
        .status
        .success());

    let mut forged: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&lineage).unwrap()).unwrap();
    forged["matches"][0]["source_symbol_id"] = serde_json::Value::String("00".repeat(32));
    std::fs::write(&lineage, serde_json::to_vec_pretty(&forged).unwrap()).unwrap();
    let result = command()
        .arg("names")
        .arg("propagate")
        .arg(&names)
        .arg(&lineage)
        .arg(&source)
        .arg(&target)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!output.exists());
}

#[test]
fn source_map_cli_validates_and_looks_up_with_redacted_defaults() {
    let directory = tempdir().unwrap();
    let map = directory.path().join("synthetic.map");
    std::fs::write(
        &map,
        r#"{"version":3,"sources":["synthetic-source.js"],"sourcesContent":["const privateSentinel = 1;"],"names":["semanticSentinel"],"mappings":"AAAAA"}"#,
    )
    .unwrap();

    let rejected = command()
        .arg("map")
        .arg("validate")
        .arg(&map)
        .output()
        .unwrap();
    assert!(!rejected.status.success());

    let valid = command()
        .arg("map")
        .arg("validate")
        .arg(&map)
        .arg("--allow-sources-content")
        .output()
        .unwrap();
    assert!(
        valid.status.success(),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    let valid: serde_json::Value = serde_json::from_slice(&valid.stdout).unwrap();
    assert_eq!(valid["valid"], true);
    assert_eq!(valid["segments"], 1);

    let lookup = command()
        .arg("map")
        .arg("lookup")
        .arg(&map)
        .arg("--line")
        .arg("0")
        .arg("--column")
        .arg("0")
        .arg("--allow-sources-content")
        .output()
        .unwrap();
    assert!(lookup.status.success());
    let text = String::from_utf8(lookup.stdout).unwrap();
    assert!(!text.contains("synthetic-source"));
    assert!(!text.contains("semanticSentinel"));
    assert!(!text.contains("privateSentinel"));
    let lookup: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(lookup["mapping"], "mapped");
    assert_eq!(lookup["coordinate_basis"], "zero_based_utf16");
    assert_eq!(lookup["original_line"], 0);

    let explicit = command()
        .arg("map")
        .arg("lookup")
        .arg(&map)
        .arg("--line")
        .arg("0")
        .arg("--column")
        .arg("0")
        .arg("--allow-sources-content")
        .arg("--include-source-names")
        .output()
        .unwrap();
    assert!(explicit.status.success());
    let explicit = String::from_utf8(explicit.stdout).unwrap();
    assert!(explicit.contains("synthetic-source.js"));
    assert!(explicit.contains("semanticSentinel"));
    assert!(!explicit.contains("privateSentinel"));
}

#[test]
fn source_map_cli_preserves_ambiguity() {
    let directory = tempdir().unwrap();
    let map = directory.path().join("synthetic.map");
    std::fs::write(
        &map,
        r#"{"version":3,"sources":["first.js","second.js"],"names":[],"mappings":"AAAA,ACAA;;"}"#,
    )
    .unwrap();

    let ambiguous = command()
        .arg("map")
        .arg("lookup")
        .arg(&map)
        .arg("--line")
        .arg("2")
        .arg("--column")
        .arg("10")
        .output()
        .unwrap();
    assert!(ambiguous.status.success());
    let ambiguous: serde_json::Value = serde_json::from_slice(&ambiguous.stdout).unwrap();
    assert_eq!(ambiguous["mapping"], "ambiguous");
    assert_eq!(ambiguous["count"], 2);
    assert_eq!(ambiguous["positions"][0]["source_index"], 0);
    assert_eq!(ambiguous["positions"][1]["source_index"], 1);
    assert!(!ambiguous.to_string().contains("first.js"));
}

#[test]
fn map_bound_lineage_requires_the_same_maps_during_name_propagation() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("source.js");
    let target = directory.path().join("target.js");
    let source_map = directory.path().join("source.map");
    let target_map = directory.path().join("target.map");
    let lineage = directory.path().join("lineage.json");
    let names = directory.path().join("names.json");
    let propagated = directory.path().join("propagated.json");
    std::fs::write(&source, "function descriptive(value) { return value + 1; }").unwrap();
    std::fs::write(&target, "function a(b) { return b + 1; }").unwrap();
    let map_bytes = r#"{"version":3,"sources":["original.js"],"names":[],"mappings":"AAAA"}"#;
    std::fs::write(&source_map, map_bytes).unwrap();
    std::fs::write(&target_map, map_bytes).unwrap();

    let matched = command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("--source-map-source")
        .arg(&source_map)
        .arg("--source-map-target")
        .arg(&target_map)
        .arg("--output")
        .arg(&lineage)
        .output()
        .unwrap();
    assert!(
        matched.status.success(),
        "{}",
        String::from_utf8_lossy(&matched.stderr)
    );
    assert!(command()
        .arg("names")
        .arg("export")
        .arg(&source)
        .arg("--output")
        .arg(&names)
        .output()
        .unwrap()
        .status
        .success());

    let missing_maps = command()
        .arg("names")
        .arg("propagate")
        .arg(&names)
        .arg(&lineage)
        .arg(&source)
        .arg(&target)
        .arg("--output")
        .arg(&propagated)
        .output()
        .unwrap();
    assert!(!missing_maps.status.success());
    assert!(!propagated.exists());

    let propagated_result = command()
        .arg("names")
        .arg("propagate")
        .arg(&names)
        .arg(&lineage)
        .arg(&source)
        .arg(&target)
        .arg("--source-map-source")
        .arg(&source_map)
        .arg("--source-map-target")
        .arg(&target_map)
        .arg("--output")
        .arg(&propagated)
        .output()
        .unwrap();
    assert!(
        propagated_result.status.success(),
        "{}",
        String::from_utf8_lossy(&propagated_result.stderr)
    );
    assert!(propagated.exists());
}

#[test]
fn canonical_pretty_output_preserves_function_syntax_and_mapping_round_trips() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("input.js");
    std::fs::write(&input, "const holder = async function named(x=1,...rest){return x ? named(x-1,...rest) : rest.length;};").unwrap();
    let output = command()
        .arg("canon")
        .arg(&input)
        .arg("--pretty")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let canonical = String::from_utf8(output.stdout).unwrap();
    assert!(canonical.contains("async function fn_"), "{canonical}");
    assert!(canonical.contains("= 1"), "{canonical}");
    assert!(canonical.contains("..."), "{canonical}");
    let mut parser = astdiff::parser::JsParser::new().unwrap();
    parser.parse(&canonical).unwrap();
    let mapping = command()
        .arg("canon")
        .arg(&input)
        .arg("--map")
        .output()
        .unwrap();
    assert!(mapping.status.success());
    let map_path = directory.path().join("names.txt");
    std::fs::write(&map_path, mapping.stdout).unwrap();
    let applied = command()
        .arg("canon")
        .arg(&input)
        .arg("--map")
        .arg(map_path)
        .arg("--pretty")
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    assert_eq!(applied.stdout, canonical.as_bytes());
}

#[test]
fn repaired_analysis_migration_and_parameter_proposals_remain_separate() {
    use astdiff::{
        analysis::Analysis,
        naming::{NameProvenance, NameState, SemanticNameDocument},
        parser::JsParser,
    };
    let directory = tempdir().unwrap();
    let source = directory.path().join("source.js");
    let target = directory.path().join("target.js");
    let previous_analysis = directory.path().join("previous-analysis.json");
    let previous_names = directory.path().join("previous-names.json");
    let migrated = directory.path().join("migrated.json");
    let lineage = directory.path().join("lineage.json");
    let proposals = directory.path().join("proposals.json");
    let old_text = "function compute(first,second){return first+second;}for(let item of xs){}";
    let new_text = "function compute(a,b,c){return a+b;}for(let element of xs){}";
    std::fs::write(&source, old_text).unwrap();
    std::fs::write(&target, new_text).unwrap();
    let current =
        Analysis::from_javascript(old_text, &JsParser::new().unwrap().parse(old_text).unwrap())
            .unwrap();
    let mut previous = current.clone();
    let last = previous.symbols.last().unwrap();
    assert_eq!(previous.strings[last.name as usize], "item");
    assert_eq!(last.reference_count, 0);
    previous.symbols.pop();
    previous.validate().unwrap();
    std::fs::write(&previous_analysis, serde_json::to_vec(&previous).unwrap()).unwrap();
    let mut names = SemanticNameDocument::from_analysis(&previous, false).unwrap();
    let id = previous
        .symbols
        .iter()
        .find(|symbol| previous.strings[symbol.name as usize] == "first")
        .unwrap()
        .id
        .to_hex();
    let provenance = NameProvenance {
        origin: "test".into(),
        actor: None,
        evidence_digest: None,
    };
    names
        .suggest(&id, "firstInput".into(), provenance.clone())
        .unwrap();
    names
        .transition(&id, NameState::Approved, provenance)
        .unwrap();
    names.write(&previous_names).unwrap();
    let result = command()
        .args(["names", "migrate"])
        .arg(&previous_names)
        .arg(&previous_analysis)
        .arg(&source)
        .arg("-o")
        .arg(&migrated)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let migrated_doc = SemanticNameDocument::read(&migrated).unwrap();
    migrated_doc.validate_against(&current).unwrap();
    assert_eq!(&migrated_doc.events[..names.events.len()], &names.events);
    assert!(migrated_doc
        .symbols
        .iter()
        .any(|entry| entry.state == NameState::Approved
            && entry.semantic_name.as_deref() == Some("firstInput")));
    assert_eq!(migrated_doc.symbols.len(), names.symbols.len() + 1);
    let lineage_result = command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("-o")
        .arg(&lineage)
        .output()
        .unwrap();
    assert!(
        lineage_result.status.success(),
        "{}",
        String::from_utf8_lossy(&lineage_result.stderr)
    );
    let unchanged = std::fs::read(&migrated).unwrap();
    let proposed = command()
        .args(["names", "propose-parameters"])
        .arg(&migrated)
        .arg(&lineage)
        .arg(&source)
        .arg(&target)
        .args(["--assume-parameters-survive", "-o"])
        .arg(&proposals)
        .output()
        .unwrap();
    assert!(
        proposed.status.success(),
        "{}",
        String::from_utf8_lossy(&proposed.stderr)
    );
    let result: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&proposals).unwrap()).unwrap();
    let owner = result["owners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|owner| owner["source_parameter_ids"].as_array().unwrap().len() == 2)
        .unwrap();
    assert_eq!(owner["proposals"][0]["proposed_name"], "firstInput");
    assert_eq!(
        owner["proposals"][0]["historical_identity_confirmed"],
        false
    );
    assert_eq!(owner["proposals"][2]["target_slot"], 2);
    assert_eq!(unchanged, std::fs::read(&migrated).unwrap());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), new_text);
    let mut forged: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&lineage).unwrap()).unwrap();
    forged["target_digest"] = serde_json::Value::String("0".repeat(64));
    std::fs::write(&lineage, serde_json::to_vec(&forged).unwrap()).unwrap();
    let denied = command()
        .args(["names", "propose-parameters"])
        .arg(&migrated)
        .arg(&lineage)
        .arg(&source)
        .arg(&target)
        .arg("-o")
        .arg(&proposals)
        .output()
        .unwrap();
    assert!(!denied.status.success());
}

#[test]
fn review_export_is_bounded_redacted_and_cannot_overwrite_inputs() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("source.js");
    let target = directory.path().join("target.js");
    let analysis = directory.path().join("analysis.json");
    let witnesses = directory.path().join("witnesses.json");
    let report = directory.path().join("lineage.json");
    let review = directory.path().join("review.json");
    let old = "function secretMarker(a,b){return a+b;}";
    let new = "function changedMarker(x,a,b){return x+a+b;}";
    std::fs::write(&source, old).unwrap();
    std::fs::write(&target, new).unwrap();
    let analyzed = command()
        .arg("analyze")
        .arg(&source)
        .arg("-o")
        .arg(&analysis)
        .arg("--witnesses-output")
        .arg(&witnesses)
        .output()
        .unwrap();
    assert!(
        analyzed.status.success(),
        "{}",
        String::from_utf8_lossy(&analyzed.stderr)
    );
    astdiff::analysis::Analysis::read_json(&analysis).unwrap();
    let export = |include_code: bool| {
        let mut command = command();
        command
            .arg("lineage")
            .arg(&source)
            .arg(&target)
            .arg("-o")
            .arg(&report)
            .arg("--evidence-output")
            .arg(&review)
            .args(["--diagnostic-top-k", "2"]);
        if include_code {
            command.arg("--include-code");
        }
        command.output().unwrap()
    };
    let redacted = export(false);
    assert!(
        redacted.status.success(),
        "{}",
        String::from_utf8_lossy(&redacted.stderr)
    );
    let bytes = std::fs::read(&review).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("secretMarker"));
    let again = export(false);
    assert!(again.status.success());
    assert_eq!(bytes, std::fs::read(&review).unwrap());
    let visible = export(true);
    assert!(visible.status.success());
    let packet: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&review).unwrap()).unwrap();
    assert!(packet["code_included"].as_bool().unwrap());
    assert!(packet["unresolved_sources"].as_array().unwrap().len() <= 64);
    assert!(packet.to_string().contains("secretMarker"));
    let denied = command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("-o")
        .arg(directory.path().join("./source.js"))
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert_eq!(std::fs::read_to_string(&source).unwrap(), old);
    let collided = command()
        .arg("lineage")
        .arg(&source)
        .arg(&target)
        .arg("-o")
        .arg(&report)
        .arg("--evidence-output")
        .arg(directory.path().join("./lineage.json"))
        .output()
        .unwrap();
    assert!(!collided.status.success());
}
