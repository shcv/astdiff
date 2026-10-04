//! Black-box restore lifecycle checks. These exercise the installed CLI and
//! persisted snapshots, without calling internal renderer or lineage APIs.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::tempdir;

const FIRST: &str = "const n=2;function a(r){let t=r+n;return t*3}console.log(a(4));\n";
const SECOND: &str = "const p=2;function b(x){let y=x+p;return y*3}console.log(b(4));\n";
const THIRD: &str = "const q=2;function c(u){let v=u+q;return v*4}console.log(c(4));\n";
const FOURTH: &str = "const z=2;function d(k){let m=k+z;return m*4}console.log(d(4));\n";

fn command(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_astdiff"))
        .arg("restore")
        .args(arguments)
        .output()
        .unwrap()
}

fn success(output: Output) -> Output {
    assert!(
        output.status.success(),
        "status: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn failure(output: Output) {
    assert!(
        !output.status.success(),
        "unexpected success: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

fn path(value: &Path) -> &str {
    value.to_str().unwrap()
}

fn current(snapshot: &Path) -> Value {
    serde_json::from_slice(&fs::read(snapshot.join("current.json")).unwrap()).unwrap()
}

fn generation(snapshot: &Path) -> String {
    current(snapshot)["generation"].as_str().unwrap().to_owned()
}

fn generation_file(snapshot: &Path, name: &str) -> PathBuf {
    snapshot
        .join("snapshots")
        .join(generation(snapshot))
        .join(name)
}

fn tasks(snapshot: &Path) -> Vec<Value> {
    fs::read_to_string(generation_file(snapshot, "tasks.jsonl"))
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn decision(snapshot: &Path, generated_name: &str, restored_name: &str) -> Value {
    let (task, binding) = tasks(snapshot)
        .into_iter()
        .find_map(|task| {
            let binding = task["bindings"]
                .as_array()?
                .iter()
                .find(|binding| binding["generated_name"] == generated_name)?
                .clone();
            Some((task, binding))
        })
        .unwrap_or_else(|| panic!("no task for generated binding {generated_name}"));
    let evidence = format!("{}:declaration", binding["persistent_id"].as_str().unwrap());
    assert!(
        task["evidence"].get(&evidence).is_some(),
        "task lacks declaration evidence {evidence}"
    );
    json!({
        "task_id": task["task_id"],
        "symbol_id": binding["symbol_id"],
        "action": "name",
        "name": restored_name,
        "origin": "ai_inferred",
        "actor": "test-model",
        "evidence": [evidence]
    })
}

fn write_decisions(file: &Path, decisions: &[Value]) {
    let mut lines = decisions
        .iter()
        .map(|decision| serde_json::to_string(decision).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    lines.push('\n');
    fs::write(file, lines).unwrap();
}

fn init(input: &Path, snapshot: &Path) {
    success(command(&["init", path(input), "--out", path(snapshot)]));
    assert_eq!(
        fs::read(snapshot.join("input.js")).unwrap(),
        fs::read(input).unwrap()
    );
    assert!(generation_file(snapshot, "restored.js").is_file());
    assert!(generation_file(snapshot, "input.js.map").is_file());
    assert!(generation_file(snapshot, "tasks.jsonl").is_file());
    assert!(current(snapshot)["files"].is_object());
}

fn node_stdout(file: &Path) -> Option<String> {
    let output = Command::new("node").arg(file).output().ok()?;
    assert!(
        output.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(String::from_utf8(output.stdout).unwrap())
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn init_apply_reimport_update_three_revisions_and_diff() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("original.js");
    fs::write(&input, FIRST).unwrap();
    let first = directory.path().join("first");
    init(&input, &first);
    let initial_generation = generation(&first);
    let map = generation_file(&first, "input.js.map");
    let map_data: Value = serde_json::from_slice(&fs::read(&map).unwrap()).unwrap();
    assert!(map_data["x_astdiff"].is_object());

    let semantic = decision(&first, "a", "computeTriple");
    let decision_file = directory.path().join("decision.jsonl");
    write_decisions(&decision_file, &[semantic]);
    success(command(&[
        "apply",
        path(&first),
        "--decisions",
        path(&decision_file),
    ]));
    let named_generation = generation(&first);
    assert_ne!(named_generation, initial_generation);
    assert!(fs::read_to_string(generation_file(&first, "restored.js"))
        .unwrap()
        .contains("computeTriple"));
    assert_eq!(fs::read(first.join("input.js")).unwrap(), FIRST.as_bytes());
    if let Some(stdout) = node_stdout(&input) {
        assert_eq!(
            stdout,
            node_stdout(&generation_file(&first, "restored.js")).unwrap()
        );
    }

    let unnamed = directory.path().join("unnamed");
    init(&input, &unnamed);
    let naming_diff = directory.path().join("naming-diff.json");
    success(command(&[
        "diff",
        path(&unnamed),
        path(&first),
        "--json",
        "--output",
        path(&naming_diff),
    ]));
    let naming: Value = serde_json::from_slice(&fs::read(naming_diff).unwrap()).unwrap();
    assert!(!naming["named_changes"].as_array().unwrap().is_empty());
    assert_eq!(naming["program_changes"][0]["diff"], "");

    // The extension is native metadata, and it must survive a same-source
    // export/reimport without mutating the archived source bytes.
    let reimport = directory.path().join("reimport");
    success(command(&[
        "init",
        path(&input),
        "--out",
        path(&reimport),
        "--source-map",
        path(&generation_file(&first, "input.js.map")),
    ]));
    assert_eq!(
        fs::read(reimport.join("input.js")).unwrap(),
        FIRST.as_bytes()
    );
    assert!(
        fs::read_to_string(generation_file(&reimport, "restored.js"))
            .unwrap()
            .contains("computeTriple")
    );

    let mut previous = first;
    let mut generations = Vec::new();
    for (index, source) in [SECOND, THIRD, FOURTH].iter().enumerate() {
        let next_input = directory.path().join(format!("revision-{index}.js"));
        let next = directory.path().join(format!("snapshot-{index}"));
        fs::write(&next_input, source).unwrap();
        success(command(&[
            "update",
            path(&previous),
            path(&next_input),
            "--out",
            path(&next),
        ]));
        assert_eq!(fs::read(next.join("input.js")).unwrap(), source.as_bytes());
        assert!(generation_file(&next, "tasks.jsonl").is_file());
        assert!(generation_file(&next, "input.js.map").is_file());
        if let Some(stdout) = node_stdout(&next_input) {
            assert_eq!(
                stdout,
                node_stdout(&generation_file(&next, "restored.js")).unwrap()
            );
        }
        generations.push(next);
        previous = generations.last().unwrap().to_path_buf();
    }
    let rename_diff = directory.path().join("rename-diff.json");
    success(command(&[
        "diff",
        path(&reimport),
        path(&generations[0]),
        "--json",
        "--output",
        path(&rename_diff),
    ]));
    let rename: Value = serde_json::from_slice(&fs::read(rename_diff).unwrap()).unwrap();
    assert!(rename.get("named_changes").is_some());
    assert!(rename.get("program_changes").is_some());
    assert_eq!(rename["program_changes"][0]["diff"], "");
    let program_diff = directory.path().join("program-diff.json");
    success(command(&[
        "diff",
        path(&generations[0]),
        path(&generations[1]),
        "--json",
        "--output",
        path(&program_diff),
    ]));
    let program: Value = serde_json::from_slice(&fs::read(program_diff).unwrap()).unwrap();
    assert!(program["program_changes"][0]["diff"]
        .as_str()
        .is_some_and(|patch| patch.contains("* 4")));
}

#[test]
fn exact_retry_and_bad_decisions_do_not_mutate_current() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("original.js");
    fs::write(&input, FIRST).unwrap();
    let snapshot = directory.path().join("snapshot");
    init(&input, &snapshot);
    let valid = decision(&snapshot, "a", "computeTriple");
    let n = decision(&snapshot, "n", "capture");
    let t = decision(&snapshot, "t", "capture");
    let file = directory.path().join("decisions.jsonl");
    let baseline = fs::read(snapshot.join("current.json")).unwrap();

    let mut wrong_target = valid.clone();
    wrong_target["symbol_id"] =
        json!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    let mut invalid = valid.clone();
    invalid["name"] = json!("9invalid");
    for rejected in [vec![wrong_target], vec![invalid], vec![n, t]] {
        write_decisions(&file, &rejected);
        failure(command(&[
            "apply",
            path(&snapshot),
            "--decisions",
            path(&file),
        ]));
        assert_eq!(fs::read(snapshot.join("current.json")).unwrap(), baseline);
    }

    write_decisions(&file, std::slice::from_ref(&valid));
    success(command(&[
        "apply",
        path(&snapshot),
        "--decisions",
        path(&file),
    ]));
    let committed = fs::read(snapshot.join("current.json")).unwrap();
    let named_generation = generation(&snapshot);
    success(command(&[
        "apply",
        path(&snapshot),
        "--decisions",
        path(&file),
    ]));
    assert_eq!(fs::read(snapshot.join("current.json")).unwrap(), committed);
    assert_eq!(generation(&snapshot), named_generation);
    let mut stale = valid;
    stale["name"] = json!("differentName");
    write_decisions(&file, &[stale]);
    failure(command(&[
        "apply",
        path(&snapshot),
        "--decisions",
        path(&file),
    ]));
    assert_eq!(fs::read(snapshot.join("current.json")).unwrap(), committed);
    assert_eq!(
        fs::read(snapshot.join("input.js")).unwrap(),
        FIRST.as_bytes()
    );
}

#[test]
fn coherently_tampered_artifacts_and_manifest_are_rejected() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("input.js");
    fs::write(&input, FIRST).unwrap();
    let snapshot = directory.path().join("snapshot");
    init(&input, &snapshot);

    let code_path = generation_file(&snapshot, "restored.js");
    let map_path = generation_file(&snapshot, "input.js.map");
    let original_code = fs::read_to_string(&code_path).unwrap();
    let altered_code = original_code.replace("console.log", "console.error");
    assert_ne!(altered_code, original_code);
    fs::write(&code_path, &altered_code).unwrap();

    let mut map: Value = serde_json::from_slice(&fs::read(&map_path).unwrap()).unwrap();
    map["sourcesContent"][0] = json!(altered_code);
    let map_bytes = serde_json::to_vec_pretty(&map).unwrap();
    fs::write(&map_path, &map_bytes).unwrap();

    let mut pointer = current(&snapshot);
    pointer["files"]["restored.js"] = json!(sha256(altered_code.as_bytes()));
    pointer["files"]["input.js.map"] = json!(sha256(&map_bytes));
    let pointer_bytes = serde_json::to_vec_pretty(&pointer).unwrap();
    fs::write(snapshot.join("current.json"), &pointer_bytes).unwrap();

    let rejected = command(&["diff", path(&snapshot), path(&snapshot), "--json"]);
    failure(rejected.clone());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("saved readable code differs"),
        "unexpected rejection: {}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert_eq!(
        fs::read(snapshot.join("current.json")).unwrap(),
        pointer_bytes
    );
    assert_eq!(
        fs::read(snapshot.join("input.js")).unwrap(),
        FIRST.as_bytes()
    );
}

#[test]
fn ordinary_source_map_name_requires_exact_declaration_mapping() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("input.js");
    fs::write(&input, "const n=2;console.log(n);\n").unwrap();

    // VLQ MAA MA maps the named segment to generated column 6, the n
    // declaration. AAAAA places the same name at column 0 before the binding.
    for (mappings, expected) in [("MAAMA", true), ("AAAAA", false)] {
        let map_path = directory.path().join(format!("{mappings}.map"));
        fs::write(
            &map_path,
            serde_json::to_vec(&json!({
                "version": 3,
                "sources": ["original.js"],
                "names": ["semanticCounter"],
                "mappings": mappings
            }))
            .unwrap(),
        )
        .unwrap();
        let snapshot = directory.path().join(format!("snapshot-{mappings}"));
        success(command(&[
            "init",
            path(&input),
            "--out",
            path(&snapshot),
            "--source-map",
            path(&map_path),
        ]));
        let code = fs::read_to_string(generation_file(&snapshot, "restored.js")).unwrap();
        assert_eq!(
            code.contains("semanticCounter"),
            expected,
            "{mappings}: {code}"
        );
        assert_eq!(
            fs::read(snapshot.join("input.js")).unwrap(),
            fs::read(&input).unwrap()
        );
    }
}

#[test]
fn review_tasks_group_by_enclosing_function_and_keep_shadowed_bindings_distinct() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("input.js");
    fs::write(
        &input,
        "const holder=function(){let a=1;{let b=a+1;}return a};\
         const receiver=function(p){let q=p+1;return q};\
         const nested=function(){let x=1;return function(){let x=2;return x}};\n",
    )
    .unwrap();
    let snapshot = directory.path().join("snapshot");
    init(&input, &snapshot);
    let review = tasks(&snapshot);
    let task_for = |name: &str| {
        review
            .iter()
            .find(|task| {
                task["bindings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|binding| binding["generated_name"] == name)
            })
            .unwrap()["task_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(task_for("a"), task_for("b"));
    assert_eq!(task_for("p"), task_for("q"));
    assert_ne!(task_for("a"), task_for("p"));

    let shadowed = review
        .iter()
        .flat_map(|task| {
            task["bindings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|binding| binding["generated_name"] == "x")
                .map(|binding| {
                    (
                        task["task_id"].as_str().unwrap().to_owned(),
                        binding["persistent_id"].as_str().unwrap().to_owned(),
                        binding["symbol_id"].as_str().unwrap().to_owned(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(shadowed.len(), 2);
    assert_ne!(shadowed[0].0, shadowed[1].0);
    assert_ne!(shadowed[0].1, shadowed[1].1);
    assert_ne!(shadowed[0].2, shadowed[1].2);
}

#[test]
fn coherently_tampered_tasks_and_manifest_are_rejected() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("input.js");
    fs::write(&input, FIRST).unwrap();
    let snapshot = directory.path().join("snapshot");
    init(&input, &snapshot);

    let task_path = generation_file(&snapshot, "tasks.jsonl");
    let mut task_lines = tasks(&snapshot);
    assert!(!task_lines.is_empty());
    task_lines[0]["instruction"] = json!("Altered task instruction");
    write_decisions(&task_path, &task_lines);
    let task_bytes = fs::read(&task_path).unwrap();
    let mut pointer = current(&snapshot);
    pointer["files"]["tasks.jsonl"] = json!(sha256(&task_bytes));
    let pointer_bytes = serde_json::to_vec_pretty(&pointer).unwrap();
    fs::write(snapshot.join("current.json"), &pointer_bytes).unwrap();

    let rejected = command(&["diff", path(&snapshot), path(&snapshot), "--json"]);
    failure(rejected.clone());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("task"),
        "unexpected rejection: {}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert_eq!(
        fs::read(snapshot.join("current.json")).unwrap(),
        pointer_bytes
    );
    assert_eq!(
        fs::read(snapshot.join("input.js")).unwrap(),
        FIRST.as_bytes()
    );
}

#[test]
fn accepted_name_can_be_reopened_and_corrected_without_program_change() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("input.js");
    fs::write(&input, FIRST).unwrap();
    let snapshot = directory.path().join("snapshot");
    init(&input, &snapshot);
    let initial = decision(&snapshot, "a", "computeTriple");
    let decisions = directory.path().join("decisions.jsonl");
    write_decisions(&decisions, &[initial]);
    success(command(&[
        "apply",
        path(&snapshot),
        "--decisions",
        path(&decisions),
    ]));

    let accepted_map = generation_file(&snapshot, "input.js.map");
    let map: Value = serde_json::from_slice(&fs::read(&accepted_map).unwrap()).unwrap();
    let accepted_binding = map["x_astdiff"]["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|binding| binding["generated_name"] == "a")
        .unwrap();
    assert_eq!(accepted_binding["label"]["name"], "computeTriple");
    let binding_id = accepted_binding["persistent_id"].as_str().unwrap();
    let before = directory.path().join("before-correction");
    success(command(&[
        "init",
        path(&input),
        "--out",
        path(&before),
        "--source-map",
        path(&accepted_map),
    ]));
    let before_code = fs::read(generation_file(&snapshot, "restored.js")).unwrap();
    let before_revision = map["x_astdiff"]["revision"].as_u64().unwrap();

    let pointer = fs::read(snapshot.join("current.json")).unwrap();
    let unknown = command(&[
        "review",
        path(&snapshot),
        "--binding",
        "b_ffffffffffffffffffffffff",
    ]);
    failure(unknown);
    assert_eq!(fs::read(snapshot.join("current.json")).unwrap(), pointer);

    success(command(&[
        "review",
        path(&snapshot),
        "--binding",
        binding_id,
    ]));
    let reopened_map: Value =
        serde_json::from_slice(&fs::read(generation_file(&snapshot, "input.js.map")).unwrap())
            .unwrap();
    assert_eq!(
        reopened_map["x_astdiff"]["revision"].as_u64().unwrap(),
        before_revision + 1
    );
    assert_eq!(
        fs::read(generation_file(&snapshot, "restored.js")).unwrap(),
        before_code
    );
    let reopened = tasks(&snapshot)
        .into_iter()
        .flat_map(|task| {
            task["bindings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|binding| binding["persistent_id"] == binding_id)
                .cloned()
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(reopened.len(), 1);
    assert_eq!(reopened[0]["reason"], "requested_correction");
    assert_eq!(reopened[0]["current_name"], "computeTriple");

    let correction = decision(&snapshot, "a", "calculateTriple");
    write_decisions(&decisions, &[correction]);
    success(command(&[
        "apply",
        path(&snapshot),
        "--decisions",
        path(&decisions),
    ]));
    let corrected = fs::read_to_string(generation_file(&snapshot, "restored.js")).unwrap();
    assert!(corrected.contains("calculateTriple"));
    assert!(!corrected.contains("computeTriple"));
    let diff = success(command(&["diff", path(&before), path(&snapshot), "--json"]));
    let summary: Value = serde_json::from_slice(&diff.stdout).unwrap();
    assert!(summary["named_changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|change| change["old"] == "computeTriple" && change["new"] == "calculateTriple"));
    assert_eq!(summary["program_changes"][0]["diff"], "");
    assert_eq!(
        fs::read(snapshot.join("input.js")).unwrap(),
        FIRST.as_bytes()
    );
}

#[test]
fn transfer_queues_role_and_large_literal_changes_but_keeps_unchanged_binding() {
    let literal_a = "a".repeat(140);
    let literal_b = "b".repeat(140);
    let cases = [
        (
            "role",
            "const c=read();console.log(c);\n".to_owned(),
            "const w=read();process.stdout.write(String(w));\n".to_owned(),
            "c",
            "w",
            "readCount",
            Some("changed_role"),
        ),
        (
            "large-literal",
            format!("const s=\"{literal_a}\";console.log(s.length);\n"),
            format!("const t=\"{literal_b}\";console.log(t.length);\n"),
            "s",
            "t",
            "largePayload",
            Some("changed_literal_payload"),
        ),
        (
            "unrelated-addition",
            "const n=2;console.log(n);\n".to_owned(),
            "const p=2;console.log(p);const extra=3;\n".to_owned(),
            "n",
            "p",
            "counter",
            None,
        ),
    ];
    for (case, old_source, new_source, old_name, new_name, label, expected_reason) in cases {
        let directory = tempdir().unwrap();
        let old_input = directory.path().join("old.js");
        let new_input = directory.path().join("new.js");
        fs::write(&old_input, &old_source).unwrap();
        fs::write(&new_input, &new_source).unwrap();
        let old = directory.path().join("old");
        let new = directory.path().join("new");
        init(&old_input, &old);
        let decision_file = directory.path().join("decision.jsonl");
        write_decisions(&decision_file, &[decision(&old, old_name, label)]);
        success(command(&[
            "apply",
            path(&old),
            "--decisions",
            path(&decision_file),
        ]));
        success(command(&[
            "update",
            path(&old),
            path(&new_input),
            "--out",
            path(&new),
        ]));

        let map: Value =
            serde_json::from_slice(&fs::read(generation_file(&new, "input.js.map")).unwrap())
                .unwrap();
        let binding = map["x_astdiff"]["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|binding| binding["generated_name"] == new_name)
            .unwrap_or_else(|| panic!("{case}: missing transferred binding"));
        assert_eq!(binding["label"]["name"], label, "{case}");
        assert_eq!(binding["prior"]["label"]["name"], label, "{case}");
        assert_eq!(binding["review_reason"].as_str(), expected_reason, "{case}");
        assert_eq!(binding["active"], expected_reason.is_none(), "{case}");
        let queued = tasks(&new)
            .iter()
            .flat_map(|task| task["bindings"].as_array().unwrap().clone())
            .any(|candidate| candidate["persistent_id"] == binding["persistent_id"]);
        assert_eq!(queued, expected_reason.is_some(), "{case}");
        let rendered = fs::read_to_string(generation_file(&new, "restored.js")).unwrap();
        assert_eq!(
            rendered.contains(label),
            expected_reason.is_none(),
            "{case}"
        );
        assert_eq!(
            fs::read(new.join("input.js")).unwrap(),
            new_source.as_bytes()
        );
    }
}

#[test]
fn check_predicts_publication_and_generation_guard_prevents_stale_apply() {
    let tmp = tempdir().unwrap();
    let input = tmp.path().join("input.js");
    let snapshot = tmp.path().join("snapshot");
    let decisions = tmp.path().join("decisions.jsonl");
    fs::write(&input, FIRST).unwrap();
    success(command(&["init", path(&input), "--out", path(&snapshot)]));
    let original = current(&snapshot);
    let before = generation(&snapshot);
    write_decisions(&decisions, &[decision(&snapshot, "r", "inputValue")]);
    let checked: Value = serde_json::from_slice(
        &success(command(&[
            "apply",
            path(&snapshot),
            "--decisions",
            path(&decisions),
            "--check",
            "--expected-generation",
            &before,
        ]))
        .stdout,
    )
    .unwrap();
    assert_eq!(current(&snapshot), original);
    assert!(!snapshot
        .join("snapshots")
        .join(checked["generation"].as_str().unwrap())
        .exists());
    success(command(&[
        "apply",
        path(&snapshot),
        "--decisions",
        path(&decisions),
        "--expected-generation",
        &before,
    ]));
    assert_eq!(
        generation(&snapshot),
        checked["generation"].as_str().unwrap()
    );
    // Even an otherwise idempotent reply must not override the caller's CAS.
    let after = current(&snapshot);
    failure(command(&[
        "apply",
        path(&snapshot),
        "--decisions",
        path(&decisions),
        "--expected-generation",
        &before,
    ]));
    assert_eq!(current(&snapshot), after);
}

#[test]
fn disambiguation_avoids_unresolved_globals_and_public_import_tokens() {
    for (source, generated, wanted) in [
        (
            "import{ContentBlockType as r}from'pkg';console.log(r.Text);",
            "r",
            "ContentBlockType",
        ),
        (
            "function f(a){return a+externalValue}console.log(f(1));",
            "a",
            "externalValue",
        ),
    ] {
        let tmp = tempdir().unwrap();
        let input = tmp.path().join("input.js");
        let snapshot = tmp.path().join("snapshot");
        let decisions = tmp.path().join("decisions.jsonl");
        fs::write(&input, source).unwrap();
        success(command(&["init", path(&input), "--out", path(&snapshot)]));
        write_decisions(&decisions, &[decision(&snapshot, generated, wanted)]);
        let before = current(&snapshot);
        failure(command(&[
            "apply",
            path(&snapshot),
            "--decisions",
            path(&decisions),
        ]));
        assert_eq!(current(&snapshot), before);
        let result: Value = serde_json::from_slice(
            &success(command(&[
                "apply",
                path(&snapshot),
                "--decisions",
                path(&decisions),
                "--disambiguate",
            ]))
            .stdout,
        )
        .unwrap();
        assert_eq!(result["name_adjustments"].as_array().unwrap().len(), 1);
        assert!(result["name_adjustments"][0]["rendered_name"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{wanted}_")));
        let code = fs::read_to_string(generation_file(&snapshot, "restored.js")).unwrap();
        assert!(code.contains(if generated == "r" {
            "ContentBlockType as"
        } else {
            "externalValue"
        }));
    }
}
