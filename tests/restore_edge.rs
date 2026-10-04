//! Narrow black-box regressions for restore binding and imported-name safety.

use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use tempfile::tempdir;

fn run(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_astdiff"))
        .arg("restore")
        .args(arguments)
        .output()
        .unwrap()
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn current_map(snapshot: &Path) -> Value {
    let current: Value =
        serde_json::from_slice(&fs::read(snapshot.join("current.json")).unwrap()).unwrap();
    serde_json::from_slice(
        &fs::read(
            snapshot
                .join("snapshots")
                .join(current["generation"].as_str().unwrap())
                .join("input.js.map"),
        )
        .unwrap(),
    )
    .unwrap()
}

#[test]
fn repeated_same_scope_spelling_remains_reviewable_as_a_group() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("input.js");
    let snapshot = directory.path().join("snapshot");
    fs::write(
        &input,
        "function f(){for(let x=0;;)break;for(let x=0;;)break}",
    )
    .unwrap();
    let result = run(&["init", path(&input), "--out", path(&snapshot)]);
    assert!(
        result.status.success(),
        "restore init failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let map = current_map(&snapshot);
    let x = map["x_astdiff"]["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|binding| binding["generated_name"] == "x")
        .collect::<Vec<_>>();
    assert_eq!(x.len(), 2);
    assert!(
        x.iter().all(|binding| binding["render_block"].is_null()),
        "same-spelling group was withheld before review: {x:?}"
    );
    let current: Value =
        serde_json::from_slice(&fs::read(snapshot.join("current.json")).unwrap()).unwrap();
    let tasks = fs::read_to_string(
        snapshot
            .join("snapshots")
            .join(current["generation"].as_str().unwrap())
            .join("tasks.jsonl"),
    )
    .unwrap();
    let reviewable = tasks
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .flat_map(|task| task["bindings"].as_array().unwrap().clone())
        .filter(|binding| binding["generated_name"] == "x")
        .count();
    assert_eq!(reviewable, 2);
}

#[test]
fn ordinary_map_reserved_name_never_publishes_invalid_javascript() {
    let directory = tempdir().unwrap();
    let input = directory.path().join("input.js");
    let map = directory.path().join("input.map");
    let snapshot = directory.path().join("snapshot");
    fs::write(&input, "const n=2;console.log(n);\n").unwrap();
    fs::write(
        &map,
        serde_json::to_vec(&json!({
            "version": 3,
            "sources": ["original.js"],
            "names": ["for"],
            "mappings": "MAAMA"
        }))
        .unwrap(),
    )
    .unwrap();
    let result = run(&[
        "init",
        path(&input),
        "--out",
        path(&snapshot),
        "--source-map",
        path(&map),
    ]);
    if result.status.success() {
        let current: Value =
            serde_json::from_slice(&fs::read(snapshot.join("current.json")).unwrap()).unwrap();
        let code = fs::read_to_string(
            snapshot
                .join("snapshots")
                .join(current["generation"].as_str().unwrap())
                .join("restored.js"),
        )
        .unwrap();
        assert!(
            !code.contains("const for") && !code.contains("console.log(for)"),
            "restore published a reserved word as a lexical identifier: {code}"
        );
    }
}
