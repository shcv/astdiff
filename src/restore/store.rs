use super::{state::*, tasks};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use crate::{
    analysis::Analysis,
    naming::{NameProvenance, SemanticNameDocument},
    render::{render_semantic_names_with_map, MappedRender, RenderFormat},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Current {
    pub format: String,
    pub source_sha256: String,
    pub generation: String,
    pub files: BTreeMap<String, String>,
}

pub struct Snapshot {
    pub path: PathBuf,
    pub source: String,
    pub analysis: Analysis,
    pub state: State,
    pub tasks: Vec<Task>,
    pub code: String,
    pub generation: String,
}

pub fn read_text(path: &Path) -> Result<String> {
    ensure!(
        fs::metadata(path)?.len() <= 128 * 1024 * 1024,
        "restore artifact exceeds 128 MiB"
    );
    fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
}

pub fn read_jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    read_text(path)?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(i, line)| {
            serde_json::from_str(line)
                .with_context(|| format!("invalid JSONL record {} in {}", i + 1, path.display()))
        })
        .collect()
}

fn pretty(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn jsonl(values: &[impl Serialize]) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    for value in values {
        serde_json::to_writer(&mut result, value)?;
        result.push(b'\n');
    }
    Ok(result)
}

pub fn load(path: &Path) -> Result<Snapshot> {
    let current: Current = serde_json::from_str(&read_text(&path.join("current.json"))?)?;
    ensure!(
        current.format == FORMAT
            && current.generation.len() == 64
            && current.generation.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid restore snapshot pointer"
    );
    ensure!(
        current.files.keys().map(String::as_str).collect::<Vec<_>>()
            == vec!["input.js.map", "restored.js", "tasks.jsonl"],
        "snapshot file inventory differs"
    );
    let folder = path.join("snapshots").join(&current.generation);
    for (name, expected) in &current.files {
        ensure!(
            hash(fs::read(folder.join(name))?) == *expected,
            "snapshot artifact changed: {name}"
        );
    }
    let source = read_text(&path.join("input.js"))?;
    ensure!(
        hash(&source) == current.source_sha256,
        "immutable input.js changed"
    );
    let analysis = analyze(&source)?;
    let map: Value = serde_json::from_str(&read_text(&folder.join("input.js.map"))?)?;
    let state: State = serde_json::from_value(
        map.get("x_astdiff")
            .context("map lacks restore metadata")?
            .clone(),
    )?;
    state.validate(&source, &analysis)?;
    ensure!(
        value_hash(&state)? == current.generation,
        "snapshot generation differs from naming state"
    );
    let tasks: Vec<Task> = read_jsonl(&folder.join("tasks.jsonl"))?;
    ensure!(
        value_hash(&tasks)? == value_hash(&tasks::build(&source, &analysis, &state)?)?,
        "saved naming tasks differ from source-bound evidence"
    );
    let code = read_text(&folder.join("restored.js"))?;
    ensure!(
        map["sourcesContent"][0].as_str() == Some(&code),
        "map source content differs from reconstructed artifact"
    );
    // File digests are integrity checks, not authentication. Independently
    // reconstruct the view from bound naming state before trusting a saved
    // program or coordinates, including coherently edited local manifests.
    let expected = render(&source, &analysis, &names(&state))?;
    ensure!(
        expected.code == code,
        "saved readable code differs from its naming state"
    );
    let mut expected_map = expected.source_map;
    expected_map["x_astdiff"] = serde_json::to_value(&state)?;
    ensure!(
        expected_map == map,
        "saved source map differs from its naming state"
    );
    Ok(Snapshot {
        path: path.to_owned(),
        source,
        analysis,
        state,
        tasks,
        code,
        generation: current.generation,
    })
}

pub fn document(
    analysis: &Analysis,
    names: &BTreeMap<String, String>,
) -> Result<SemanticNameDocument> {
    for name in names.values() {
        ensure!(
            !matches!(
                name.as_str(),
                "await"
                    | "break"
                    | "case"
                    | "catch"
                    | "class"
                    | "const"
                    | "continue"
                    | "debugger"
                    | "default"
                    | "delete"
                    | "do"
                    | "else"
                    | "enum"
                    | "export"
                    | "extends"
                    | "false"
                    | "finally"
                    | "for"
                    | "function"
                    | "if"
                    | "implements"
                    | "import"
                    | "in"
                    | "instanceof"
                    | "interface"
                    | "let"
                    | "new"
                    | "null"
                    | "package"
                    | "private"
                    | "protected"
                    | "public"
                    | "return"
                    | "static"
                    | "super"
                    | "switch"
                    | "this"
                    | "throw"
                    | "true"
                    | "try"
                    | "typeof"
                    | "var"
                    | "void"
                    | "while"
                    | "with"
                    | "yield"
                    | "eval"
                    | "arguments"
            ),
            "reserved or context-sensitive binding name: {name}"
        );
    }
    let mut document = SemanticNameDocument::from_analysis(analysis, false)?;
    document.suggest_and_approve_batch(
        analysis,
        names.clone(),
        NameProvenance {
            origin: "restore_hypothetical_display".into(),
            actor: Some("astdiff.restore.v1".into()),
            evidence_digest: Some(value_hash(names)?),
        },
    )?;
    Ok(document)
}

fn render(
    source: &str,
    analysis: &Analysis,
    names: &BTreeMap<String, String>,
) -> Result<MappedRender> {
    let mapped = render_semantic_names_with_map(
        &document(analysis, names)?,
        analysis,
        source,
        RenderFormat::Pretty,
        "../../input.js",
        "restored.js",
    )?;
    let output_analysis = analyze(&mapped.code)?;
    crate::restore_validation::validate_reconstruction(
        source,
        &mapped.code,
        analysis,
        &output_analysis,
    )?;
    Ok(mapped)
}

pub fn names(state: &State) -> BTreeMap<String, String> {
    let mut placeholders = BTreeMap::new();
    state
        .bindings
        .iter()
        .filter(|b| b.render_block.is_none())
        .map(|b| {
            let name = if b.active && b.label.is_some() {
                b.display_name()
            } else {
                placeholders
                    .entry((b.scope, b.generated_name.clone()))
                    .or_insert_with(|| b.display_name())
                    .clone()
            };
            (b.symbol_id.clone(), name)
        })
        .collect()
}

/// Start with the unchanged program and independently accept safe groups. This
/// is only used when importing/transferring existing names; explicit new
/// decisions fail atomically if any requested rename is invalid.
fn safe_subset(
    source: &str,
    analysis: &Analysis,
    wanted: &[Vec<(String, String)>],
    accepted: &mut BTreeMap<String, String>,
) -> Result<()> {
    if wanted.is_empty() {
        return Ok(());
    }
    let mut trial = accepted.clone();
    trial.extend(wanted.iter().flatten().cloned());
    if render(source, analysis, &trial).is_ok() {
        *accepted = trial;
        return Ok(());
    }
    if wanted.len() == 1 {
        return Ok(());
    }
    let middle = wanted.len() / 2;
    safe_subset(source, analysis, &wanted[..middle], accepted)?;
    safe_subset(source, analysis, &wanted[middle..], accepted)
}

pub fn materialize(
    source: &str,
    analysis: &Analysis,
    state: &mut State,
    filter: bool,
) -> Result<(MappedRender, Vec<Task>)> {
    state.validate(source, analysis)?;
    let unsafe_ids = crate::restore_validation::unsafe_rename_symbols(analysis);
    for binding in &mut state.bindings {
        if unsafe_ids.contains(&binding.symbol_id) {
            binding.render_block = Some("observable_key_or_unresolved_dynamic_binding".into());
        }
    }
    let requested = names(state);
    let mut mapped=match render(source,analysis,&requested) {
        Ok(mapped)=>mapped,
        Err(error) if !filter=>return Err(error.context("naming batch would change program bindings or observable syntax; no revision was published")),
        Err(_)=>{
            let mut accepted=BTreeMap::new();
            let mut groups = BTreeMap::<(u32,String),Vec<(String,String)>>::new();
            for binding in &state.bindings {
                if let Some(name) = requested.get(&binding.symbol_id) {
                    groups.entry((binding.scope,binding.generated_name.clone())).or_default()
                        .push((binding.symbol_id.clone(),name.clone()));
                }
            }
            safe_subset(source,analysis,&groups.into_values().collect::<Vec<_>>(),&mut accepted)?;
            // A rejected inherited/imported label remains reviewable under a
            // neutral placeholder; it must not permanently remove the binding.
            for binding in &mut state.bindings {
                if binding.render_block.is_none() && !accepted.contains_key(&binding.symbol_id) {
                    binding.active=false;
                    binding.review_reason=Some("unsafe_inherited_name".into());
                }
            }
            let fallback=names(state);
            if render(source,analysis,&fallback).is_ok() { accepted=fallback; }
            for binding in &mut state.bindings {
                if binding.render_block.is_none() && !accepted.contains_key(&binding.symbol_id) {
                    binding.render_block=Some("binding_validation_rejected".into());
                }
            }
            render(source,analysis,&accepted)?
        }
    };
    mapped.source_map["x_astdiff"] = serde_json::to_value(&state)?;
    let tasks = tasks::build(source, analysis, state)?;
    Ok((mapped, tasks))
}

pub fn publish(path: &Path, state: &State, mapped: &MappedRender, tasks: &[Task]) -> Result<Value> {
    let generation = value_hash(state)?;
    let versions = path.join("snapshots");
    fs::create_dir_all(&versions)?;
    let directory = versions.join(&generation);
    let contents = BTreeMap::from([
        ("input.js.map".to_owned(), pretty(&mapped.source_map)?),
        ("restored.js".to_owned(), mapped.code.as_bytes().to_vec()),
        ("tasks.jsonl".to_owned(), jsonl(tasks)?),
    ]);
    let files = contents
        .iter()
        .map(|(name, bytes)| (name.clone(), hash(bytes)))
        .collect();
    if !directory.exists() {
        let temporary = tempfile::Builder::new()
            .prefix(".restore-")
            .tempdir_in(&versions)?;
        for (name, bytes) in &contents {
            crate::atomic_file::write(&temporary.path().join(name), &[bytes])?;
        }
        fs::rename(temporary.path(), &directory)?;
    } else {
        for (name, bytes) in &contents {
            ensure!(
                fs::read(directory.join(name))? == *bytes,
                "existing revision has different content"
            );
        }
    }
    let current = Current {
        format: FORMAT.into(),
        source_sha256: state.source_sha256.clone(),
        generation: generation.clone(),
        files,
    };
    crate::atomic_file::write(&path.join("current.json"), &[&pretty(&current)?])?;
    Ok(
        json!({"format":FORMAT,"snapshot":path,"generation":generation,"revision":state.revision,
        "bindings":state.bindings.len(),"named":state.bindings.iter().filter(|b|b.active&&b.label.is_some()).count(),
        "render_withheld":state.bindings.iter().filter(|b|b.render_block.is_some()).count(),
        "pending_tasks":tasks.len(),"pending_bindings":tasks.iter().map(|t|t.bindings.len()).sum::<usize>(),
        "restored":directory.join("restored.js"),"source_map":directory.join("input.js.map"),"tasks":directory.join("tasks.jsonl")}),
    )
}

pub fn create(path: &Path, source: &str, analysis: &Analysis, mut state: State) -> Result<Value> {
    ensure!(
        !path.exists(),
        "restore output already exists; use a new directory"
    );
    let (mapped, tasks) = materialize(source, analysis, &mut state, true)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".restore-init-")
        .tempdir_in(parent)?;
    crate::atomic_file::write(&temporary.path().join("input.js"), &[source.as_bytes()])?;
    publish(temporary.path(), &state, &mapped, &tasks)?;
    ensure!(!path.exists(), "restore output appeared concurrently");
    fs::rename(temporary.path(), path)?;
    // Existing immutable generation compares equal; only pointer is republished.
    publish(path, &state, &mapped, &tasks)
}

pub struct Lock {
    path: PathBuf,
}
impl Lock {
    pub fn acquire(snapshot: &Path) -> Result<Self> {
        let path = snapshot.join(".restore.lock");
        fs::OpenOptions::new().write(true).create_new(true).open(&path)
            .context("another restore writer holds .restore.lock (after a crashed process, inspect before removing the stale lock)")?;
        Ok(Self { path })
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
