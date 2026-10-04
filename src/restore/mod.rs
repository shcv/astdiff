//! Persistent hypothetical names and readable revision reconstruction.

mod disambiguate;
mod state;
mod store;
mod tasks;
mod transfer;

use anyhow::{ensure, Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use state::*;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Subcommand, Clone, Debug)]
pub enum RestoreCommand {
    /// Start from a minified distribution, optionally importing a naming map
    Init {
        input: PathBuf,
        #[clap(long)]
        out: PathBuf,
        #[clap(long)]
        source_map: Option<PathBuf>,
    },
    /// Apply source-bound structured naming decisions atomically
    Apply {
        snapshot: PathBuf,
        #[clap(long)]
        decisions: PathBuf,
        /// Add stable suffixes to fresh labels that would introduce shadowing
        #[clap(long)]
        disambiguate: bool,
        /// Validate and report the proposed generation without publishing it
        #[clap(long)]
        check: bool,
        /// Require this current generation under the writer lock
        #[clap(long)]
        expected_generation: Option<String>,
    },
    /// Reopen chosen bindings for correction without discarding their labels
    Review {
        snapshot: PathBuf,
        /// Persistent binding IDs from x_astdiff (repeat for multiple bindings)
        #[clap(long, required = true)]
        binding: Vec<String>,
    },
    /// Transfer names to the next distribution and queue changed roles
    Update {
        previous: PathBuf,
        input: PathBuf,
        #[clap(long)]
        out: PathBuf,
    },
    /// Compare readable code with naming revisions reported separately
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[clap(long)]
        json: bool,
        #[clap(short, long)]
        output: Option<PathBuf>,
    },
}

pub fn run(command: RestoreCommand) -> Result<()> {
    let result = match command {
        RestoreCommand::Init {
            input,
            out,
            source_map,
        } => {
            let source = store::read_text(&input)?;
            let analysis = analyze(&source)?;
            let mut state = State::new(&source, &analysis)?;
            if let Some(path) = source_map {
                import_map(&path, &source, &analysis, &mut state)?;
            }
            store::create(&out, &source, &analysis, state)?
        }
        RestoreCommand::Apply {
            snapshot,
            decisions,
            disambiguate,
            check,
            expected_generation,
        } => {
            let _lock = store::Lock::acquire(&snapshot)?;
            let loaded = store::load(&snapshot)?;
            if let Some(expected) = expected_generation {
                ensure!(expected == loaded.generation, "stale restore generation");
            }
            let mut state = loaded.state.clone();
            let decisions = store::read_jsonl(&decisions)?;
            let applied = tasks::apply(&mut state, &loaded.tasks, decisions)?;
            if applied == 0 {
                json!({"format":FORMAT,"snapshot":snapshot,"generation":loaded.generation,
                    "revision":state.revision,"applied":0,"idempotent":true})
            } else {
                let adjustments = if disambiguate {
                    disambiguate::apply(&mut state, &loaded.analysis, &loaded.state)?
                } else {
                    Vec::new()
                };
                let (mapped, pending) =
                    store::materialize(&loaded.source, &loaded.analysis, &mut state, false)?;
                let mut result = if check {
                    json!({"format":FORMAT,"snapshot":snapshot,"generation":value_hash(&state)?,
                        "revision":state.revision,"check":true,
                        "pending_bindings":pending.iter().map(|t| t.bindings.len()).sum::<usize>()})
                } else {
                    store::publish(&snapshot, &state, &mapped, &pending)?
                };
                result["applied"] = json!(applied);
                result["name_adjustments"] = json!(adjustments);
                result
            }
        }
        RestoreCommand::Review { snapshot, binding } => {
            let _lock = store::Lock::acquire(&snapshot)?;
            let loaded = store::load(&snapshot)?;
            let mut state = loaded.state;
            for id in binding {
                let entry = state
                    .bindings
                    .iter_mut()
                    .find(|b| b.persistent_id == id)
                    .with_context(|| format!("unknown persistent binding {id}"))?;
                ensure!(
                    entry.render_block.is_none(),
                    "binding has an unresolved render restriction"
                );
                entry.review_reason = Some("requested_correction".into());
            }
            state.revision += 1;
            let (mapped, pending) =
                store::materialize(&loaded.source, &loaded.analysis, &mut state, false)?;
            store::publish(&snapshot, &state, &mapped, &pending)?
        }
        RestoreCommand::Update {
            previous,
            input,
            out,
        } => {
            let previous = store::load(&previous)?;
            let source = store::read_text(&input)?;
            let analysis = analyze(&source)?;
            let (state, lineage) = transfer::update(&previous, &source, &analysis)?;
            let result = store::create(&out, &source, &analysis, state)?;
            crate::atomic_file::write(
                &out.join("lineage.json"),
                &[&serde_json::to_vec_pretty(&lineage)?],
            )?;
            result
        }
        RestoreCommand::Diff {
            old,
            new,
            json,
            output,
        } => {
            let old = store::load(&old)?;
            let new = store::load(&new)?;
            let result = diff(&old, &new)?;
            let text = if json {
                serde_json::to_string_pretty(&result)? + "\n"
            } else {
                format!(
                    "{}\nNaming revisions: {} (use --json for details)\n",
                    result["program_changes"][0]["diff"].as_str().unwrap_or(""),
                    result["named_changes"].as_array().unwrap().len()
                )
            };
            if let Some(output) = output {
                // Diff output must not replace any revision state or its input.
                let absolute = absolute_output(&output)?;
                ensure!(
                    !absolute.starts_with(fs::canonicalize(&old.path)?)
                        && !absolute.starts_with(fs::canonicalize(&new.path)?),
                    "diff output must be outside input snapshots"
                );
                crate::atomic_file::write(&output, &[text.as_bytes()])?;
            } else {
                print!("{text}");
            }
            return Ok(());
        }
    };
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn absolute_output(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return Ok(fs::canonicalize(path)?);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(fs::canonicalize(parent)?.join(path.file_name().context("output needs a filename")?))
}

fn import_map(
    path: &Path,
    source: &str,
    analysis: &crate::analysis::Analysis,
    state: &mut State,
) -> Result<()> {
    let bytes = store::read_text(path)?;
    let raw: Value = serde_json::from_str(&bytes)?;
    let map = crate::sourcemap::SourceMap::parse(
        bytes.as_bytes(),
        crate::sourcemap::SourceMapLimits {
            allow_sources_content: true,
            ..Default::default()
        },
    )?;
    if let Some(metadata) = raw.get("x_astdiff") {
        let imported: State = serde_json::from_value(metadata.clone())?;
        imported.validate(source, analysis)?;
        *state = imported;
        return Ok(());
    }
    let offsets = analysis
        .symbols
        .iter()
        .map(|s| analysis.nodes[s.declaration_node as usize].start_byte)
        .collect::<Vec<_>>();
    let positions = crate::sourcemap::positions_for_byte_offsets(source, &offsets)?;
    let evidence = hash(&bytes);
    for (binding, position) in state.bindings.iter_mut().zip(positions) {
        let mappings = map.lookup_exact_all(position);
        if mappings.len() != 1 {
            continue;
        }
        if let Some(name) = mappings[0].name.clone() {
            binding.label = Some(Label {
                name,
                origin: "source_map_hint".into(),
                actor: "explicitly imported map".into(),
                evidence: vec![evidence.clone()],
                decision_id: evidence.clone(),
                disambiguated_from: None,
            });
            binding.active = true;
            binding.review_reason = Some("imported_map_name".into());
        }
    }
    Ok(())
}

fn patch(old: &str, new: &str) -> String {
    similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header("old/restored.js", "new/restored.js")
        .to_string()
}

fn changed_bytes(old: &str, new: &str) -> usize {
    similar::TextDiff::from_chars(old, new)
        .iter_all_changes()
        .filter(|change| change.tag() != similar::ChangeTag::Equal)
        .map(|change| change.value().len())
        .sum()
}

fn diff(old: &store::Snapshot, new: &store::Snapshot) -> Result<Value> {
    let by_id = new
        .state
        .bindings
        .iter()
        .map(|b| (b.persistent_id.as_str(), b))
        .collect::<BTreeMap<_, _>>();
    let mut aligned = store::names(&old.state);
    let new_names = store::names(&new.state);
    let mut changes = Vec::new();
    for binding in &old.state.bindings {
        if let Some(next) = by_id.get(binding.persistent_id.as_str()) {
            let old_name = binding
                .label
                .as_ref()
                .filter(|_| binding.active)
                .map(|l| l.name.as_str());
            let new_name = next
                .label
                .as_ref()
                .filter(|_| next.active)
                .map(|l| l.name.as_str());
            if old_name != new_name {
                changes.push(
                    json!({"persistent_id":binding.persistent_id,"old":old_name,"new":new_name,
                    "basis":"restoration_hypothesis_revision","historical_identity_proven":false}),
                );
            }
            if binding.render_block.is_none() && next.render_block.is_none() {
                if let Some(name) = new_names.get(&next.symbol_id) {
                    aligned.insert(binding.symbol_id.clone(), name.clone());
                }
            }
        }
    }
    let aligned_result = (|| -> Result<String> {
        let rendered = crate::render::render_semantic_names(
            &store::document(&old.analysis, &aligned)?,
            &old.analysis,
            &old.source,
            crate::render::RenderFormat::Pretty,
        )?;
        crate::restore_validation::validate_reconstruction(
            &old.source,
            &rendered,
            &old.analysis,
            &analyze(&rendered)?,
        )?;
        Ok(rendered)
    })();
    let (old_view, alignment_note) = match aligned_result {
        Ok(code) => (code, None),
        Err(error) => (
            old.code.clone(),
            Some(format!(
                "Shared naming alignment was unsafe; original old view retained: {error}"
            )),
        ),
    };
    Ok(
        json!({"format":format!("{FORMAT}.diff"),"old_source_sha256":old.state.source_sha256,
        "new_source_sha256":new.state.source_sha256,
        "named_changes":changes,"program_changes":[{"file":"restored.js","diff":patch(&old_view,&new.code)}],
        "naming_alignment_note":alignment_note,
        "metrics":{"raw_changed_bytes":changed_bytes(&old.source,&new.source),
            "readable_changed_bytes":changed_bytes(&old_view,&new.code),
            "unaligned_readable_changed_bytes":changed_bytes(&old.code,&new.code)},
        "interpretation":"Readable program diff uses common current display labels where binding validation allows it. Naming changes are separate hypotheses; no historical identity is asserted."}),
    )
}
