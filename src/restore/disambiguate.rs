//! Opt-in, deterministic normalization of fresh labels that shadow another
//! displayed binding. Rendering and binding validation remain the final gate.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{ensure, Result};
use serde_json::{json, Value};

use super::state::State;
use crate::analysis::{Analysis, AnalysisResolution};

struct Group {
    scope: u32,
    members: Vec<usize>,
    name: Option<String>,
    fresh: bool,
    depth: u32,
    first_declaration: u64,
    representative: String,
}

fn is_ancestor(analysis: &Analysis, ancestor: u32, mut child: u32) -> bool {
    loop {
        if ancestor == child {
            return true;
        }
        let Some(parent) = analysis.scopes[child as usize].parent else {
            return false;
        };
        child = parent;
    }
}

fn related(analysis: &Analysis, left: u32, right: u32) -> bool {
    is_ancestor(analysis, left, right) || is_ancestor(analysis, right, left)
}

fn choose_victim(left: &Group, right: &Group) -> Option<bool> {
    match (left.fresh, right.fresh) {
        (false, false) => None,
        (true, false) => Some(true),
        (false, true) => Some(false),
        (true, true) => Some(
            (
                left.depth,
                left.first_declaration,
                left.representative.as_str(),
            ) >= (
                right.depth,
                right.first_declaration,
                right.representative.as_str(),
            ),
        ),
    }
}

fn bounded_base(name: &str, suffix_len: usize) -> &str {
    let limit = 128usize.saturating_sub(suffix_len);
    let mut end = name.len().min(limit);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

fn fresh_name(base: &str, representative: &str, used: &HashSet<String>) -> Result<String> {
    let tail = &representative[representative.len() - 6..];
    for attempt in 0..=100_000 {
        let suffix = if attempt == 0 {
            format!("_{tail}")
        } else {
            format!("_{tail}_{attempt}")
        };
        let candidate = format!("{}{}", bounded_base(base, suffix.len()), suffix);
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }
    anyhow::bail!("could not create a unique bounded disambiguated name")
}

/// Suffix only fresh labels that collide across the same or ancestor scopes.
/// Original same-scope spelling groups move together. An existing accepted
/// label is never changed; unresolved conflicts remain for render validation.
pub fn apply(state: &mut State, analysis: &Analysis, previous: &State) -> Result<Vec<Value>> {
    ensure!(
        state.bindings.len() == analysis.symbols.len()
            && previous.bindings.len() == state.bindings.len(),
        "disambiguation binding coverage differs"
    );
    let prior = previous
        .bindings
        .iter()
        .map(|binding| (binding.symbol_id.as_str(), binding))
        .collect::<HashMap<_, _>>();
    let mut staged = state.clone();
    let rendered_names = super::store::names(&staged);
    let actual_names = staged
        .bindings
        .iter()
        .map(|binding| {
            rendered_names
                .get(&binding.symbol_id)
                .cloned()
                .unwrap_or_else(|| binding.generated_name.clone())
        })
        .collect::<Vec<_>>();
    let mut by_group = BTreeMap::<(u32, String), Vec<usize>>::new();
    for (index, binding) in staged.bindings.iter().enumerate() {
        ensure!(
            binding.symbol_id == analysis.symbols[index].id.to_hex(),
            "disambiguation binding order differs"
        );
        by_group
            .entry((binding.scope, binding.generated_name.clone()))
            .or_default()
            .push(index);
    }
    let mut groups = Vec::with_capacity(by_group.len());
    for ((scope, _), members) in by_group {
        let first = &staged.bindings[members[0]];
        let name = actual_names[members[0]].clone();
        let homogeneous = members.iter().all(|index| actual_names[*index] == name);
        let renderable = members
            .iter()
            .all(|index| staged.bindings[*index].render_block.is_none());
        let fresh = renderable
            && homogeneous
            && members.iter().all(|index| {
                let binding = &staged.bindings[*index];
                let Some(label) = binding.label.as_ref().filter(|_| binding.active) else {
                    return false;
                };
                prior.get(binding.symbol_id.as_str()).is_some_and(|old| {
                    old.persistent_id == binding.persistent_id
                        && old.label.as_ref().map(|old| &old.decision_id)
                            != Some(&label.decision_id)
                        // Reconfirming an accepted label changes its evidence
                        // and decision hash, but must not make it a new name.
                        && !(old.active
                            && old.label.as_ref().is_some_and(|old| old.name == label.name))
                })
            });
        let representative = members
            .iter()
            .map(|index| staged.bindings[*index].persistent_id.as_str())
            .min()
            .unwrap()
            .to_string();
        groups.push(Group {
            scope,
            members,
            name: homogeneous.then_some(name),
            fresh,
            depth: analysis.scopes[scope as usize].depth,
            first_declaration: first.declaration[0],
            representative,
        });
    }

    // An unresolved global must stay unresolved. The current analysis also
    // conservatively includes some public import/export tokens here. Avoid
    // those spellings rather than weakening the renderer's def-use check.
    let unresolved = analysis
        .def_uses
        .iter()
        .filter(|edge| edge.resolution != AnalysisResolution::Resolved)
        .map(|edge| {
            let reference = &analysis.references[edge.reference as usize];
            (
                reference.scope,
                analysis.strings[reference.name as usize].clone(),
            )
        })
        .collect::<Vec<_>>();
    let mut used = actual_names.into_iter().collect::<HashSet<_>>();
    used.extend(unresolved.iter().map(|(_, name)| name.clone()));
    let mut adjustments = Vec::new();
    loop {
        let mut victim = None;
        for left in 0..groups.len() {
            let Some(left_name) = groups[left].name.as_deref() else {
                continue;
            };
            if groups[left].fresh
                && unresolved.iter().any(|(scope, name)| {
                    name == left_name && is_ancestor(analysis, groups[left].scope, *scope)
                })
            {
                victim = Some(left);
                break;
            }
            for right in left + 1..groups.len() {
                if groups[right].name.as_deref() != Some(left_name)
                    || !related(analysis, groups[left].scope, groups[right].scope)
                {
                    continue;
                }
                if let Some(choose_left) = choose_victim(&groups[left], &groups[right]) {
                    victim = Some(if choose_left { left } else { right });
                    break;
                }
            }
            if victim.is_some() {
                break;
            }
        }
        let Some(index) = victim else {
            break;
        };
        let group = &mut groups[index];
        let requested = group.name.as_ref().expect("conflicting group has name");
        let rendered = fresh_name(requested, &group.representative, &used)?;
        used.insert(rendered.clone());
        for member in &group.members {
            let binding = &mut staged.bindings[*member];
            let label = binding
                .label
                .as_mut()
                .expect("fresh group has active labels");
            adjustments.push(json!({
                "persistent_id": binding.persistent_id,
                "requested_name": requested,
                "rendered_name": rendered,
                "reason": "scope_disambiguation"
            }));
            label.disambiguated_from = Some(requested.clone());
            label.name = rendered.clone();
        }
        group.name = Some(rendered);
        group.fresh = false;
    }
    *state = staged;
    Ok(adjustments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::restore::state::{analyze, Label};

    fn set_label(state: &mut State, index: usize, name: &str, decision_id: &str) {
        state.bindings[index].label = Some(Label {
            name: name.into(),
            origin: "ai_inferred".into(),
            actor: "test".into(),
            evidence: vec![],
            decision_id: decision_id.into(),
            disambiguated_from: None,
        });
        state.bindings[index].active = true;
    }

    #[test]
    fn fresh_inner_label_is_suffixed_and_accepted_outer_label_is_preserved() {
        let source = "function f(){let token=1;function g(){let t=2;return token+t}}";
        let analysis = analyze(source).unwrap();
        let mut previous = State::new(source, &analysis).unwrap();
        let outer = previous
            .bindings
            .iter()
            .position(|binding| binding.generated_name == "token")
            .unwrap();
        let inner = previous
            .bindings
            .iter()
            .position(|binding| binding.generated_name == "t")
            .unwrap();
        set_label(&mut previous, outer, "token", "accepted");
        let mut current = previous.clone();
        set_label(&mut current, inner, "token", "fresh");
        let adjustments = apply(&mut current, &analysis, &previous).unwrap();
        assert_eq!(adjustments.len(), 1);
        assert_eq!(
            current.bindings[outer].label.as_ref().unwrap().name,
            "token"
        );
        let inner_label = current.bindings[inner].label.as_ref().unwrap();
        assert!(inner_label.name.starts_with("token_"));
        assert_eq!(inner_label.disambiguated_from.as_deref(), Some("token"));
        assert_eq!(
            adjustments[0]["persistent_id"],
            current.bindings[inner].persistent_id
        );
        assert_eq!(adjustments[0]["requested_name"], "token");
        assert_eq!(adjustments[0]["rendered_name"], inner_label.name);
    }

    #[test]
    fn sibling_scopes_may_share_a_label() {
        let source = "function a(){let x=1;return x}function b(){let y=2;return y}";
        let analysis = analyze(source).unwrap();
        let previous = State::new(source, &analysis).unwrap();
        let mut current = previous.clone();
        for (index, binding) in previous.bindings.iter().enumerate() {
            if binding.generated_name == "x" || binding.generated_name == "y" {
                set_label(&mut current, index, "value", &format!("fresh-{index}"));
            }
        }
        assert!(apply(&mut current, &analysis, &previous)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn reconfirmed_inner_incumbent_outweighs_fresh_outer_name() {
        let source = "function f(){let x=1;function g(){let y=2;return x+y}}";
        let analysis = analyze(source).unwrap();
        let mut previous = State::new(source, &analysis).unwrap();
        let outer = previous
            .bindings
            .iter()
            .position(|b| b.generated_name == "x")
            .unwrap();
        let inner = previous
            .bindings
            .iter()
            .position(|b| b.generated_name == "y")
            .unwrap();
        set_label(&mut previous, inner, "value", "accepted");
        let mut current = previous.clone();
        set_label(&mut current, inner, "value", "reconfirmed");
        set_label(&mut current, outer, "value", "new-proposal");
        let adjustments = apply(&mut current, &analysis, &previous).unwrap();
        assert_eq!(adjustments.len(), 1);
        assert_eq!(
            current.bindings[inner].label.as_ref().unwrap().name,
            "value"
        );
        assert!(current.bindings[outer]
            .label
            .as_ref()
            .unwrap()
            .name
            .starts_with("value_"));
    }

    #[test]
    fn same_original_spelling_group_receives_one_suffix() {
        let source = "function f(){let y=1;for(let x=0;;)break;for(let x=0;;)break;return y}";
        let analysis = analyze(source).unwrap();
        let mut previous = State::new(source, &analysis).unwrap();
        let y = previous
            .bindings
            .iter()
            .position(|binding| binding.generated_name == "y")
            .unwrap();
        set_label(&mut previous, y, "value", "accepted");
        let mut current = previous.clone();
        let x_rows = previous
            .bindings
            .iter()
            .enumerate()
            .filter_map(|(index, binding)| (binding.generated_name == "x").then_some(index))
            .collect::<Vec<_>>();
        assert_eq!(x_rows.len(), 2);
        for index in &x_rows {
            set_label(&mut current, *index, "value", &format!("fresh-{index}"));
        }
        let adjustments = apply(&mut current, &analysis, &previous).unwrap();
        assert_eq!(adjustments.len(), 2);
        assert_eq!(current.bindings[y].label.as_ref().unwrap().name, "value");
        let first = current.bindings[x_rows[0]]
            .label
            .as_ref()
            .unwrap()
            .name
            .as_str();
        let second = current.bindings[x_rows[1]]
            .label
            .as_ref()
            .unwrap()
            .name
            .as_str();
        assert_eq!(first, second);
        assert!(first.starts_with("value_"));
    }

    #[test]
    fn two_unchanged_conflicting_labels_are_left_for_validation() {
        let source = "function f(){let x=1;function g(){let y=2;return x+y}}";
        let analysis = analyze(source).unwrap();
        let mut previous = State::new(source, &analysis).unwrap();
        for (index, binding) in previous.bindings.clone().iter().enumerate() {
            if binding.generated_name == "x" || binding.generated_name == "y" {
                set_label(&mut previous, index, "value", &format!("old-{index}"));
            }
        }
        let mut current = previous.clone();
        assert!(apply(&mut current, &analysis, &previous)
            .unwrap()
            .is_empty());
        assert_eq!(
            current
                .bindings
                .iter()
                .map(|b| b.display_name())
                .collect::<Vec<_>>(),
            previous
                .bindings
                .iter()
                .map(|b| b.display_name())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn blocked_generated_name_is_an_unchanged_incumbent() {
        let source = "function f(){let token=1;function g(){let t=2;return token+t}}";
        let analysis = analyze(source).unwrap();
        let mut previous = State::new(source, &analysis).unwrap();
        let outer = previous
            .bindings
            .iter()
            .position(|binding| binding.generated_name == "token")
            .unwrap();
        let inner = previous
            .bindings
            .iter()
            .position(|binding| binding.generated_name == "t")
            .unwrap();
        previous.bindings[outer].render_block = Some("observable_key".into());
        let mut current = previous.clone();
        set_label(&mut current, inner, "token", "fresh");
        let adjustments = apply(&mut current, &analysis, &previous).unwrap();
        assert_eq!(adjustments.len(), 1);
        assert!(current.bindings[inner]
            .label
            .as_ref()
            .unwrap()
            .name
            .starts_with("token_"));
        assert_eq!(
            current.bindings[outer].render_block.as_deref(),
            Some("observable_key")
        );
    }

    #[test]
    fn shared_inactive_placeholder_is_an_incumbent() {
        let source =
            "function f(){for(let x=0;;)break;for(let x=0;;)break;function g(){let y=1;return y}}";
        let analysis = analyze(source).unwrap();
        let previous = State::new(source, &analysis).unwrap();
        let x = previous
            .bindings
            .iter()
            .find(|binding| binding.generated_name == "x")
            .unwrap();
        let placeholder = super::super::store::names(&previous)[&x.symbol_id].clone();
        let y = previous
            .bindings
            .iter()
            .position(|binding| binding.generated_name == "y")
            .unwrap();
        let mut current = previous.clone();
        set_label(&mut current, y, &placeholder, "fresh");
        let adjustments = apply(&mut current, &analysis, &previous).unwrap();
        assert_eq!(adjustments.len(), 1);
        assert_ne!(
            current.bindings[y].label.as_ref().unwrap().name,
            placeholder
        );
    }
}
