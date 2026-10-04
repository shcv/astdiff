//! Bounded assignment reasoning for a *declared* parameter-survival model.
//!
//! A forced edge is forced only by the supplied complete candidate graph,
//! independent pins, and the explicit all-old-survive assumption. It is not
//! proof that the corresponding historical binding survived compilation.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Conservative production cap; larger domains need an iterative/streaming
/// matcher and separate runtime qualification before admission.
pub const MAX_VERTICES: usize = 256;
pub const MAX_EDGES: usize = 65_536;

pub fn validate_domain_size(
    source_count: usize,
    target_count: usize,
    edge_count: usize,
) -> Result<()> {
    if source_count > MAX_VERTICES || target_count > MAX_VERTICES || edge_count > MAX_EDGES {
        bail!("candidate domain exceeds solver limits (256 slots per side, 65536 edges)");
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateDomain {
    pub source_count: usize,
    pub target_count: usize,
    /// Complete set of admissible edges, using zero-based ordered slots.
    pub edges: Vec<(usize, usize)>,
    /// Independently established pins, which must also occur in `edges`.
    pub confirmed: Vec<(usize, usize)>,
    /// Explicit closed-world assumption: every old parameter has a survivor.
    pub all_old_survive: bool,
    /// False when candidate generation was truncated or otherwise incomplete.
    pub complete: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AmbiguityStatus {
    ResolvedUnderAssumption,
    OpenWorldUnknown,
    IncompleteDomainUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AmbiguitySolution {
    pub status: AmbiguityStatus,
    /// Maximum in the supplied graph, not an assertion about real history.
    pub maximum_cardinality: usize,
    /// Empty when the graph or survivor assumption is open. Pins are separate.
    pub possible_edges: Vec<(usize, usize)>,
    pub forced_edges: Vec<(usize, usize)>,
    /// Deterministic feasible representative, never a confirmed lineage edge.
    pub canonical_representative: Vec<(usize, usize)>,
    pub confirmed_edges: Vec<(usize, usize)>,
    /// Target slots that are unmatched in at least one admissible assignment.
    pub possibly_new_targets: Vec<usize>,
    /// Target slots unmatched in every admissible assignment.
    pub forced_new_targets: Vec<usize>,
}

pub fn solve(domain: &CandidateDomain) -> Result<AmbiguitySolution> {
    validate_domain_size(domain.source_count, domain.target_count, domain.edges.len())?;
    if domain.confirmed.len() > MAX_VERTICES {
        bail!("too many confirmed edges");
    }
    let mut edges = domain.edges.clone();
    edges.sort_unstable();
    if edges
        .iter()
        .any(|&(s, t)| s >= domain.source_count || t >= domain.target_count)
        || edges.windows(2).any(|pair| pair[0] == pair[1])
    {
        bail!("candidate edges must be unique and in range");
    }
    let mut pins = domain.confirmed.clone();
    pins.sort_unstable();
    let mut source_pin = vec![None; domain.source_count];
    let mut target_pin = vec![None; domain.target_count];
    for &(s, t) in &pins {
        if edges.binary_search(&(s, t)).is_err()
            || source_pin[s].replace(t).is_some()
            || target_pin[t].replace(s).is_some()
        {
            bail!("confirmed edges are missing or violate injectivity");
        }
    }
    let graph = Graph::new(domain.source_count, domain.target_count, &edges);
    let (maximum_cardinality, initial) = graph.match_with(&pins, None)?;
    let unknown = !domain.complete || !domain.all_old_survive;
    if domain.complete && domain.all_old_survive && maximum_cardinality < domain.source_count {
        bail!("all-old-survive assumption is inconsistent with candidate domain");
    }
    if unknown {
        return Ok(AmbiguitySolution {
            status: if domain.complete {
                AmbiguityStatus::OpenWorldUnknown
            } else {
                AmbiguityStatus::IncompleteDomainUnknown
            },
            maximum_cardinality,
            possible_edges: Vec::new(),
            forced_edges: Vec::new(),
            canonical_representative: Vec::new(),
            confirmed_edges: pins,
            possibly_new_targets: Vec::new(),
            forced_new_targets: Vec::new(),
        });
    }

    // Every source is matched under the explicit survivor assumption. A non-
    // matching edge can participate in another maximum matching iff its
    // alternating arc lies on a cycle, or reaches an unmatched target.
    // Build unmatched arcs S->T and matching arcs T->S, excluding pins.
    let total = domain.source_count + domain.target_count;
    let mut forward = vec![Vec::new(); total];
    let mut reverse = vec![Vec::new(); total];
    for &(s, t) in &edges {
        if source_pin[s].is_some() || target_pin[t].is_some() {
            continue;
        }
        let (a, b) = if initial[s] == Some(t) {
            (domain.source_count + t, s)
        } else {
            (s, domain.source_count + t)
        };
        forward[a].push(b);
        reverse[b].push(a);
    }
    let components = strongly_connected_components(&forward, &reverse);
    let mut matched_target = vec![false; domain.target_count];
    for &slot in initial.iter().flatten() {
        matched_target[slot] = true;
    }
    let free_targets = (0..domain.target_count)
        .filter(|&t| !matched_target[t])
        .map(|t| domain.source_count + t);
    let to_free_target = reachable(&reverse, free_targets);
    let mut possible = pins.clone();
    for &(s, t) in &edges {
        if source_pin[s].is_some() || target_pin[t].is_some() {
            continue;
        }
        if initial[s] == Some(t)
            || components[s] == components[domain.source_count + t]
            || to_free_target[domain.source_count + t]
        {
            possible.push((s, t));
        }
    }
    possible.sort_unstable();
    let mut target_has_possible_source = vec![false; domain.target_count];
    for &(_, target) in &possible {
        target_has_possible_source[target] = true;
    }
    let possibly_new_targets = (0..domain.target_count)
        .filter(|&t| to_free_target[domain.source_count + t])
        .collect::<Vec<_>>();
    let forced_new_targets = (0..domain.target_count)
        .filter(|&t| !target_has_possible_source[t])
        .collect::<Vec<_>>();
    let mut forced = pins.clone();
    for (s, maybe_t) in initial.iter().enumerate() {
        let Some(t) = maybe_t else { continue };
        if source_pin[s].is_some() {
            continue;
        }
        if graph.match_with(&pins, Some((s, *t)))?.0 < maximum_cardinality {
            forced.push((s, *t));
        }
    }
    forced.sort_unstable();
    let mut canonical = pins.clone();
    let mut used_target = vec![false; domain.target_count];
    for &(_, t) in &pins {
        used_target[t] = true;
    }
    for (s, pinned_target) in source_pin.iter().enumerate() {
        if pinned_target.is_some() {
            continue;
        }
        let mut selected = None;
        for &t in &graph.adjacency[s] {
            if used_target[t] {
                continue;
            }
            canonical.push((s, t));
            if graph.match_with(&canonical, None)?.0 == maximum_cardinality {
                selected = Some(t);
                break;
            }
            canonical.pop();
        }
        let Some(t) = selected else {
            bail!("canonical matching construction failed")
        };
        used_target[t] = true;
    }
    canonical.sort_unstable();
    Ok(AmbiguitySolution {
        status: AmbiguityStatus::ResolvedUnderAssumption,
        maximum_cardinality,
        possible_edges: possible,
        forced_edges: forced,
        canonical_representative: canonical,
        confirmed_edges: pins,
        possibly_new_targets,
        forced_new_targets,
    })
}

struct Graph {
    adjacency: Vec<Vec<usize>>,
    target_count: usize,
}
impl Graph {
    fn new(source_count: usize, target_count: usize, edges: &[(usize, usize)]) -> Self {
        let mut adjacency = vec![Vec::new(); source_count];
        for &(s, t) in edges {
            adjacency[s].push(t);
        }
        Self {
            adjacency,
            target_count,
        }
    }
    fn match_with(
        &self,
        pins: &[(usize, usize)],
        excluded: Option<(usize, usize)>,
    ) -> Result<(usize, Vec<Option<usize>>)> {
        let mut left = vec![None; self.adjacency.len()];
        let mut right = vec![None; self.target_count];
        let mut pinned_right = vec![false; right.len()];
        for &(s, t) in pins {
            if s >= left.len()
                || t >= right.len()
                || !self.adjacency[s].contains(&t)
                || left[s].is_some()
                || right[t].is_some()
                || excluded == Some((s, t))
            {
                bail!("inconsistent pinned matching");
            }
            left[s] = Some(t);
            right[t] = Some(s);
            pinned_right[t] = true;
        }
        let mut distance = vec![usize::MAX; left.len()];
        loop {
            let mut queue = VecDeque::new();
            for s in 0..left.len() {
                if left[s].is_none() {
                    distance[s] = 0;
                    queue.push_back(s);
                } else {
                    distance[s] = usize::MAX;
                }
            }
            let mut found = false;
            while let Some(s) = queue.pop_front() {
                for &t in &self.adjacency[s] {
                    if pinned_right[t] || excluded == Some((s, t)) {
                        continue;
                    }
                    match right[t] {
                        None => found = true,
                        Some(next) if distance[next] == usize::MAX => {
                            distance[next] = distance[s] + 1;
                            queue.push_back(next);
                        }
                        _ => {}
                    }
                }
            }
            if !found {
                break;
            }
            let mut progress = 0;
            for s in 0..left.len() {
                if left[s].is_none()
                    && augment(
                        s,
                        &self.adjacency,
                        &mut left,
                        &mut right,
                        &mut distance,
                        &pinned_right,
                        excluded,
                    )
                {
                    progress += 1;
                }
            }
            if progress == 0 {
                break;
            }
        }
        Ok((left.iter().filter(|x| x.is_some()).count(), left))
    }
}
fn augment(
    s: usize,
    adjacency: &[Vec<usize>],
    left: &mut [Option<usize>],
    right: &mut [Option<usize>],
    distance: &mut [usize],
    pinned_right: &[bool],
    excluded: Option<(usize, usize)>,
) -> bool {
    for &t in &adjacency[s] {
        if pinned_right[t] || excluded == Some((s, t)) {
            continue;
        }
        if let Some(next) = right[t] {
            if distance[next] != distance[s] + 1
                || !augment(
                    next,
                    adjacency,
                    left,
                    right,
                    distance,
                    pinned_right,
                    excluded,
                )
            {
                continue;
            }
        }
        left[s] = Some(t);
        right[t] = Some(s);
        return true;
    }
    distance[s] = usize::MAX;
    false
}
fn reachable(graph: &[Vec<usize>], starts: impl Iterator<Item = usize>) -> Vec<bool> {
    let mut seen = vec![false; graph.len()];
    let mut stack = Vec::new();
    for start in starts {
        if !seen[start] {
            seen[start] = true;
            stack.push(start);
        }
    }
    while let Some(v) = stack.pop() {
        for &next in &graph[v] {
            if !seen[next] {
                seen[next] = true;
                stack.push(next);
            }
        }
    }
    seen
}
fn strongly_connected_components(graph: &[Vec<usize>], reverse: &[Vec<usize>]) -> Vec<usize> {
    let n = graph.len();
    let mut seen = vec![false; n];
    let mut order = Vec::with_capacity(n);
    for start in 0..n {
        if seen[start] {
            continue;
        }
        let mut stack = vec![(start, 0)];
        seen[start] = true;
        while let Some((v, index)) = stack.pop() {
            if index < graph[v].len() {
                stack.push((v, index + 1));
                let next = graph[v][index];
                if !seen[next] {
                    seen[next] = true;
                    stack.push((next, 0));
                }
            } else {
                order.push(v);
            }
        }
    }
    let mut components = vec![usize::MAX; n];
    let mut component = 0;
    for &start in order.iter().rev() {
        if components[start] != usize::MAX {
            continue;
        }
        let mut stack = vec![start];
        components[start] = component;
        while let Some(v) = stack.pop() {
            for &next in &reverse[v] {
                if components[next] == usize::MAX {
                    components[next] = component;
                    stack.push(next);
                }
            }
        }
        component += 1;
    }
    components
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn symmetric_two_by_two_has_no_forced_edges() {
        let solution = solve(&CandidateDomain {
            source_count: 2,
            target_count: 2,
            edges: vec![(0, 0), (0, 1), (1, 0), (1, 1)],
            confirmed: vec![],
            all_old_survive: true,
            complete: true,
        })
        .unwrap();
        assert_eq!(solution.possible_edges.len(), 4);
        assert!(solution.forced_edges.is_empty());
        assert_eq!(solution.canonical_representative, vec![(0, 0), (1, 1)]);
    }
    #[test]
    fn canonical_avoids_greedy_trap_and_respects_pins() {
        let solution = solve(&CandidateDomain {
            source_count: 3,
            target_count: 3,
            edges: vec![(0, 0), (0, 1), (1, 0), (2, 2)],
            confirmed: vec![(2, 2)],
            all_old_survive: true,
            complete: true,
        })
        .unwrap();
        assert_eq!(
            solution.canonical_representative,
            vec![(0, 1), (1, 0), (2, 2)]
        );
        assert_eq!(solution.forced_edges, solution.canonical_representative);
    }
    #[test]
    fn incomplete_and_open_domains_only_preserve_independent_pins() {
        for (complete, status) in [
            (false, AmbiguityStatus::IncompleteDomainUnknown),
            (true, AmbiguityStatus::OpenWorldUnknown),
        ] {
            let result = solve(&CandidateDomain {
                source_count: 2,
                target_count: 2,
                edges: vec![(0, 0), (0, 1), (1, 0), (1, 1)],
                confirmed: vec![(0, 0)],
                all_old_survive: false,
                complete,
            })
            .unwrap();
            assert_eq!(result.status, status);
            assert!(result.forced_edges.is_empty());
            assert_eq!(result.confirmed_edges, vec![(0, 0)]);
        }
    }
    #[test]
    fn all_three_by_three_graphs_agree_with_exhaustive_oracle() {
        fn enumerate(
            s: usize,
            edges: &[(usize, usize)],
            used: u8,
            current: &mut Vec<(usize, usize)>,
            output: &mut Vec<Vec<(usize, usize)>>,
        ) {
            if s == 3 {
                output.push(current.clone());
                return;
            }
            for t in 0..3 {
                if used & (1 << t) == 0 && edges.contains(&(s, t)) {
                    current.push((s, t));
                    enumerate(s + 1, edges, used | (1 << t), current, output);
                    current.pop();
                }
            }
        }
        for mask in 0..(1 << 9) {
            let edges = (0..3)
                .flat_map(|s| {
                    (0..3).filter_map(move |t| ((mask & (1 << (s * 3 + t))) != 0).then_some((s, t)))
                })
                .collect::<Vec<_>>();
            let mut all = Vec::new();
            enumerate(0, &edges, 0, &mut Vec::new(), &mut all);
            if all.is_empty() {
                continue;
            }
            let pins = [None, Some(all[0][0]), Some(all[0][1])];
            for pin in pins {
                let admissible = all
                    .iter()
                    .filter(|matching| pin.is_none_or(|p| matching.contains(&p)))
                    .collect::<Vec<_>>();
                let solution = solve(&CandidateDomain {
                    source_count: 3,
                    target_count: 3,
                    edges: edges.clone(),
                    confirmed: pin.into_iter().collect(),
                    all_old_survive: true,
                    complete: true,
                })
                .unwrap();
                let possible = edges
                    .iter()
                    .copied()
                    .filter(|edge| admissible.iter().any(|m| m.contains(edge)))
                    .collect::<Vec<_>>();
                let forced = edges
                    .iter()
                    .copied()
                    .filter(|edge| admissible.iter().all(|m| m.contains(edge)))
                    .collect::<Vec<_>>();
                assert_eq!(
                    solution.possible_edges, possible,
                    "mask={mask}, pin={pin:?}"
                );
                assert_eq!(solution.forced_edges, forced, "mask={mask}, pin={pin:?}");
                assert_eq!(
                    solution.canonical_representative,
                    (**admissible.iter().min().unwrap()).clone(),
                    "mask={mask}, pin={pin:?}"
                );
            }
        }
    }
    #[test]
    fn target_new_alternatives_agree_with_exhaustive_oracle() {
        for mask in 0..(1 << 6) {
            let edges = (0..2)
                .flat_map(|s| {
                    (0..3).filter_map(move |t| ((mask & (1 << (s * 3 + t))) != 0).then_some((s, t)))
                })
                .collect::<Vec<_>>();
            let all = edges
                .iter()
                .filter(|&&(s, _)| s == 0)
                .flat_map(|&first| {
                    edges
                        .iter()
                        .filter(move |&&(s, t)| s == 1 && t != first.1)
                        .map(move |&second| vec![first, second])
                })
                .collect::<Vec<_>>();
            if all.is_empty() {
                continue;
            }
            let result = solve(&CandidateDomain {
                source_count: 2,
                target_count: 3,
                edges,
                confirmed: vec![],
                all_old_survive: true,
                complete: true,
            })
            .unwrap();
            let possibly_new = (0..3)
                .filter(|&t| {
                    all.iter()
                        .any(|mapping| !mapping.iter().any(|&(_, actual)| actual == t))
                })
                .collect::<Vec<_>>();
            let forced_new = (0..3)
                .filter(|&t| {
                    all.iter()
                        .all(|mapping| !mapping.iter().any(|&(_, actual)| actual == t))
                })
                .collect::<Vec<_>>();
            assert_eq!(result.possibly_new_targets, possibly_new, "mask={mask}");
            assert_eq!(result.forced_new_targets, forced_new, "mask={mask}");
        }
    }

    #[test]
    fn dense_sixty_four_by_sixty_four_stays_bounded() {
        let edges = (0..64)
            .flat_map(|source| (0..64).map(move |target| (source, target)))
            .collect();
        let result = solve(&CandidateDomain {
            source_count: 64,
            target_count: 64,
            edges,
            confirmed: vec![],
            all_old_survive: true,
            complete: true,
        })
        .unwrap();
        assert_eq!(result.possible_edges.len(), 4096);
        assert!(result.forced_edges.is_empty());
        assert_eq!(result.canonical_representative.len(), 64);
        assert_eq!(result.canonical_representative[0], (0, 0));
        assert_eq!(result.canonical_representative[63], (63, 63));
    }

    #[test]
    fn dense_domain_at_admitted_limit_is_feasible() {
        let edges = (0..MAX_VERTICES)
            .flat_map(|source| (0..MAX_VERTICES).map(move |target| (source, target)))
            .collect();
        let result = solve(&CandidateDomain {
            source_count: MAX_VERTICES,
            target_count: MAX_VERTICES,
            edges,
            confirmed: vec![],
            all_old_survive: true,
            complete: true,
        })
        .unwrap();
        assert_eq!(result.possible_edges.len(), MAX_EDGES);
        assert!(result.forced_edges.is_empty());
        assert_eq!(result.canonical_representative.len(), MAX_VERTICES);
    }

    #[test]
    fn invalid_or_inconsistent_domains_fail_closed() {
        let mut domain = CandidateDomain {
            source_count: 2,
            target_count: 2,
            edges: vec![(0, 0), (1, 1)],
            confirmed: vec![(0, 0)],
            all_old_survive: true,
            complete: true,
        };
        assert!(solve(&domain).is_ok());
        domain.confirmed.push((1, 0));
        assert!(solve(&domain).is_err());
        domain.confirmed.pop();
        domain.edges.push((0, 0));
        assert!(solve(&domain).is_err());
        domain.edges.pop();
        domain.edges.pop();
        assert!(solve(&domain).is_err());
    }

    #[test]
    fn oversized_domains_reject_before_graph_copy() {
        let oversized_vertices = CandidateDomain {
            source_count: MAX_VERTICES + 1,
            target_count: 1,
            edges: vec![],
            confirmed: vec![],
            all_old_survive: false,
            complete: true,
        };
        assert!(solve(&oversized_vertices).is_err());
        let oversized_edges = CandidateDomain {
            source_count: MAX_VERTICES,
            target_count: MAX_VERTICES,
            edges: vec![(0, 0); MAX_EDGES + 1],
            confirmed: vec![],
            all_old_survive: false,
            complete: true,
        };
        assert!(solve(&oversized_edges).is_err());
    }
}
