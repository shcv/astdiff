use astdiff::decision_review::{
    build_packet, check_decisions, follow_up_cases, read_index, write_index, PacketOptions,
    ReviewCase, ReviewCases,
};
use astdiff::evidence_index::EvidenceIndex;
use serde_json::{json, Value};

fn fixture(options: PacketOptions) -> (Value, Value, EvidenceIndex, String) {
    let source = "import {randomUUID as uuid} from 'node:crypto'; function real(){return uuid()} function factory(){return {uuid:real}}";
    let target = "import {randomUUID as x} from 'node:crypto'; function y(){return x()} function a(){return {uuid:y}} function b(){return {uuid:()=>0}}";
    let left = EvidenceIndex::build(source).unwrap();
    let right = EvidenceIndex::build(target).unwrap();
    let cases = ReviewCases {
        cases: vec![ReviewCase {
            id: "factory".into(),
            source_symbol: "factory".into(),
            candidates: vec!["a".into(), "b".into()],
            candidate_search_complete: true,
        }],
    };
    let (packet, audit) = build_packet(&left, &right, source, target, &cases, &options).unwrap();
    (packet, audit, right, target.into())
}

#[test]
fn cache_roundtrip_is_source_bound_and_rejects_corruption() {
    let (_, _, index, text) = fixture(PacketOptions::default());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("index.zst");
    write_index(&path, &index).unwrap();
    assert_eq!(read_index(&path, &text).unwrap(), index);
    assert!(read_index(&path, &format!("{text} ")).is_err());
    std::fs::write(&path, b"bad cache").unwrap();
    assert!(read_index(&path, &text).is_err());
}

#[test]
fn one_hop_resolves_actual_dependencies_and_two_hop_exposes_exact_import() {
    let (one, _, _, _) = fixture(PacketOptions::default());
    let (two, _, _, _) = fixture(PacketOptions {
        hops: 2,
        ..Default::default()
    });
    let dep = one["evidence"]
        .as_object()
        .unwrap()
        .values()
        .find(|value| value["name"] == "y")
        .unwrap();
    assert_eq!(dep["depth"], 1);
    assert!(dep["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|edge| edge["spelling"] == "x" && edge["resolution"] == "resolved"));
    assert!(!one["missing_evidence"].as_array().unwrap().is_empty());
    let import = two["evidence"]
        .as_object()
        .unwrap()
        .values()
        .find(|value| value["name"] == "x")
        .unwrap();
    assert_eq!(import["owner_kind"], "import_statement");
    assert!(import["import_identity"]
        .as_str()
        .unwrap()
        .contains("randomUUID"));
    assert_eq!(
        two["cases"][0]["other_outcomes"],
        json!(["none", "unknown"])
    );
}

#[test]
fn compact_preserves_candidates_and_provenance_without_repeating_identifiers() {
    let (compact, audit, _, _) = fixture(PacketOptions::default());
    let (full, _, _, _) = fixture(PacketOptions {
        full: true,
        ..Default::default()
    });
    assert_eq!(compact["cases"], full["cases"]);
    assert_eq!(compact["packet_id"], audit["packet_id"]);
    assert_eq!(
        compact["available_evidence"].as_array().unwrap().len(),
        compact["evidence"].as_object().unwrap().len()
    );
    assert!(serde_json::to_vec(&compact).unwrap().len() < serde_json::to_vec(&full).unwrap().len());
    for (id, view) in compact["evidence"].as_object().unwrap() {
        assert!(view.get("provenance").is_none());
        assert_eq!(audit["evidence"][id]["symbol"]["name"], view["name"]);
        assert!(view["code"]["code"]
            .as_str()
            .unwrap()
            .contains("/*binding*/"));
    }
}

#[test]
fn targeted_expansion_is_bounded_and_unknown_ids_are_rejected() {
    let (one, _, _, _) = fixture(PacketOptions::default());
    let id = one["evidence"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(_, v)| v["name"] == "y")
        .unwrap()
        .0;
    let (expanded, _, _, _) = fixture(PacketOptions {
        expand: vec![id.clone()],
        ..Default::default()
    });
    assert!(expanded["evidence"]
        .as_object()
        .unwrap()
        .values()
        .any(|v| v["name"] == "x"));
    // An invalid request must not turn into arbitrary source browsing.
    let source = "let x=1";
    let index = EvidenceIndex::build(source).unwrap();
    let cases = ReviewCases {
        cases: vec![ReviewCase {
            id: "x".into(),
            source_symbol: "x".into(),
            candidates: vec!["x".into()],
            candidate_search_complete: true,
        }],
    };
    assert!(build_packet(
        &index,
        &index,
        source,
        source,
        &cases,
        &PacketOptions {
            expand: vec!["T999".into()],
            ..Default::default()
        }
    )
    .is_err());
}

#[test]
fn checker_blocks_ancestry_claims_and_rejects_unlisted_candidates_and_tampered_packets() {
    let (packet, _, _, _) = fixture(PacketOptions::default());
    let source = packet["cases"][0]["source"].clone();
    let mut answer = json!({"cases":[{"id":"factory","candidate":"factory:C1","relation":"role_compatible","evidence":[source]}]});
    let checked = check_decisions(&packet, &answer).unwrap();
    assert_eq!(checked["cases"][0]["status"], "reviewed_only");
    assert_eq!(checked["cases"][0]["apply_allowed"], false);
    answer["cases"][0]["relation"] = json!("historical_identity");
    assert_eq!(
        check_decisions(&packet, &answer).unwrap()["cases"][0]["status"],
        "blocked"
    );
    answer["cases"][0]["candidate"] = json!("factory:C99");
    assert!(check_decisions(&packet, &answer).is_err());
    let mut changed = packet.clone();
    changed["cases"][0]["proposed_name"] = json!("injected");
    assert!(check_decisions(&changed, &answer).is_err());
    let mut malformed = packet.clone();
    malformed["cases"][0]["candidates"] = json!(null);
    malformed.as_object_mut().unwrap().remove("packet_id");
    malformed["packet_id"] = json!(astdiff::decision_review::sha256(
        &serde_json::to_vec(&malformed).unwrap()
    ));
    assert!(check_decisions(&malformed, &answer).is_err());
    let provided = packet["cases"][0]["source"].clone();
    let request = json!({"cases":[{"id":"factory","candidate":"unknown","relation":"unknown","evidence":[provided],"missing_evidence":[provided]}]});
    assert_eq!(
        check_decisions(&packet, &request).unwrap()["cases"][0]["evidence_request_errors"][0]
            ["reason"],
        "already_provided_use_explicit_expand_or_full_view"
    );
}

#[test]
fn direct_import_conflicts_are_checked_without_trusting_a_model_choice() {
    let source = "import {randomUUID as original} from 'node:crypto'";
    let target = "import {createHash as a} from 'node:crypto'";
    let left = EvidenceIndex::build(source).unwrap();
    let right = EvidenceIndex::build(target).unwrap();
    let cases = ReviewCases {
        cases: vec![ReviewCase {
            id: "import".into(),
            source_symbol: "original".into(),
            candidates: vec!["a".into()],
            candidate_search_complete: true,
        }],
    };
    let (packet, _) = build_packet(
        &left,
        &right,
        source,
        target,
        &cases,
        &PacketOptions::default(),
    )
    .unwrap();
    let answer = json!({"cases":[{"id":"import","candidate":"import:C1","relation":"role_compatible","evidence":["S0","T0"]}]});
    let result = check_decisions(&packet, &answer).unwrap();
    assert!(result["cases"][0]["blocks"]
        .as_array()
        .unwrap()
        .contains(&json!("exact_import_conflict_requires_review")));
}

#[test]
fn cyclic_graphs_terminate_without_duplicate_evidence() {
    let source = "function a(n){return n?b(n-1):0} function b(n){return n?a(n-1):1}";
    let index = EvidenceIndex::build(source).unwrap();
    let cases = ReviewCases {
        cases: vec![ReviewCase {
            id: "cycle".into(),
            source_symbol: "a".into(),
            candidates: vec!["b".into()],
            candidate_search_complete: true,
        }],
    };
    let (packet, _) = build_packet(
        &index,
        &index,
        source,
        source,
        &cases,
        &PacketOptions {
            hops: 2,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(packet["evidence"].as_object().unwrap().len(), 4);
    assert!(packet["missing_evidence"].as_array().unwrap().is_empty());
}

#[test]
fn long_literals_keep_distinguishing_tails_and_have_full_hash_provenance() {
    let padding = "x".repeat(6000);
    let source = format!("function original(){{return \"{padding}north\"}}");
    let target = format!(
        "function a(){{return \"{padding}south\"}}function b(){{return \"{padding}north\"}}"
    );
    let left = EvidenceIndex::build(&source).unwrap();
    let right = EvidenceIndex::build(&target).unwrap();
    let cases = ReviewCases {
        cases: vec![ReviewCase {
            id: "tail".into(),
            source_symbol: "original".into(),
            candidates: vec!["a".into(), "b".into()],
            candidate_search_complete: true,
        }],
    };
    let (packet, audit) = build_packet(
        &left,
        &right,
        &source,
        &target,
        &cases,
        &PacketOptions::default(),
    )
    .unwrap();
    let source_id = packet["cases"][0]["source"].as_str().unwrap();
    let code = &packet["evidence"][source_id]["code"];
    assert_eq!(code["clipped"], false);
    assert!(code["code"].as_str().unwrap().contains("north"));
    assert_eq!(
        code["code"]
            .as_str()
            .unwrap()
            .matches("/*binding*/")
            .count(),
        1
    );
    assert!(
        audit["evidence"][source_id]["literal_provenance"][0]["sha256"]
            .as_str()
            .unwrap()
            .len()
            == 64
    );
    assert!(serde_json::to_vec(&packet).unwrap().len() < 12000);
}

#[test]
fn followups_resend_only_unknown_cases_and_reject_changed_artifacts_or_alternatives() {
    let text =
        "function leaf(){return 'sku'}function mid(){return leaf()}function root(){return mid()}";
    let index = EvidenceIndex::build(text).unwrap();
    let cases = ReviewCases {
        cases: vec![ReviewCase {
            id: "root".into(),
            source_symbol: "root".into(),
            candidates: vec!["root".into()],
            candidate_search_complete: true,
        }],
    };
    let (prior, _) = build_packet(
        &index,
        &index,
        text,
        text,
        &cases,
        &PacketOptions::default(),
    )
    .unwrap();
    let missing = prior["missing_evidence"].clone();
    let answer = json!({"cases":[{"id":"root","candidate":"unknown","relation":"unknown","evidence":[prior["cases"][0]["source"]],"missing_evidence":missing}]});
    let (subset, requests) = follow_up_cases(&index, &index, &cases, &prior, &answer).unwrap();
    let (expanded, _) = build_packet(
        &index,
        &index,
        text,
        text,
        &subset,
        &PacketOptions {
            expand: requests,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(expanded["missing_evidence"].as_array().unwrap().is_empty());
    assert!(follow_up_cases(
        &index,
        &EvidenceIndex::build(&format!("{text} ")).unwrap(),
        &cases,
        &prior,
        &answer
    )
    .is_err());
    let mut changed = cases.clone();
    changed.cases[0].candidates = vec!["mid".into()];
    assert!(follow_up_cases(&index, &index, &changed, &prior, &answer).is_err());
    let mut bad = answer.clone();
    bad["cases"][0]["missing_evidence"] = json!(["T999"]);
    assert!(follow_up_cases(&index, &index, &cases, &prior, &bad).is_err());
}

#[test]
fn global_assignment_conflicts_and_unrelated_citations_cannot_pass_the_gate() {
    let text = "function a(){return 1}function b(){return 2}function c(){return 3}";
    let index = EvidenceIndex::build(text).unwrap();
    let cases = ReviewCases {
        cases: vec![
            ReviewCase {
                id: "a".into(),
                source_symbol: "a".into(),
                candidates: vec!["c".into()],
                candidate_search_complete: true,
            },
            ReviewCase {
                id: "b".into(),
                source_symbol: "b".into(),
                candidates: vec!["c".into()],
                candidate_search_complete: true,
            },
        ],
    };
    let (packet, _) = build_packet(
        &index,
        &index,
        text,
        text,
        &cases,
        &PacketOptions::default(),
    )
    .unwrap();
    let answer = json!({"cases":[
        {"id":"a","candidate":"a:C1","relation":"role_compatible","evidence":["S0","T2"]},
        {"id":"b","candidate":"b:C1","relation":"role_compatible","evidence":["S1","T2"]}
    ]});
    let checked = check_decisions(&packet, &answer).unwrap();
    assert!(checked["cases"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["blocks"]
            .as_array()
            .unwrap()
            .contains(&json!("target_assignment_collision"))));
    let mut unrelated = answer.clone();
    unrelated["cases"][0]["evidence"] = json!(["S1"]);
    assert!(check_decisions(&packet, &unrelated).is_err());
    assert!(build_packet(
        &index,
        &index,
        text,
        text,
        &cases,
        &PacketOptions {
            max_evidence: 2,
            ..Default::default()
        }
    )
    .is_err());
}
