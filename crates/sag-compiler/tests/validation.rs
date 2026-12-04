//! A system that compiles can still be wrong. Validation says how, in
//! words a person can act on.

use sag_compiler::compile;

fn problems(body: &str) -> Vec<String> {
    let text = format!(
        "SYSTEM S VERSION 1;\nLABEL CONFIDENTIALITY low < high;\nLABEL INTEGRITY weak < strong;\n{body}"
    );
    let n = compile(&text).unwrap_or_else(|d| panic!("{d}"));
    match n.validate() {
        Ok(_) => Vec::new(),
        Err(errors) => errors.iter().map(ToString::to_string).collect(),
    }
}

fn says(body: &str, wanted: &str) {
    let found = problems(body);
    assert!(
        found.iter().any(|m| m.contains(wanted)),
        "{body}\nsaid: {found:#?}\nwanted: {wanted}"
    );
}

const BASE: &str = "PRINCIPAL A { identity measured; }\nPRINCIPAL B { identity measured; }\nRESOURCE R { OP o(n: Int, s: Str); }\n";

#[test]
fn a_sound_system_has_no_problems() {
    assert_eq!(problems(BASE), Vec::<String>::new());
    assert_eq!(
        problems(&format!(
            "{BASE}BIND A -> R.o WHERE n in 1..2 AND s prefix \"x\";"
        )),
        Vec::<String>::new()
    );
}

#[test]
fn every_problem_names_what_is_wrong() {
    let with = |more: &str| format!("{BASE}{more}");
    says(
        &with("BIND Ghost -> R.o;"),
        "`Ghost` is not a declared principal",
    );
    says(
        &with("BIND A -> Nothing.o;"),
        "`Nothing` is not a declared resource",
    );
    says(
        &with("BIND A -> R.missing;"),
        "`R.missing` is not a declared operation",
    );
    says(
        &with("BIND A -> R.o VIA Nowhere;"),
        "`Nowhere` is not a declared gate",
    );
    says(
        &with("BIND A -> R.o WHERE z in 1..2;"),
        "what is bound to `A` constrains `z`, which `R.o` does not take",
    );
    says(
        &with("BIND A -> R.o WHERE n prefix \"x\";"),
        "constrains `n` of `R.o` with values of the wrong type",
    );
    says(&with("BIND A -> R.o WHERE s in {1, \"a\"};"), "wrong type");
    says(
        &with("ORIGIN A -> B { GRANT R.o WHERE z in 1..2; }"),
        "the grant of origin `a-request` constrains `z`",
    );
    says(
        &with("CHANNEL A -> B { FORWARD R.o WHERE z in 1..2; }"),
        "what channel `a-to-b` forwards constrains `z`",
    );
    says(
        &with("CHANNEL A -> A { }"),
        "channel `a-to-a` leads back to where it starts",
    );
    says(
        &with("CHANNEL A -> B { ACCEPTS weak; }"),
        "`weak` is not a confidentiality label",
    );
    says(
        &with("CHANNEL A -> B { ENDORSES high; }"),
        "`high` is not an integrity label",
    );
    says(
        &with("JOIN B OVER a-to-b;\nCHANNEL A -> B { }"),
        "a join at `B` names fewer than two channels",
    );
    says(
        &with("JOIN B OVER a-to-b, nope;\nCHANNEL A -> B { }"),
        "`nope` is not a declared channel",
    );
    says(
        &with("JOIN A OVER a-to-b, other;\nCHANNEL A -> B { }\nCHANNEL other: A -> B { }"),
        "a join at `A` names channel `a-to-b`, which does not lead there",
    );
    says(
        &with("GATE G { REQUIRE approval.bound_to_action; APPROVAL LIFETIME 1m; }"),
        "gate `G` needs an approval, and nobody may approve at it",
    );
    says(
        &with("GATE G { REQUIRE approval.bound_to_action; APPROVAL LIFETIME 1m; }\nCHANNEL B -> G { ALLOW APPROVE; }"),
        "`B` approves at gate `G` and has no key",
    );
    says(
        &with("GATE G { REQUIRE approval.bound_to_action; }"),
        "gate `G` needs an approval and gives approvals no lifetime",
    );
    says(
        &with("GATE G { }\nCHANNEL B -> G { ALLOW APPROVE; }"),
        "gate `G` has approvers and requires no approval",
    );
    says(
        &with("GATE G { }"),
        "gate `G` requires nothing, so every action would pass it",
    );
    says(
        &with("GATE HumanSignoff { APPROVAL LIFETIME 5m; }"),
        "gate `HumanSignoff` gives approvals a lifetime and requires no approval",
    );
    says(
        &with("DECLASSIFY d: A FROM high TO R.o FIELD 3 BITS BUDGET 1;"),
        "declassifier `d` declares a width that could not be enforced",
    );
    // A gate that only demands integrity is a real gate.
    assert_eq!(
        problems(&with("GATE G { REQUIRE integrity >= strong; }")),
        Vec::<String>::new()
    );
    says(
        &with("DECLASSIFY d: A FROM high TO R.o FIELD 0 BITS BUDGET 1;"),
        "declassifier `d` can never release anything",
    );
    says(
        &with("GATE G { }\nDECLASSIFY d: A FROM high TO R.o HUMAN VIA G BUDGET 1;"),
        "declassifier `d` releases through gate `G`, which requires no approval",
    );
    let key = |fill: &str| {
        format!(
            "key ed25519 \"{}\" ml_dsa_65 \"{}\";",
            fill.repeat(32),
            fill.repeat(1952)
        )
    };
    says(
        &format!(
            "PRINCIPAL A {{ identity measured; {} }}\nPRINCIPAL B {{ identity measured; {} }}",
            key("ab"),
            key("ab")
        ),
        "`A` and `B` share a key",
    );
    says(
        &format!(
            "PRINCIPAL A {{ identity measured; key ed25519 \"{}\" ml_dsa_65 \"00\"; }}",
            "ab".repeat(32)
        ),
        "the key of `A` is not a key",
    );
}

#[test]
fn a_repeated_label_is_a_problem() {
    let n = compile("SYSTEM S VERSION 1; LABEL INTEGRITY a < b < a;").unwrap();
    let errors: Vec<String> = n
        .validate()
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        errors,
        ["the label `a` is empty or appears twice in its order"]
    );
}
