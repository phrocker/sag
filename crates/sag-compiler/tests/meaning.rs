//! What each piece of the language means, checked piece by piece against
//! the netlist it builds.

use sag_authority::{Atom, Authority, Constraint, GateId, Privilege};
use sag_compiler::{compile, print};
use sag_ir::{
    DeclassifierKind, FlowTarget, GatePredicate, Identity, Instance, Invariant, Netlist, ParamType,
    Sink, VerifyingKey,
};

fn system(body: &str) -> Netlist {
    let text = format!(
        "SYSTEM S VERSION 7;\nLABEL CONFIDENTIALITY low < mid < high;\nLABEL INTEGRITY weak < strong;\n{body}"
    );
    let n = compile(&text).unwrap_or_else(|d| panic!("{d}\n{text}"));
    // Everything understood can be written down and read back.
    assert_eq!(
        compile(&print(&n)).unwrap_or_else(|d| panic!("{d}\n{}", print(&n))),
        n
    );
    n
}

fn held(privileges: impl IntoIterator<Item = Privilege>) -> Authority {
    let mut a = Authority::none();
    for p in privileges {
        a.insert(p).unwrap();
    }
    a
}

fn privilege(resource: &str, op: &str, c: Constraint, gates: &[&str]) -> Privilege {
    Privilege::new(resource, op, c, gates.iter().map(|g| GateId::from(*g))).unwrap()
}

#[test]
fn the_heading_and_labels() {
    let n = system("");
    assert_eq!(
        (n.system.as_str(), n.version, n.schema),
        ("S", 7, sag_ir::SCHEMA_VERSION)
    );
    assert_eq!(n.labels.confidentiality, ["low", "mid", "high"]);
    assert_eq!(n.labels.integrity, ["weak", "strong"]);
    let bare = compile("SYSTEM Bare VERSION 0;").unwrap();
    assert!(bare.labels.confidentiality.is_empty() && bare.labels.integrity.is_empty());
    assert_eq!(compile(&print(&bare)).unwrap(), bare);
    let one = compile("SYSTEM One VERSION 4294967295; LABEL INTEGRITY only;").unwrap();
    assert_eq!(one.version, u32::MAX);
    assert_eq!(one.labels.integrity, ["only"]);
    assert_eq!(compile(&print(&one)).unwrap(), one);
}

#[test]
fn principals() {
    let n = system(
        "PRINCIPAL A { identity measured; }
         PRINCIPAL B { identity external root Idp-1; instance long_lived; ambient none; }
         PRINCIPAL C { instance per_request; identity measured;
                       key ed25519 \"000102030405060708090a0b0c0d0e0f101112131415161718191A1B1C1D1E1F\" ml_dsa_65 \"ff00\"; }",
    );
    let a = &n.principals[&"A".into()];
    assert_eq!(
        (&a.identity, a.instance, &a.key),
        (&Identity::Measured, Instance::LongLived, &None)
    );
    let b = &n.principals[&"B".into()];
    assert_eq!(
        b.identity,
        Identity::External {
            root: "Idp-1".into()
        }
    );
    assert_eq!(b.instance, Instance::LongLived);
    let c = &n.principals[&"C".into()];
    assert_eq!(c.instance, Instance::PerRequest);
    let expected: [u8; 32] = core::array::from_fn(|i| i as u8);
    assert_eq!(
        c.key,
        Some(VerifyingKey::Ed25519MlDsa65 {
            ed25519: expected,
            ml_dsa_65: vec![0xff, 0x00]
        })
    );
}

#[test]
fn resources_and_types() {
    let n = system(
        "TYPE Account = Str; TYPE Amount = Int; TYPE Blob = Opaque; TYPE Alias = Account;
         RESOURCE R {
           OP plain();
           OP typed(a: Account, n: Amount, b: Blob, c: Alias, s: Str, i: Int, o: Opaque);
           OP sink(x: Str) ACCEPTS mid;
           OP source() YIELDS high;
           OP tainted() YIELDS weak;
           OP both() ACCEPTS low YIELDS strong, mid;
         }
         RESOURCE Empty { }",
    );
    let r = &n.resources[&"R".into()].operations;
    assert!(n.resources[&"Empty".into()].operations.is_empty());
    let plain = &r[&"plain".into()];
    assert!(plain.params.is_empty());
    assert_eq!(
        (
            &plain.accepts,
            &plain.yields_confidentiality,
            &plain.yields_integrity
        ),
        (&None, &None, &None)
    );
    let typed: Vec<(&str, ParamType)> = r[&"typed".into()]
        .params
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    assert_eq!(
        typed,
        [
            ("a", ParamType::Str),
            ("b", ParamType::Opaque),
            ("c", ParamType::Str),
            ("i", ParamType::Int),
            ("n", ParamType::Int),
            ("o", ParamType::Opaque),
            ("s", ParamType::Str),
        ]
    );
    assert_eq!(r[&"sink".into()].accepts.as_deref(), Some("mid"));
    assert_eq!(r[&"sink".into()].yields_confidentiality, None);
    assert_eq!(
        r[&"source".into()].yields_confidentiality.as_deref(),
        Some("high")
    );
    assert_eq!(r[&"source".into()].yields_integrity, None);
    assert_eq!(
        r[&"tainted".into()].yields_integrity.as_deref(),
        Some("weak")
    );
    assert_eq!(r[&"tainted".into()].yields_confidentiality, None);
    let both = &r[&"both".into()];
    assert_eq!(
        (
            both.accepts.as_deref(),
            both.yields_confidentiality.as_deref(),
            both.yields_integrity.as_deref()
        ),
        (Some("low"), Some("mid"), Some("strong"))
    );
}

#[test]
fn privileges_and_their_constraints() {
    let n = system(
        "BIND A -> R.any;
         BIND A -> R.set WHERE who in {\"x\", \"y z\", \"q\\\"uo\\\\te\"};
         BIND A -> R.ints WHERE n in {3, -4};
         BIND A -> R.range WHERE n in -5..10;
         BIND A -> R.point WHERE n in 2..2;
         BIND A -> R.prefix WHERE path prefix \"/srv/\";
         BIND A -> R.all WHERE a in 0..1 AND b prefix \"\" AND c in {\"k\"} VIA G2, G1;
         BIND A -> R.gated VIA G;
         BIND B -> R.any VIA G;",
    );
    let any = Constraint::any;
    let expected = held([
        privilege("R", "any", any(), &[]),
        privilege(
            "R",
            "set",
            any().with("who", Atom::one_of(["x", "y z", "q\"uo\\te"])),
            &[],
        ),
        privilege("R", "ints", any().with("n", Atom::one_of([3i64, -4])), &[]),
        privilege("R", "range", any().with("n", Atom::range(-5, 10)), &[]),
        privilege("R", "point", any().with("n", Atom::range(2, 2)), &[]),
        privilege(
            "R",
            "prefix",
            any().with("path", Atom::prefix("/srv/")),
            &[],
        ),
        privilege(
            "R",
            "all",
            any()
                .with("a", Atom::range(0, 1))
                .with("b", Atom::prefix(""))
                .with("c", Atom::one_of(["k"])),
            &["G1", "G2"],
        ),
        privilege("R", "gated", any(), &["G"]),
    ]);
    assert_eq!(n.binds[&"A".into()], expected);
    assert_eq!(
        n.binds[&"B".into()],
        held([privilege("R", "any", any(), &["G"])])
    );
    assert_eq!(n.binds.len(), 2);
}

#[test]
fn origins_and_channels() {
    let n = system(
        "ORIGIN User -> Front { GRANT R.a; GRANT R.b WHERE n in 1..2 VIA G; }
         ORIGIN named: User -> Back { }
         CHANNEL Front -> Back { ALLOW DO ask, tell(x: T, y: U); ALLOW DO more; FORWARD R.a; FORWARD R.b VIA G; ACCEPTS mid; ENDORSES strong; }
         CHANNEL side-door: Front -> Back { }
         CHANNEL Back -> Front { ACCEPTS high; }",
    );
    let o = &n.origins[&"user-request".into()];
    assert_eq!(
        (o.principal.0.as_str(), o.entry.0.as_str()),
        ("User", "Front")
    );
    assert_eq!(
        o.grant,
        held([
            privilege("R", "a", Constraint::any(), &[]),
            privilege(
                "R",
                "b",
                Constraint::any().with("n", Atom::range(1, 2)),
                &["G"]
            ),
        ])
    );
    let named = &n.origins[&"named".into()];
    assert_eq!(
        (named.entry.0.as_str(), named.grant.clone()),
        ("Back", Authority::none())
    );
    assert_eq!(n.origins.len(), 2);

    let c = &n.channels[&"front-to-back".into()];
    assert_eq!((c.from.0.as_str(), c.to.0.as_str()), ("Front", "Back"));
    assert_eq!(
        c.allow.iter().map(String::as_str).collect::<Vec<_>>(),
        ["ask", "more", "tell"]
    );
    assert_eq!(
        c.carry,
        held([
            privilege("R", "a", Constraint::any(), &[]),
            privilege("R", "b", Constraint::any(), &["G"]),
        ])
    );
    assert_eq!(
        (c.accepts.as_deref(), c.endorses.as_deref()),
        (Some("mid"), Some("strong"))
    );
    let side = &n.channels[&"side-door".into()];
    assert!(side.allow.is_empty() && side.carry == Authority::none());
    assert_eq!((&side.accepts, &side.endorses), (&None, &None));
    let back = &n.channels[&"back-to-front".into()];
    assert_eq!(
        (back.from.0.as_str(), back.to.0.as_str()),
        ("Back", "Front")
    );
    assert_eq!(
        (back.accepts.as_deref(), &back.endorses),
        (Some("high"), &None)
    );
    assert_eq!(n.channels.len(), 3);
}

#[test]
fn gates_and_approvers() {
    let n = system(
        "GATE Open { }
         GATE Full { REQUIRE approval.bound_to_action; REQUIRE approval.rendered_trusted; REQUIRE integrity >= strong;
                     APPROVAL LIFETIME 2h; CONSUME approval; }
         GATE Secs { APPROVAL LIFETIME 90s; REQUIRE approval.bound_to_action; }
         GATE Mins { APPROVAL LIFETIME 15m; REQUIRE approval.rendered_trusted; }
         CHANNEL Boss -> Full { ALLOW APPROVE; RENDER trusted; }
         CHANNEL Deputy -> Full { ALLOW APPROVE; }
         CHANNEL Boss -> Secs { ALLOW APPROVE; }",
    );
    let open = &n.gates[&"Open".into()];
    assert!(open.requires.is_empty() && open.approvers.is_empty() && !open.consumes_approval);
    assert_eq!(open.approval_lifetime_secs, None);
    let full = &n.gates[&"Full".into()];
    assert_eq!(
        full.requires,
        [
            GatePredicate::ApprovalBoundToAction,
            GatePredicate::ApprovalRenderedTrusted,
            GatePredicate::IntegrityAtLeast("strong".into())
        ]
        .into()
    );
    assert_eq!(full.approval_lifetime_secs, Some(7200));
    assert!(full.consumes_approval);
    assert_eq!(full.approvers, ["Boss".into(), "Deputy".into()].into());
    let secs = &n.gates[&"Secs".into()];
    assert_eq!(secs.approval_lifetime_secs, Some(90));
    assert_eq!(secs.requires, [GatePredicate::ApprovalBoundToAction].into());
    assert!(!secs.consumes_approval);
    assert_eq!(secs.approvers, ["Boss".into()].into());
    let mins = &n.gates[&"Mins".into()];
    assert_eq!(mins.approval_lifetime_secs, Some(900));
    assert_eq!(
        mins.requires,
        [GatePredicate::ApprovalRenderedTrusted].into()
    );
    assert!(mins.approvers.is_empty());
    // Naming an approver makes no channel.
    assert!(n.channels.is_empty());
}

#[test]
fn joins_declassifiers_and_invariants() {
    let n = system(
        "JOIN W OVER a-to-w, b-to-w;
         JOIN V OVER x, y, z;
         DECLASSIFY summary: A FROM high TO R.send FIELD 8 BITS BUDGET 2;
         DECLASSIFY signoff: B FROM mid TO CHANNEL a-to-w HUMAN VIA G BUDGET 1;
         INVARIANT A NEVER DIRECT R.send;
         INVARIANT A NEVER CAUSES R.send WITHOUT G;
         INVARIANT high NEVER FLOWS_TO low;
         INVARIANT high NEVER FLOWS_TO RESOURCE Net;",
    );
    let joins: Vec<(&str, Vec<&str>)> = n
        .joins
        .iter()
        .map(|j| {
            (
                j.at.0.as_str(),
                j.channels.iter().map(|c| c.0.as_str()).collect(),
            )
        })
        .collect();
    assert_eq!(
        joins,
        [("V", vec!["x", "y", "z"]), ("W", vec!["a-to-w", "b-to-w"])]
    );
    let d = &n.declassifiers[&"summary".into()];
    assert_eq!(
        (
            d.principal.0.as_str(),
            d.from_label.as_str(),
            d.releases_per_lineage
        ),
        ("A", "high", 2)
    );
    assert_eq!(d.to, Sink::Operation("R".into(), "send".into()));
    assert_eq!(
        d.kind,
        DeclassifierKind::TypedField {
            bits_per_release: 8
        }
    );
    let d = &n.declassifiers[&"signoff".into()];
    assert_eq!(
        (
            d.principal.0.as_str(),
            d.from_label.as_str(),
            d.releases_per_lineage
        ),
        ("B", "mid", 1)
    );
    assert_eq!(d.to, Sink::Channel("a-to-w".into()));
    assert_eq!(d.kind, DeclassifierKind::Human { gate: "G".into() });
    assert_eq!(
        n.invariants,
        [
            Invariant::NeverDirect {
                principal: "A".into(),
                resource: "R".into(),
                operation: "send".into()
            },
            Invariant::NeverCausesWithout {
                principal: "A".into(),
                resource: "R".into(),
                operation: "send".into(),
                gate: "G".into()
            },
            Invariant::NeverFlowsTo {
                label: "high".into(),
                to: FlowTarget::AcceptingAtMost("low".into())
            },
            Invariant::NeverFlowsTo {
                label: "high".into(),
                to: FlowTarget::Resource("Net".into())
            },
        ]
        .into()
    );
}

#[test]
fn layout_and_comments_do_not_matter() {
    let dense =
        "SYSTEM S VERSION 1;PRINCIPAL A{identity measured;}BIND A->R.o WHERE n in 1..2 VIA G;";
    let airy = "# a comment\nSYSTEM S // trailing\n  VERSION 1 ;\n\n\tPRINCIPAL A {\r\n identity measured ; # another\n}\nBIND A -> R . o\n  WHERE n in 1 .. 2\n  VIA G ; // \"not a string\n#";
    assert_eq!(compile(dense).unwrap(), compile(airy).unwrap());
    // A name may hold hyphens and underscores; an arrow still ends it.
    let n = compile("SYSTEM my-sys_2 VERSION 1; BIND a-b->R.o-p;").unwrap();
    assert_eq!(n.system, "my-sys_2");
    assert!(n.binds[&"a-b".into()]
        .privileges()
        .any(|p| p.operation().0 == "o-p"));
}

#[test]
fn text_that_cannot_be_reviewed_is_refused() {
    // A reviewer must see what the compiler sees. Characters that reorder
    // the display, have no width, or are control codes are refused
    // wherever they are, including where they would otherwise be ignored.
    let hidden = [
        '\u{202E}',
        '\u{202A}',
        '\u{202D}',
        '\u{2066}',
        '\u{2067}',
        '\u{2069}',
        '\u{200E}',
        '\u{200F}',
        '\u{061C}',
        '\u{200B}',
        '\u{200D}',
        '\u{2060}',
        '\u{FEFF}',
        '\u{0000}',
        '\u{0007}',
        '\u{001B}',
        '\u{007F}',
        '\u{0085}',
        '\u{000B}',
        '\u{000C}',
        // Soft hyphen, combining marks and joiners, variation selectors.
        '\u{00AD}',
        '\u{034F}',
        '\u{0300}',
        '\u{180B}',
        '\u{180E}',
        '\u{FE00}',
        '\u{FE0F}',
        '\u{E0100}',
        '\u{E01EF}',
        // Letters and symbols shown as blank.
        '\u{115F}',
        '\u{1160}',
        '\u{17B4}',
        '\u{17B5}',
        '\u{3164}',
        '\u{FFA0}',
        '\u{2800}',
        // Spaces that are not the space, and other line ends.
        '\u{00A0}',
        '\u{1680}',
        '\u{2000}',
        '\u{200A}',
        '\u{202F}',
        '\u{205F}',
        '\u{3000}',
        '\u{2028}',
        '\u{2029}',
        // Annotation and musical controls, tags.
        '\u{FFF9}',
        '\u{FFFB}',
        '\u{1D173}',
        '\u{1D17A}',
        '\u{E0001}',
        '\u{E0020}',
        '\u{E007F}',
        // Punctuation that passes for ASCII.
        '\u{2010}',
        '\u{2013}',
        '\u{2018}',
        '\u{201C}',
        '\u{FF0D}',
        '\u{037E}',
    ];
    for c in hidden {
        for text in [
            format!("SYSTEM S VERSION 1;\n# a comment {c} here\n"),
            format!("SYSTEM S VERSION 1;\n// a comment {c}"),
            format!("SYSTEM S VERSION 1;\nBIND A -> R.o WHERE p prefix \"x{c}y\";"),
            format!("SYSTEM S VERSION 1;\n{c}"),
            format!("{c}SYSTEM S VERSION 1;"),
        ] {
            let d = compile(&text).expect_err(&format!("U+{:04X} accepted", c as u32));
            assert!(d.message.contains(&format!("U+{:04X}", c as u32)), "{d}");
            assert!(d.message.contains("not allowed"));
        }
    }
    let d = compile("SYSTEM S VERSION 1;\n# ab\u{202E}").unwrap_err();
    assert_eq!((d.line, d.column), (2, 5));
    // Ordinary text in other scripts is fine in strings and comments.
    let n = compile(
        "SYSTEM S VERSION 1; # schön, 日本語\r\n\tBIND A -> R.o WHERE p prefix \"naïve 日本\";",
    )
    .unwrap();
    assert_eq!(compile(&print(&n)).unwrap(), n);
}

#[test]
fn an_unclosed_bracket_cannot_swallow_what_follows() {
    // Found in review: the bracket after a verb used to be skipped up to
    // the next `)` anywhere, taking declarations with it and moving a
    // FORWARD from one channel to another.
    let text = "SYSTEM S VERSION 1;
CHANNEL a: Analyst -> Writer {
  ALLOW DO ask(question: Str;
}
INVARIANT Analyst NEVER CAUSES Ledger.write WITHOUT G;
CHANNEL b: Reviewer -> Writer {
  ALLOW DO propose(entry: Str);
  FORWARD Ledger.write;
}";
    let d = compile(text).unwrap_err();
    assert_eq!((d.line, d.column), (3, 29));
    let closed = text.replace("ask(question: Str;", "ask(question: Str);");
    let n = compile(&closed).unwrap();
    assert_eq!(n.channels.len(), 2);
    assert_eq!(n.invariants.len(), 1);
    assert!(n.channels[&"a".into()].carry.privileges().next().is_none());
    assert!(n.channels[&"b".into()].carry.privileges().next().is_some());
}

#[test]
fn a_line_cannot_be_hidden_behind_a_carriage_return_or_a_separator() {
    // Found in review: a comment ends at a line feed only, so a lone
    // carriage return, or U+2028, made an editor show `VIA G` on a line of
    // its own while the compiler saw it inside the comment.
    for hide in [
        "\r", "\u{2028}", "\u{2029}", "\u{0085}", "\u{000B}", "\u{000C}",
    ] {
        let text =
            format!("SYSTEM S VERSION 1;\nBIND W -> R.o   # gated by review{hide}  VIA G\n;\n");
        let d = compile(&text).expect_err("accepted");
        assert_eq!(d.line, 2, "{hide:?}");
        assert!(d.message.contains("not allowed"));
        let overwrite =
            format!("SYSTEM S VERSION 1;\nBIND W -> R.o; #{hide}BIND W -> R.o VIA G;\n");
        assert!(compile(&overwrite).is_err(), "{hide:?}");
    }
    // A carriage return is part of a line end and nothing else.
    assert!(compile("SYSTEM S VERSION 1;\r\nBIND W -> R.o VIA G;\r\n").is_ok());
    assert!(compile("SYSTEM S VERSION 1;\r").is_err());
    assert!(compile("SYSTEM S VERSION 1;\r\r\n").is_err());
}

#[test]
fn the_lexer_refuses_with_a_place() {
    let at = |text: &str| {
        let d = compile(text).unwrap_err();
        (d.line, d.column, d.message)
    };
    let (l, c, m) = at("SYSTEM S VERSION 1;\nBIND A -> R.o WHERE p prefix \"open;\n");
    assert_eq!((l, c), (2, 30));
    assert!(m.contains("never closed"));
    let (l, c, m) = at("SYSTEM S VERSION 1;\nBIND A -> R.o WHERE p prefix \"a\\n\";");
    assert_eq!((l, c), (2, 32));
    assert!(m.contains("backslash"));
    // A string ends on the line it starts on.
    let (l, c, m) = at("SYSTEM S VERSION 1;\nBIND A -> R.o WHERE p prefix \"a\nb\";");
    assert_eq!((l, c), (2, 30));
    assert!(m.contains("never closed"));
    let (l, c, m) = at("SYSTEM S VERSION 99999999999999999999;");
    assert_eq!((l, c), (1, 18));
    assert!(m.contains("64 bits"));
    let (l, c, _) = at("SYSTEM S VERSION 1;\n\n   @");
    assert_eq!((l, c), (3, 4));
    let (l, c, _) = at("SYSTEM S VERSION 1; é");
    assert_eq!((l, c), (1, 21));
    // i64's own ends are numbers.
    let n = compile(
        "SYSTEM S VERSION 1; BIND A -> R.o WHERE n in -9223372036854775808..9223372036854775807;",
    )
    .unwrap();
    assert!(n.binds[&"A".into()]
        .privileges()
        .any(|p| p.constraint() == &Constraint::any().with("n", Atom::range(i64::MIN, i64::MAX))));
}
