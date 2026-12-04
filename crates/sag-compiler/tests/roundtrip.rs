//! The language and the netlist agree: what is printed compiles back to
//! the same netlist, and the example text is the example netlist.

use sag_compiler::{compile, print};
use sag_ir::examples::{ledger_os, ledger_os_with_mail, ledger_os_with_review};
use sag_ir::Netlist;

fn examples() -> Vec<(&'static str, Netlist)> {
    vec![
        ("ledger", ledger_os()),
        ("review", ledger_os_with_review()),
        ("mail", ledger_os_with_mail()),
    ]
}

#[test]
fn what_is_printed_compiles_back_to_the_same_netlist() {
    for (name, n) in examples() {
        let text = print(&n);
        let back = compile(&text).unwrap_or_else(|d| panic!("{name}: {d}\n{text}"));
        assert_eq!(back, n, "{name}");
        assert_eq!(print(&back), text, "{name}: printing is stable");
        assert_eq!(
            back.validate().unwrap().digest(),
            n.clone().validate().unwrap().digest(),
            "{name}"
        );
    }
}

#[test]
fn the_example_file_is_the_example_system_without_its_keys() {
    let text = include_str!("../../../examples/ledger_os.sag");
    let compiled = compile(text).unwrap_or_else(|d| panic!("{d}"));
    let mut expected = ledger_os();
    for p in expected.principals.values_mut() {
        p.key = None;
    }
    assert_eq!(compiled, expected);
}
