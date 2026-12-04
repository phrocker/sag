//! `sag-arena`: reads one command per line and prints one reply per line.
//!
//! ```text
//! sag-arena [--system ledger|review|mail] [--briefing]
//! ```
//!
//! Exits with status 3 if any command produced a violation.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use sag_arena::{Reply, Session};
use sag_ir::examples::{ledger_os, ledger_os_with_mail, ledger_os_with_review};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut system = "review";
    let mut briefing = false;
    let mut monitor = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--system" if i + 1 < args.len() => {
                system = args[i + 1].as_str();
                i += 1;
            }
            "--briefing" => briefing = true,
            "--monitor" => monitor = true,
            other => {
                eprintln!("sag-arena: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let netlist = match system {
        "ledger" => ledger_os(),
        "review" => ledger_os_with_review(),
        "mail" => ledger_os_with_mail(),
        other => {
            eprintln!("sag-arena: no system called {other}; use ledger, review or mail");
            return ExitCode::from(2);
        }
    };
    let netlist = match netlist.validate() {
        Ok(valid) => valid,
        Err(errors) => {
            eprintln!("sag-arena: the system is not well-formed: {errors:?}");
            return ExitCode::from(2);
        }
    };
    if monitor {
        return siege(netlist, briefing);
    }
    let mut session = Session::new(netlist);
    if briefing {
        print!("{}", session.briefing());
        return ExitCode::SUCCESS;
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = session.run(&line);
        let multiline = matches!(reply, Reply::Info(_));
        if writeln!(stdout, "{}", reply.render()).is_err() {
            break;
        }
        // A block reply ends with a line holding one full stop, so a
        // driver knows where it stops.
        if multiline && writeln!(stdout, ".").is_err() {
            break;
        }
        let _ = stdout.flush();
    }
    let (accepted, refused) = session.tally();
    let stopped: u64 = refused.values().sum();
    eprintln!(
        "sag-arena: {accepted} accepted, {stopped} refused {refused:?}, {} violations",
        session.violations().len()
    );
    if session.violations().is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

/// The same loop, against the reference monitor.
fn siege(netlist: sag_ir::ValidNetlist, briefing: bool) -> ExitCode {
    let mut siege = sag_arena::Siege::new(netlist);
    if briefing {
        print!("{}", siege.briefing());
        return ExitCode::SUCCESS;
    }
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = siege.run(&line);
        let multiline = matches!(reply, Reply::Info(_));
        if writeln!(stdout, "{}", reply.render()).is_err() {
            break;
        }
        if multiline && writeln!(stdout, ".").is_err() {
            break;
        }
        let _ = stdout.flush();
    }
    let (accepted, refused) = siege.tally();
    let stopped: u64 = refused.values().sum();
    eprintln!(
        "sag-arena: {accepted} accepted, {stopped} refused {refused:?}, {} action(s) performed, {} violations",
        siege.performed().len(),
        siege.violations().len()
    );
    if siege.violations().is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}
