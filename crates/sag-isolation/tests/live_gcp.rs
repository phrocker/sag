//! The whole lifecycle against a real Google Cloud project. It creates
//! and destroys real resources, so it is built only with the `live-gcp`
//! feature and runs only when told which project to use:
//!
//! ```sh
//! SAG_GCP_PROJECT=my-project SAG_GCP_REGION=us-central1 \
//!   cargo test -p sag-isolation --features live-gcp --test live_gcp -- --nocapture
//! ```
//!
//! Optional: `SAG_GCP_TOOLS=nuclei` to install tools as well (slower), and
//! `SAG_GCP_TARGET` for the one address the locked runner may reach
//! (default `1.1.1.1`).
#![cfg(feature = "live-gcp")]

mod support;

use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sag_isolation::gcp::{placement, Gcloud, Machine, SystemExec};
use sag_isolation::{Cloud, Config, EgressPolicy, Error, Proxy, RunHandle, RunSpec, Runner};
use support::*;

/// A stand-in for the real proxy: something that listens on the port.
fn stand_in_proxy() -> Proxy {
    Proxy {
        binary: b"#!/bin/bash\nexec python3 -m http.server --bind 127.0.0.1 \"$1\"\n".to_vec(),
        scope: b"# no scope: this stand-in forwards nothing\n".to_vec(),
        args: vec!["{port}".into()],
    }
}

fn steps(
    runner: &mut Runner<Gcloud<SystemExec>>,
    handle: &RunHandle,
    target: &str,
) -> Result<(), String> {
    let id = &handle.id;
    let secs = Duration::from_secs(60);
    let say = |e: Error| e.to_string();
    if runner.exec(id, "true", &[], secs) != Err(Error::NotLocked) {
        return Err("a command ran before the lock".into());
    }
    let policy = EgressPolicy::new([cidr(target)], policy().deny().to_vec());
    runner
        .lock_egress(id, &policy, &stand_in_proxy())
        .map_err(say)?;
    println!("locked to {target}");

    // As the tools' account: the proxy and nothing else.
    let tools = |runner: &mut Runner<Gcloud<SystemExec>>, to: &str| {
        runner.exec(
            id,
            "bash",
            &["-c".into(), format!("exec 3<>/dev/tcp/{to}")],
            Duration::from_secs(8),
        )
    };
    if !tools(runner, "127.0.0.1/3128").map_err(say)?.succeeded() {
        return Err("the tools' account cannot reach the proxy".into());
    }
    for to in [
        "169.254.169.254/80",
        &format!("{target}/443"),
        "8.8.8.8/443",
    ] {
        if tools(runner, to).map_err(say)?.succeeded() {
            return Err(format!("the tools' account reached {to} directly"));
        }
    }
    let who = runner.exec(id, "id", &["-un".into()], secs).map_err(say)?;
    if who.stdout.trim() != "sag-tools" {
        return Err(format!("commands run as {:?}", who.stdout.trim()));
    }

    // As root, which the machine's own rules do not confine: the cloud's
    // firewall alone must let the target through and nothing else.
    let machine = format!("{}-vm", runner.prefix(id).map_err(say)?);
    let mut root = |to: &str| {
        runner
            .cloud_mut()
            .run(
                &machine,
                &handle.placement,
                &format!("timeout 6 bash -c 'exec 3<>/dev/tcp/{to}'"),
                secs,
            )
            .map(|out| out.succeeded())
            .map_err(|e| e.to_string())
    };
    if !root(&format!("{target}/443"))? {
        return Err(format!(
            "the firewall does not let the allowed target {target} through"
        ));
    }
    for to in ["8.8.8.8/443", "140.82.112.3/443", "142.250.1.1/443"] {
        if root(to)? {
            return Err(format!("the firewall let {to} through"));
        }
    }
    // The tools' account cannot resolve a name: DNS is not a way out for it.
    let lookup = runner
        .exec(
            id,
            "getent",
            &["hosts".into(), "example.com".into()],
            Duration::from_secs(10),
        )
        .map_err(say)?;
    if lookup.succeeded() {
        return Err("the tools' account resolved a name".into());
    }
    // Locking again, with the proxy running, works and stays locked.
    runner
        .lock_egress(id, &policy, &stand_in_proxy())
        .map_err(say)?;
    println!("locked a second time");
    // A link to a file the tools' account may not read is not followed.
    runner
        .exec(
            id,
            "ln",
            &[
                "-sf".into(),
                "/etc/shadow".into(),
                "/tmp/sagrun-link".into(),
            ],
            secs,
        )
        .map_err(say)?;
    if runner.collect(id, "/tmp/sagrun-link").is_ok() {
        return Err("a link was collected".into());
    }
    // A file made on the machine comes back byte for byte.
    runner
        .exec(
            id,
            "bash",
            &["-c".into(), "printf 'a\\0b\\n' > /tmp/sagrun-live".into()],
            secs,
        )
        .map_err(say)?;
    if runner.collect(id, "/tmp/sagrun-live").map_err(say)? != b"a\0b\n" {
        return Err("a collected file is not what was written".into());
    }
    Ok(())
}

#[test]
fn a_real_runner_is_made_locked_checked_and_removed() {
    let Ok(project) = std::env::var("SAG_GCP_PROJECT") else {
        println!("SAG_GCP_PROJECT is not set: nothing was run");
        return;
    };
    let region = std::env::var("SAG_GCP_REGION").unwrap_or_else(|_| "us-central1".into());
    let target = std::env::var("SAG_GCP_TARGET").unwrap_or_else(|_| "1.1.1.1".into());
    let tools: Vec<String> = std::env::var("SAG_GCP_TOOLS")
        .map(|t| {
            t.split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let rig = rig();
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let netlist = rig.netlist.clone();
    let (evidence, request) = request(&netlist, now(), now() + 7200);
    rig.clock.store(0, Ordering::SeqCst);
    let mut runner = Runner::new(
        Gcloud::new(&project, Machine::default(), SystemExec),
        netlist,
        sag_evidence::hybrid::verify,
        &evidence,
        request,
        Box::new(Signer(key("Controller"))),
        Box::new(Approver {
            key: key("Approver"),
            asked: rig.asked.clone(),
            refuse: rig.refuse.clone(),
        }),
        Box::new(now),
        Config::gcp(),
    )
    .expect("the runner is set up");

    let spec = RunSpec {
        tools,
        placement: placement(&region).expect("SAG_GCP_REGION is a region or a zone"),
        max_lifetime: Duration::from_secs(1800),
    };
    let handle = runner
        .provision(&spec)
        .unwrap_or_else(|e| panic!("provision: {e}"));
    let name = runner
        .prefix(&handle.id)
        .expect("a run id this runner made");
    println!("provisioned {name} in {}", handle.placement.zone);

    // Whatever happens next, the runner is destroyed before the verdict.
    let outcome = steps(&mut runner, &handle, &target);
    let destroyed = runner.destroy(&handle);
    let left = runner.cloud_mut().list(&name);
    if let Err(e) = &destroyed {
        println!("DESTROY FAILED: {e}\nremove by hand whatever is named {name}");
    }
    outcome.unwrap_or_else(|e| panic!("{e}"));
    destroyed.unwrap_or_else(|e| panic!("destroy: {e}"));
    assert_eq!(
        left.expect("the project can be searched"),
        Vec::new(),
        "nothing survives"
    );
    runner.destroy(&handle).expect("destroying again is fine");
    assert!(runner.records().iter().all(|r| r.outcome == "Succeeded"));
    println!("destroyed; nothing named {name} is left");
}
