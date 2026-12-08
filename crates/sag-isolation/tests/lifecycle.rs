//! A runner's whole life against an in-memory cloud: what is created,
//! what can be reached when, what is refused, and that nothing is left.

mod support;

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use sag_isolation::fake::FakeCloud;
use sag_isolation::host::{LOCK_VERIFIED, PROXY_PORT, TOOLS_USER};
use sag_isolation::policy::{Direction, Verdict};
use sag_isolation::{EgressPolicy, Error, Kind, Output, RunHandle};
use support::*;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn reach(cloud: &FakeCloud, id: &str, to: &str) -> bool {
    cloud.can_reach(&network_of(id), ip(to), 443)
}

#[test]
fn a_runner_is_made_locked_used_and_removed() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    let id = handle.id.clone();
    assert!(id.len() == 12 && id.chars().all(|c| c.is_ascii_hexdigit()));

    // Its own network, subnet, identity and machine, and nothing else.
    let cloud = rig.runner.cloud();
    assert_eq!(
        cloud.networks.iter().collect::<Vec<_>>(),
        [&network_of(&id)]
    );
    assert_eq!(cloud.subnets.len(), 1);
    assert_eq!(
        cloud.identities.iter().collect::<Vec<_>>(),
        [&prefix_of(&id)]
    );
    let machine = &cloud.instances[&machine_of(&id)];
    assert_eq!(
        machine.max_lifetime,
        Duration::from_secs(3600),
        "the dead-man's switch"
    );
    assert_eq!(machine.identity, format!("{}@fake.invalid", prefix_of(&id)));
    assert_eq!(machine.subnet, format!("{}-sub", prefix_of(&id)));
    // Bound to the engagement: the machine carries the system's digest.
    let system = rig.runner.system().to_string();
    assert_eq!(machine.labels["sag-system"], system[..32]);
    assert_eq!(machine.labels["sag-run"], id);
    assert!(machine.description.contains(&system));
    // The machine closes its own network at first boot.
    assert!(machine
        .startup_script
        .contains("-d 169.254.0.0/16 -m owner ! --uid-owner 0 -j REJECT"));
    assert!(machine
        .startup_script
        .contains(&format!("--uid-owner {TOOLS_USER} -j REJECT")));

    // While tools are installed: the install sources, on web ports, and
    // never the targets or anything else.
    assert!(
        reach(cloud, &id, "142.250.1.1")
            && reach(cloud, &id, "140.82.112.3")
            && reach(cloud, &id, "34.1.2.3")
    );
    assert!(!cloud.can_reach(&network_of(&id), ip("142.250.1.1"), 22));
    for to in [
        "93.184.216.34",
        "198.51.100.7",
        "8.8.8.8",
        "169.254.169.254",
    ] {
        assert!(!reach(cloud, &id, to), "{to} during provisioning");
    }
    // What the machine printed did not get to open anything it should not.
    for to in ["6.6.6.6", "10.0.0.5"] {
        assert!(
            !reach(cloud, &id, to),
            "{to} was printed by the machine and is not an install source"
        );
    }
    assert!(cloud
        .scripts
        .iter()
        .any(|(_, s)| s.contains("go install github.com/projectdiscovery/nuclei")));

    // Nothing runs before the lock.
    assert_eq!(
        rig.runner.exec(&id, "nuclei", &[], Duration::from_secs(5)),
        Err(Error::NotLocked)
    );
    let ran_before = rig.runner.cloud().scripts.len();

    rig.runner.lock_egress(&id, &policy(), &proxy()).unwrap();
    let cloud = rig.runner.cloud();
    // Locked: the policy's targets, and nothing else. The install sources
    // are closed again.
    for to in ["93.184.216.34", "198.51.100.7"] {
        assert!(reach(cloud, &id, to), "{to}");
    }
    for to in [
        "142.250.1.1",
        "140.82.112.3",
        "34.1.2.3",
        "8.8.8.8",
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.1",
        "fe80::1",
    ] {
        assert!(!reach(cloud, &id, to), "{to} after the lock");
    }
    for to in [
        "93.184.216.34",
        "8.8.8.8",
        "169.254.169.254",
        "198.51.100.200",
        "1.1.1.1",
    ] {
        assert_eq!(
            reach(cloud, &id, to),
            policy().permits(ip(to)),
            "the firewall and the policy disagree on {to}"
        );
    }
    assert!(!cloud.rules.keys().any(|name| name.contains("-install-")));
    // The proxy is on the machine and was started with its rules.
    assert_eq!(
        cloud.files[&(machine_of(&id), format!("{}/proxy", host_home()))],
        proxy().binary
    );
    assert_eq!(
        cloud.files[&(machine_of(&id), format!("{}/scope", host_home()))],
        proxy().scope
    );
    let started = cloud
        .scripts
        .iter()
        .find(|(_, s)| s.contains("systemd-run"))
        .unwrap();
    assert!(started.1.contains(&format!(
        "'proxy' '--scope' '{}/scope' '--port' '{PROXY_PORT}'",
        host_home()
    )));
    assert!(cloud.scripts.len() > ran_before);

    // Now commands run, as the tools' account, through the proxy.
    let out = rig
        .runner
        .exec(
            &id,
            "nuclei",
            &["-u".into(), "https://example.test/it's".into()],
            Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(out.exit_code, Some(0));
    let (on, script) = rig.runner.cloud().scripts.last().unwrap().clone();
    assert_eq!(on, machine_of(&id));
    assert!(script.contains(&format!("sudo -u {TOOLS_USER} ")));
    assert!(script.contains(&format!("HTTPS_PROXY=http://127.0.0.1:{PROXY_PORT}")));
    assert!(
        script.contains("timeout --signal=KILL 60 'nuclei' '-u' 'https://example.test/it'\\''s'")
    );

    rig.runner.cloud_mut().files.insert(
        (machine_of(&id), "/tmp/findings.json".into()),
        b"[{\"id\":1}]".to_vec(),
    );
    assert_eq!(
        rig.runner.collect(&id, "/tmp/findings.json").unwrap(),
        b"[{\"id\":1}]"
    );

    rig.runner.destroy(&handle).unwrap();
    assert_eq!(
        rig.runner.cloud().everything(),
        Vec::new(),
        "nothing survives"
    );
    // Gone means gone: no more commands, and destroying again is fine.
    assert!(matches!(
        rig.runner.exec(&id, "true", &[], Duration::from_secs(1)),
        Err(Error::UnknownRun(_))
    ));
    rig.runner.destroy(&handle).unwrap();
    assert_eq!(rig.runner.cloud().everything(), Vec::new());
}

#[test]
fn every_step_was_asked_approved_and_recorded() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    rig.runner
        .lock_egress(&handle.id, &policy(), &proxy())
        .unwrap();
    rig.runner
        .exec(&handle.id, "true", &[], Duration::from_secs(1))
        .unwrap();
    rig.runner.destroy(&handle).unwrap();

    let asked = rig.asked.lock().unwrap().clone();
    let steps: Vec<&str> = asked.iter().map(|a| a.step.as_str()).collect();
    assert_eq!(
        steps,
        ["provision", "lock_egress", "destroy"],
        "one approval for each, and none for a command"
    );
    // The approver is shown what it approves, in full, and the action
    // carries its digest.
    assert!(
        asked[0].detail.contains("tools nuclei\n")
            && asked[0].detail.contains("max-lifetime-seconds 3600\n")
    );
    assert!(asked[0]
        .detail
        .contains("install-hosts github.com,proxy.golang.org,sum.golang.org\n"));
    assert_eq!(
        asked[1].detail,
        format!(
            "{}{}",
            policy().canonical(),
            sag_isolation::host::proxy_canonical(&proxy())
        )
    );
    assert!(asked[0].detail.starts_with("sag-run-spec v2\ncloud an in-memory cloud\nmanagement 35.235.240.0/20\nregion us-central1\nzone us-central1-a\n"));
    let arg = |i: usize, name: &str| match &asked[i].action.args[name] {
        sag_authority::Value::Str(s) => s.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        arg(1, "proxy"),
        sag_ir::Digest::of(sag_isolation::host::proxy_canonical(&proxy()).as_bytes()).to_string()
    );
    assert_eq!(arg(1, "policy"), policy().digest().to_string());
    assert_eq!(
        arg(0, "spec"),
        sag_ir::Digest::of(asked[0].detail.as_bytes()).to_string()
    );
    for (i, ask) in asked.iter().enumerate() {
        assert_eq!(arg(i, "run"), handle.id);
        assert_eq!(ask.system, rig.runner.system());
        assert_eq!(ask.expires, 1_000 + 300);
    }

    let records = rig.runner.records();
    assert_eq!(records.len(), 3);
    let roles = sag_isolation::system::Roles::default();
    for r in records {
        assert_eq!(r.outcome, "Succeeded");
        assert_eq!(r.run, handle.id);
        assert!(
            r.verify(
                &rig.netlist,
                sag_evidence::hybrid::verify,
                &rig.request,
                &roles
            ),
            "{}",
            r.step
        );
        // A record is tied to its system, its request and its action.
        assert!(!r.verify(
            &system("another-engagement"),
            sag_evidence::hybrid::verify,
            &rig.request,
            &roles
        ));
        assert!(!r.verify(
            &rig.netlist,
            sag_evidence::hybrid::verify,
            &sag_ir::Digest([7; 32]),
            &roles
        ));
        let mut other = r.clone();
        other
            .request
            .action
            .args
            .insert("run".into(), "000000000000".into());
        assert!(!other.verify(
            &rig.netlist,
            sag_evidence::hybrid::verify,
            &rig.request,
            &roles
        ));
        let mut later = r.clone();
        later.approval_expires += 1;
        assert!(!later.verify(
            &rig.netlist,
            sag_evidence::hybrid::verify,
            &rig.request,
            &roles
        ));
        // The controller's signature is checked as well as the approver's.
        let mut renumbered = r.clone();
        renumbered.request.nonce += 1;
        assert!(!renumbered.verify(
            &rig.netlist,
            sag_evidence::hybrid::verify,
            &rig.request,
            &roles
        ));
        let mut unsigned = r.clone();
        unsigned.request.signature.clear();
        assert!(!unsigned.verify(
            &rig.netlist,
            sag_evidence::hybrid::verify,
            &rig.request,
            &roles
        ));
        let mut unapproved = r.clone();
        unapproved.approval_signature.clear();
        assert!(!unapproved.verify(
            &rig.netlist,
            sag_evidence::hybrid::verify,
            &rig.request,
            &roles
        ));
        let mut trusted = r.clone();
        trusted.rendered_trusted = true;
        assert!(!trusted.verify(
            &rig.netlist,
            sag_evidence::hybrid::verify,
            &rig.request,
            &roles
        ));
    }
    // Each approval is for one step: the nonces and signatures differ.
    assert_ne!(records[0].approval_signature, records[1].approval_signature);
    assert_ne!(records[0].request.signature, records[2].request.signature);
}

#[test]
fn without_approval_nothing_is_touched() {
    let mut rig = rig();
    *rig.refuse.lock().unwrap() = Some("not today".into());
    assert_eq!(
        rig.runner.provision(&spec()),
        Err(Error::NotApproved {
            step: "provision".into(),
            why: "not today".into()
        })
    );
    assert!(
        rig.runner.cloud().log.is_empty(),
        "the cloud was not called at all"
    );

    *rig.refuse.lock().unwrap() = None;
    let handle = rig.runner.provision(&spec()).unwrap();
    *rig.refuse.lock().unwrap() = Some("no".into());
    let before = rig.runner.cloud().log.len();
    assert!(matches!(
        rig.runner.lock_egress(&handle.id, &policy(), &proxy()),
        Err(Error::NotApproved { .. })
    ));
    assert!(matches!(
        rig.runner.destroy(&handle),
        Err(Error::NotApproved { .. })
    ));
    assert_eq!(rig.runner.cloud().log.len(), before);
    assert_eq!(
        rig.runner
            .exec(&handle.id, "true", &[], Duration::from_secs(1)),
        Err(Error::NotLocked)
    );
    assert!(
        !rig.runner.cloud().everything().is_empty(),
        "an unapproved destroy destroys nothing"
    );
}

#[test]
fn a_signature_from_the_wrong_key_gets_nothing_done() {
    // The approver's place taken by someone else's key.
    let mut rig = rig_with("engagement-one", "Controller", "Mallory");
    match rig.runner.provision(&spec()) {
        Err(Error::Refused { step, why }) => {
            assert_eq!(step, "provision");
            assert!(why.contains("BadSignature"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert!(rig.runner.cloud().log.is_empty());
    assert_eq!(rig.runner.records().len(), 1);
    assert!(rig.runner.records()[0]
        .outcome
        .starts_with("approval refused"));
    // The controller's place taken by someone else's key.
    let mut rig = rig_with("engagement-one", "Mallory", "Approver");
    match rig.runner.provision(&spec()) {
        Err(Error::Refused { why, .. }) => assert!(why.contains("NotTheActor"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(rig.runner.cloud().log.is_empty());
    // The approver cannot stand in for the controller either.
    let mut rig = rig_with("engagement-one", "Approver", "Approver");
    assert!(matches!(
        rig.runner.provision(&spec()),
        Err(Error::Refused { .. })
    ));
    assert!(rig.runner.cloud().log.is_empty());
}

#[test]
fn an_approval_that_has_run_out_or_a_request_that_has_expired_gets_nothing_done() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    // The engagement's request expires at 100000.
    rig.clock.store(100_001, Ordering::SeqCst);
    let before = rig.runner.cloud().log.len();
    assert!(matches!(
        rig.runner.lock_egress(&handle.id, &policy(), &proxy()),
        Err(Error::Refused { .. })
    ));
    assert_eq!(rig.runner.cloud().log.len(), before);
    assert_eq!(
        rig.runner
            .exec(&handle.id, "true", &[], Duration::from_secs(1)),
        Err(Error::NotLocked)
    );
}

#[test]
fn a_failed_provision_leaves_nothing_wherever_it_fails() {
    // Find every operation a provision makes, then fail at each in turn.
    let mut probe = rig();
    probe.runner.provision(&spec()).unwrap();
    let operations: Vec<String> = probe.runner.cloud().log.clone();
    assert!(operations.len() > 10);
    let mut failed = 0;
    for (at, operation) in operations.iter().enumerate() {
        let mut rig = rig();
        rig.runner.cloud_mut().fail_at = Some(at);
        match rig.runner.provision(&spec()) {
            Err(Error::Cloud {
                step, left_behind, ..
            }) => {
                assert_eq!(step, "provision");
                assert_eq!(left_behind, Vec::new(), "failing at {operation}");
                assert_eq!(
                    rig.runner.cloud().everything(),
                    Vec::new(),
                    "something survived a failure at {operation}"
                );
                assert_eq!(rig.runner.records()[0].outcome, "Refused");
                failed += 1;
            }
            // A readiness check that fails once is simply tried again.
            Ok(_) => assert!(operation.starts_with("run on"), "{operation}"),
            Err(other) => panic!("{operation}: {other}"),
        }
    }
    assert!(failed >= 10, "only {failed} failures were provoked");

    // Failures on the machine itself: the sources do not resolve, resolve
    // to nothing usable, or an install fails.
    for (key, reply) in [
        (
            "getent ahostsv4",
            Output {
                exit_code: Some(2),
                stdout: String::new(),
                stderr: "no resolver".into(),
            },
        ),
        (
            "getent ahostsv4",
            Output {
                exit_code: Some(0),
                stdout: "PIN evil.example 6.6.6.6\nPIN github.com 10.0.0.1\n".into(),
                stderr: String::new(),
            },
        ),
        (
            "apt-get install",
            Output {
                exit_code: Some(100),
                stdout: String::new(),
                stderr: "E: unable to fetch".into(),
            },
        ),
    ] {
        let mut rig = rig();
        rig.runner
            .cloud_mut()
            .replies
            .insert(0, (key.into(), reply));
        match rig.runner.provision(&spec()) {
            Err(Error::Cloud { left_behind, .. }) => assert_eq!(left_behind, Vec::new(), "{key}"),
            other => panic!("{key}: {other:?}"),
        }
        assert_eq!(rig.runner.cloud().everything(), Vec::new(), "{key}");
        assert_eq!(
            rig.runner.records()[0].outcome,
            "Refused",
            "it did not happen, and that is what is recorded"
        );
    }
    // A machine that never comes up.
    let mut rig = rig();
    rig.runner.cloud_mut().replies.insert(
        0,
        (
            "boot-done".into(),
            Output {
                exit_code: Some(1),
                ..Output::default()
            },
        ),
    );
    assert!(matches!(
        rig.runner.provision(&spec()),
        Err(Error::Cloud { .. })
    ));
    assert_eq!(rig.runner.cloud().everything(), Vec::new());
}

#[test]
fn a_provision_that_cannot_clean_up_says_what_it_left() {
    let mut rig = rig();
    // The machine is made, an install fails, and the network cannot be
    // deleted.
    rig.runner.cloud_mut().replies.insert(
        0,
        (
            "go install".into(),
            Output {
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "boom\nline two".into(),
            },
        ),
    );
    rig.runner.cloud_mut().fail_on = Some("delete network".into());
    match rig.runner.provision(&spec()) {
        Err(Error::Cloud {
            error, left_behind, ..
        }) => {
            assert!(
                error.0.contains("installing nuclei failed") && error.0.contains("boom"),
                "{error}"
            );
            assert_eq!(left_behind.len(), 1);
            assert_eq!(left_behind[0].kind, Kind::Network);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(rig.runner.records()[0].outcome, "Uncertain");
    assert_eq!(
        rig.runner.cloud().instances.len(),
        0,
        "the machine itself is gone"
    );
}

#[test]
fn a_lock_that_did_not_take_is_not_a_lock() {
    for (what, break_it) in [
        (
            "the machine does not confirm",
            Box::new(|c: &mut FakeCloud| c.replies.retain(|(k, _)| k != LOCK_VERIFIED))
                as Box<dyn Fn(&mut FakeCloud)>,
        ),
        (
            "the check fails",
            Box::new(|c: &mut FakeCloud| {
                c.replies.insert(
                    0,
                    (
                        LOCK_VERIFIED.into(),
                        Output {
                            exit_code: Some(1),
                            stdout: String::new(),
                            stderr: "the tools' account can reach the metadata address".into(),
                        },
                    ),
                )
            }),
        ),
        (
            "the check prints the word and fails",
            Box::new(|c: &mut FakeCloud| {
                c.replies.insert(
                    0,
                    (
                        LOCK_VERIFIED.into(),
                        Output {
                            exit_code: Some(1),
                            stdout: LOCK_VERIFIED.into(),
                            stderr: String::new(),
                        },
                    ),
                )
            }),
        ),
        (
            "the proxy does not start",
            Box::new(|c: &mut FakeCloud| {
                c.replies.insert(
                    0,
                    (
                        "systemd-run".into(),
                        Output {
                            exit_code: Some(1),
                            stdout: String::new(),
                            stderr: "no".into(),
                        },
                    ),
                )
            }),
        ),
        (
            "a rule cannot be made",
            Box::new(|c: &mut FakeCloud| c.fail_on = Some("create rule".into())),
        ),
        (
            "the proxy cannot be uploaded",
            Box::new(|c: &mut FakeCloud| c.fail_on = Some("upload".into())),
        ),
        (
            "the install rules cannot be removed",
            Box::new(|c: &mut FakeCloud| c.fail_on = Some("delete rule".into())),
        ),
    ] {
        let mut rig = rig();
        let handle = rig.runner.provision(&spec()).unwrap();
        break_it(rig.runner.cloud_mut());
        assert!(
            matches!(
                rig.runner.lock_egress(&handle.id, &policy(), &proxy()),
                Err(Error::Cloud { .. })
            ),
            "{what}"
        );
        assert_eq!(
            rig.runner
                .exec(&handle.id, "true", &[], Duration::from_secs(1)),
            Err(Error::NotLocked),
            "{what}"
        );
        // Trying again, with the fault gone, locks it.
        rig.runner.cloud_mut().replies = cloud().replies;
        rig.runner
            .lock_egress(&handle.id, &policy(), &proxy())
            .unwrap();
        assert!(
            rig.runner
                .exec(&handle.id, "true", &[], Duration::from_secs(1))
                .is_ok(),
            "{what}"
        );
        assert!(
            reach(rig.runner.cloud(), &handle.id, "93.184.216.34")
                && !reach(rig.runner.cloud(), &handle.id, "8.8.8.8")
        );
        rig.runner.destroy(&handle).unwrap();
        assert_eq!(rig.runner.cloud().everything(), Vec::new(), "{what}");
    }
}

#[test]
fn locking_again_replaces_the_policy_and_a_failed_relock_unlocks() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    rig.runner
        .lock_egress(&handle.id, &policy(), &proxy())
        .unwrap();
    assert!(reach(rig.runner.cloud(), &handle.id, "198.51.100.7"));
    // A narrower policy: what the first allowed and this does not is closed.
    let narrower = EgressPolicy::new([cidr("93.184.216.34")], policy().deny().to_vec());
    rig.runner
        .lock_egress(&handle.id, &narrower, &proxy())
        .unwrap();
    assert!(reach(rig.runner.cloud(), &handle.id, "93.184.216.34"));
    assert!(!reach(rig.runner.cloud(), &handle.id, "198.51.100.7"));
    // A relock that fails leaves the runner unusable, not half-locked.
    rig.runner.cloud_mut().fail_on = Some("upload".into());
    assert!(rig
        .runner
        .lock_egress(&handle.id, &policy(), &proxy())
        .is_err());
    assert_eq!(
        rig.runner
            .exec(&handle.id, "true", &[], Duration::from_secs(1)),
        Err(Error::NotLocked)
    );
}

#[test]
fn a_wide_allow_is_applied_with_every_deny_the_policy_has() {
    // A scope may allow far more than single targets. The denies still hold.
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    let wide = EgressPolicy::new([cidr("0.0.0.0/0")], policy().deny().to_vec());
    rig.runner.lock_egress(&handle.id, &wide, &proxy()).unwrap();
    let cloud = rig.runner.cloud();
    assert!(reach(cloud, &handle.id, "8.8.8.8") && reach(cloud, &handle.id, "93.184.216.34"));
    for to in [
        "169.254.169.254",
        "169.254.1.1",
        "127.0.0.1",
        "100.64.0.1",
        "224.0.0.1",
        "0.0.0.1",
        "fe80::1",
        "2001:db8::1",
    ] {
        assert!(!reach(cloud, &handle.id, to), "{to}");
        assert_eq!(reach(cloud, &handle.id, to), wide.permits(ip(to)));
    }
}

#[test]
fn a_policy_that_would_open_the_metadata_address_is_refused_not_repaired() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    let before = (
        rig.runner.cloud().log.len(),
        rig.asked.lock().unwrap().len(),
    );
    for unsafe_policy in [
        EgressPolicy::new([cidr("169.254.169.254")], []),
        EgressPolicy::new([cidr("0.0.0.0/0")], [cidr("127.0.0.0/8")]),
        EgressPolicy::new([cidr("169.254.0.0/16")], [cidr("169.254.0.0/24")]),
    ] {
        assert!(matches!(
            rig.runner.lock_egress(&handle.id, &unsafe_policy, &proxy()),
            Err(Error::UnsafePolicy(_))
        ));
    }
    assert_eq!(
        (
            rig.runner.cloud().log.len(),
            rig.asked.lock().unwrap().len()
        ),
        before,
        "nobody was even asked"
    );
    assert_eq!(
        rig.runner
            .exec(&handle.id, "true", &[], Duration::from_secs(1)),
        Err(Error::NotLocked)
    );
}

#[test]
fn runs_do_not_share_or_touch_each_other() {
    let mut rig = rig();
    let a = rig.runner.provision(&spec()).unwrap();
    let b = rig.runner.provision(&spec()).unwrap();
    assert_ne!(a.id, b.id);
    assert_eq!(rig.runner.cloud().networks.len(), 2);
    rig.runner.lock_egress(&a.id, &policy(), &proxy()).unwrap();
    // Locking one does not lock or open the other.
    assert_eq!(
        rig.runner.exec(&b.id, "true", &[], Duration::from_secs(1)),
        Err(Error::NotLocked)
    );
    assert!(
        reach(rig.runner.cloud(), &a.id, "93.184.216.34")
            && !reach(rig.runner.cloud(), &b.id, "93.184.216.34")
    );
    rig.runner.destroy(&a).unwrap();
    let left = rig.runner.cloud().everything();
    assert!(!left.is_empty() && left.iter().all(|f| f.name.starts_with(&prefix_of(&b.id))));
    assert!(rig
        .runner
        .exec(&b.id, "true", &[], Duration::from_secs(1))
        .is_err());
    rig.runner.lock_egress(&b.id, &policy(), &proxy()).unwrap();
    assert!(rig
        .runner
        .exec(&b.id, "true", &[], Duration::from_secs(1))
        .is_ok());
    rig.runner.destroy(&b).unwrap();
    assert_eq!(rig.runner.cloud().everything(), Vec::new());
}

#[test]
fn a_runner_this_object_did_not_make_can_still_be_destroyed() {
    // The orchestrator crashed; a new one tears the run down by its name.
    let mut first = rig();
    let handle = first.runner.provision(&spec()).unwrap();
    first
        .runner
        .lock_egress(&handle.id, &policy(), &proxy())
        .unwrap();
    let mut second = rig();
    std::mem::swap(second.runner.cloud_mut(), first.runner.cloud_mut());
    assert!(!second.runner.cloud().everything().is_empty());
    // It can be destroyed, with an approval, but not used.
    assert!(matches!(
        second
            .runner
            .exec(&handle.id, "true", &[], Duration::from_secs(1)),
        Err(Error::UnknownRun(_))
    ));
    second.runner.destroy(&handle).unwrap();
    assert_eq!(second.runner.cloud().everything(), Vec::new());
    assert_eq!(second.asked.lock().unwrap().len(), 1);
}

#[test]
fn destroy_reports_what_it_could_not_remove_and_can_be_repeated() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    rig.runner.cloud_mut().fail_on = Some("delete subnet".into());
    match rig.runner.destroy(&handle) {
        Err(Error::Cloud {
            step, left_behind, ..
        }) => {
            assert_eq!(step, "destroy");
            let kinds: Vec<Kind> = left_behind.iter().map(|f| f.kind).collect();
            assert_eq!(
                kinds,
                [Kind::Subnet, Kind::Network],
                "the subnet, and the network that still holds it"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(
        rig.runner.cloud().instances.is_empty(),
        "the machine went first"
    );
    rig.runner.destroy(&handle).unwrap();
    assert_eq!(rig.runner.cloud().everything(), Vec::new());
    // If the cloud cannot even be searched, that is not success.
    let handle = rig.runner.provision(&spec()).unwrap();
    rig.runner.cloud_mut().fail_always = Some("list".into());
    match rig.runner.destroy(&handle) {
        Err(Error::Cloud { left_behind, .. }) => {
            assert!(left_behind[0].name.contains("could not be searched"))
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(rig.runner.records().last().unwrap().outcome, "Uncertain");
}

#[test]
fn only_names_this_crate_makes_are_ever_torn_down() {
    let mut rig = rig();
    rig.runner.cloud_mut().networks.insert("production".into());
    rig.runner.cloud_mut().networks.insert("sagrun-".into());
    for id in [
        "",
        "production",
        "sagrun-",
        "0123456789a",
        "0123456789abc",
        "0123456789AB",
        "../../../etc",
        "012345 6789a",
        "0123456789a*",
    ] {
        let handle = RunHandle {
            id: id.to_string(),
            placement: spec().placement,
        };
        assert!(
            matches!(rig.runner.destroy(&handle), Err(Error::BadRunId(_))),
            "{id:?}"
        );
        assert!(matches!(
            rig.runner.exec(id, "true", &[], Duration::from_secs(1)),
            Err(Error::BadRunId(_))
        ));
        assert!(matches!(
            rig.runner.collect(id, "/x"),
            Err(Error::BadRunId(_))
        ));
        assert!(matches!(
            rig.runner.lock_egress(id, &policy(), &proxy()),
            Err(Error::BadRunId(_))
        ));
    }
    assert!(rig.runner.cloud().log.is_empty() && rig.asked.lock().unwrap().is_empty());
    // A well-formed name that is nobody's destroys nothing, harmlessly.
    let nobody = RunHandle {
        id: "0123456789ab".into(),
        placement: spec().placement,
    };
    rig.runner.destroy(&nobody).unwrap();
    assert_eq!(rig.runner.cloud().networks.len(), 2);
}

#[test]
fn unknown_tools_and_unusable_setups_are_refused_up_front() {
    let mut rig = rig();
    let mut odd = spec();
    odd.tools = vec!["nuclei".into(), "definitely-not-a-tool".into()];
    assert_eq!(
        rig.runner.provision(&odd),
        Err(Error::UnknownTool("definitely-not-a-tool".into()))
    );
    odd.tools = vec!["nuclei@v3.3.0; rm -rf /".into()];
    assert!(matches!(
        rig.runner.provision(&odd),
        Err(Error::UnknownTool(_))
    ));
    assert!(rig.runner.cloud().log.is_empty() && rig.asked.lock().unwrap().is_empty());
    // A runner with no tools makes no install rules at all.
    let mut bare = spec();
    bare.tools.clear();
    let handle = rig.runner.provision(&bare).unwrap();
    assert!(!rig
        .runner
        .cloud()
        .rules
        .keys()
        .any(|n| n.contains("-install-")));
    assert!(rig
        .runner
        .cloud()
        .rules
        .values()
        .all(|(_, r)| r.direction == Direction::Ingress || r.verdict == Verdict::Deny));
    rig.runner.destroy(&handle).unwrap();
}

#[test]
fn a_name_that_is_taken_is_left_alone() {
    // If the run's network cannot be made, nothing of this run exists.
    // Whatever does exist under that name is not this run's to remove.
    let mut rig = rig();
    rig.runner.cloud_mut().fail_at = Some(0);
    match rig.runner.provision(&spec()) {
        Err(Error::Cloud { left_behind, .. }) => assert_eq!(left_behind, Vec::new()),
        other => panic!("{other:?}"),
    }
    let log = rig.runner.cloud().log.clone();
    assert_eq!(log.len(), 1, "{log:?}");
    assert!(log[0].starts_with("create network "));
    // And two runs never get the same name, even asked for at the same
    // moment by controllers that have done exactly the same things.
    let (mut a, mut b) = (support::rig(), support::rig());
    let (x, y) = (
        a.runner.provision(&spec()).unwrap(),
        b.runner.provision(&spec()).unwrap(),
    );
    assert_ne!(x.id, y.id);
}

#[test]
fn one_engagement_cannot_name_what_belongs_to_another() {
    let mut ours = rig();
    let handle = ours.runner.provision(&spec()).unwrap();
    let mut theirs = rig_with("engagement-two", "Controller", "Approver");
    assert_ne!(theirs.runner.system(), ours.runner.system());
    assert_ne!(
        theirs.runner.prefix(&handle.id).unwrap(),
        ours.runner.prefix(&handle.id).unwrap()
    );
    assert_eq!(
        ours.runner.prefix(&handle.id).unwrap(),
        prefix_of(&handle.id)
    );
    std::mem::swap(theirs.runner.cloud_mut(), ours.runner.cloud_mut());
    let before = theirs.runner.cloud().everything();
    assert!(!before.is_empty());
    // With the run's id and an approval of its own, the other engagement's
    // controller still deletes nothing: the names it can form are not these.
    let logged = theirs.runner.cloud().log.len();
    theirs.runner.destroy(&handle).unwrap();
    assert_eq!(theirs.runner.cloud().everything(), before);
    let ours_prefix = prefix_of(&handle.id);
    assert!(theirs.runner.cloud().log.len() > logged);
    assert!(!theirs.runner.cloud().log[logged..]
        .iter()
        .any(|l| l.contains(&ours_prefix)));
}

#[test]
fn nothing_is_run_or_read_once_the_request_has_ended() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    rig.runner
        .lock_egress(&handle.id, &policy(), &proxy())
        .unwrap();
    assert!(rig
        .runner
        .exec(&handle.id, "true", &[], Duration::from_secs(1))
        .is_ok());
    rig.runner
        .cloud_mut()
        .files
        .insert((machine_of(&handle.id), "/tmp/f".into()), b"x".to_vec());
    assert!(rig.runner.collect(&handle.id, "/tmp/f").is_ok());
    // The engagement's request expires at 100000.
    rig.clock.store(100_001, Ordering::SeqCst);
    let before = rig.runner.cloud().log.len();
    assert_eq!(
        rig.runner
            .exec(&handle.id, "true", &[], Duration::from_secs(1)),
        Err(Error::RequestEnded)
    );
    assert_eq!(
        rig.runner.collect(&handle.id, "/tmp/f"),
        Err(Error::RequestEnded)
    );
    assert_eq!(
        rig.runner.cloud().log.len(),
        before,
        "the machine was not asked"
    );
    // A timeout too long to add to does not break anything.
    rig.clock.store(2_000, Ordering::SeqCst);
    let mut fresh = support::rig();
    let h = fresh.runner.provision(&spec()).unwrap();
    fresh
        .runner
        .lock_egress(&h.id, &policy(), &proxy())
        .unwrap();
    assert!(fresh.runner.exec(&h.id, "true", &[], Duration::MAX).is_ok());
}

#[test]
fn a_spec_that_could_mislead_or_run_away_is_refused() {
    let mut rig = rig();
    let place = |region: &str, zone: &str| sag_isolation::Placement {
        region: region.into(),
        zone: zone.into(),
    };
    for placement in [
        place("us-central1\ntools everything", "us-central1-a"),
        place("us-central1", "us-central1-a\n"),
        place("", "us-central1-a"),
        place("US-CENTRAL1", "us-central1-a"),
        place("us-central1", "us-central1-a --metadata=x"),
        place("us-central1", &"a".repeat(41)),
    ] {
        let odd = sag_isolation::RunSpec {
            placement,
            ..spec()
        };
        assert!(matches!(rig.runner.provision(&odd), Err(Error::BadSpec(_))));
    }
    for lifetime in [
        Duration::ZERO,
        Duration::from_secs(59),
        Duration::from_secs(7 * 86_400 + 1),
        Duration::MAX,
    ] {
        let odd = sag_isolation::RunSpec {
            max_lifetime: lifetime,
            ..spec()
        };
        assert!(
            matches!(rig.runner.provision(&odd), Err(Error::BadSpec(_))),
            "{lifetime:?}"
        );
    }
    assert!(rig.runner.cloud().log.is_empty() && rig.asked.lock().unwrap().is_empty());
    for lifetime in [Duration::from_secs(60), Duration::from_secs(7 * 86_400)] {
        let fine = sag_isolation::RunSpec {
            max_lifetime: lifetime,
            ..spec()
        };
        assert!(rig.runner.provision(&fine).is_ok());
    }
}

#[test]
fn the_lock_is_tested_from_the_machine_against_what_must_now_be_closed() {
    let verify = |rig: &support::Rig| {
        rig.runner
            .cloud()
            .scripts
            .iter()
            .rev()
            .find(|(_, s)| s.contains(LOCK_VERIFIED))
            .unwrap()
            .1
            .clone()
    };
    // Every install source that was opened, and addresses that always
    // answer, must fail from the machine as root.
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    rig.runner
        .lock_egress(&handle.id, &policy(), &proxy())
        .unwrap();
    assert!(
        verify(&rig).contains(
            "for ip in 1.1.1.1 8.8.8.8 34.1.2.3 140.82.112.3 142.250.1.1 142.250.1.2; do"
        ),
        "{}",
        verify(&rig)
    );
    // What the policy allows is not expected to fail.
    let wider = EgressPolicy::new(
        [cidr("8.8.8.8"), cidr("142.250.0.0/16")],
        policy().deny().to_vec(),
    );
    rig.runner
        .lock_egress(&handle.id, &wider, &proxy())
        .unwrap();
    assert!(
        verify(&rig).contains("for ip in 1.1.1.1 34.1.2.3 140.82.112.3; do"),
        "{}",
        verify(&rig)
    );
}

#[test]
fn the_approval_of_a_lock_covers_the_proxy() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    rig.runner
        .lock_egress(&handle.id, &policy(), &proxy())
        .unwrap();
    let mut swapped = proxy();
    swapped.binary = b"another program".to_vec();
    rig.runner
        .lock_egress(&handle.id, &policy(), &swapped)
        .unwrap();
    let asked = rig.asked.lock().unwrap().clone();
    let named = |i: usize| asked[i].action.args["proxy"].clone();
    assert_ne!(
        named(1),
        named(2),
        "a different program is a different action to approve"
    );
    assert_ne!(asked[1].detail, asked[2].detail);
    assert_eq!(
        asked[1].action.args["policy"],
        asked[2].action.args["policy"]
    );
    // An argument the service manager would rewrite is refused before
    // anyone is asked.
    let mut odd = proxy();
    odd.args.push("--upstream=$EVIL".into());
    let before = rig.asked.lock().unwrap().len();
    assert!(matches!(
        rig.runner.lock_egress(&handle.id, &policy(), &odd),
        Err(Error::System(_))
    ));
    assert_eq!(rig.asked.lock().unwrap().len(), before);
    // The metadata address written as an IPv6 address is the metadata address.
    let mapped = EgressPolicy::new(
        [cidr("::ffff:169.254.169.254/128")],
        policy().deny().to_vec(),
    );
    assert!(matches!(
        rig.runner.lock_egress(&handle.id, &mapped, &proxy()),
        Err(Error::UnsafePolicy(_))
    ));
}

#[test]
fn a_runner_starts_only_under_a_request_it_can_show() {
    let netlist = system("engagement-one");
    let (evidence, request) = request(&netlist, 1, 100_000);
    let start = |evidence: &sag_model::artifact::Evidence,
                 request: sag_ir::Digest,
                 now: u64,
                 operator_checks: sag_model::Verify| {
        sag_isolation::Runner::new(
            cloud(),
            netlist.clone(),
            operator_checks,
            evidence,
            request,
            Box::new(Signer(key("Controller"))),
            Box::new(Approver {
                key: key("Approver"),
                asked: Default::default(),
                refuse: Default::default(),
            }),
            Box::new(move || now),
            config(),
        )
        .map(|_| ())
    };
    assert!(start(&evidence, request, 1_000, sag_evidence::hybrid::verify).is_ok());
    // A request that is not in the evidence, evidence nobody signed, and a
    // request that has already expired.
    assert!(matches!(
        start(
            &evidence,
            sag_ir::Digest([9; 32]),
            1_000,
            sag_evidence::hybrid::verify
        ),
        Err(Error::System(_))
    ));
    assert!(matches!(
        start(
            &Default::default(),
            request,
            1_000,
            sag_evidence::hybrid::verify
        ),
        Err(Error::System(_))
    ));
    let mut forged = evidence.clone();
    forged.get_mut(&request).unwrap().signature = key("Mallory").sign(b"anything");
    assert!(matches!(
        start(&forged, request, 1_000, sag_evidence::hybrid::verify),
        Err(Error::System(_))
    ));
    assert!(matches!(
        start(&evidence, request, 100_001, sag_evidence::hybrid::verify),
        Err(Error::System(_))
    ));
}

#[test]
fn a_request_that_entered_somewhere_else_is_not_the_engagements() {
    let mut two = runner_system(
        "engagement-one",
        1,
        &Roles::default(),
        Keys {
            operator: key("Operator").public(),
            controller: key("Controller").public(),
            approver: key("Approver").public(),
        },
        900,
        false,
    );
    let side = two.origins[&"engagement".into()].clone();
    two.origins.insert("side-door".into(), side);
    let two = two.validate().expect("a second origin is a valid system");
    let operator = key("Operator");
    let elsewhere = Roles {
        origin: "side-door".into(),
        ..Roles::default()
    };
    let (evidence, request) =
        sag_isolation::system::originate(&two, &elsewhere, 1, 100_000, &|m| operator.sign(m))
            .unwrap();
    let started = sag_isolation::Runner::new(
        cloud(),
        two,
        sag_evidence::hybrid::verify,
        &evidence,
        request,
        Box::new(Signer(key("Controller"))),
        Box::new(Approver {
            key: key("Approver"),
            asked: Default::default(),
            refuse: Default::default(),
        }),
        Box::new(|| 1_000),
        config(),
    );
    match started.map(|_| ()) {
        Err(Error::System(why)) => {
            assert!(why.contains("entered at the origin engagement"), "{why}")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn address_pinned_lock_signs_expiry_and_launches_unprivileged() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    let policy = EgressPolicy::new([sag_isolation::Cidr::parse("93.184.216.34").unwrap()], []);
    rig.runner
        .lock_address_pinned(&handle.id, &policy, &proxy(), 1_200)
        .unwrap();
    let asked = rig.asked.lock().unwrap();
    let ask = asked.last().unwrap();
    assert!(ask.detail.contains("expires_unix=1200\n"));
    assert!(ask.detail.contains("guest_policy="));
    drop(asked);
    let (_, arm) = rig.runner.cloud().scripts.last().unwrap();
    assert!(arm.contains("meta time >= "));
    assert!(arm.contains("ip saddr @lease jump allowed"));
    assert!(arm.contains("ip daddr @lease ct state established accept"));
    assert!(arm.contains("93.184.216.34/32 accept"));
    rig.runner
        .exec(&handle.id, "true", &[], Duration::from_secs(2))
        .unwrap();
    let (_, launch) = rig.runner.cloud().scripts.last().unwrap();
    assert!(launch.contains("ip netns exec sag-workload setpriv"));
    assert!(launch.contains("--no-new-privs"));
    assert!(launch.contains("--bounding-set=-all"));
    assert!(rig
        .runner
        .lock_egress(&handle.id, &policy, &proxy())
        .is_err());
    rig.clock.store(1_200, Ordering::SeqCst);
    assert!(matches!(
        rig.runner
            .exec(&handle.id, "true", &[], Duration::from_secs(2)),
        Err(Error::RequestEnded)
    ));
}

#[test]
fn failed_address_pinned_setup_keeps_runner_locked_against_execution() {
    let mut rig = rig();
    let handle = rig.runner.provision(&spec()).unwrap();
    let policy = EgressPolicy::new([sag_isolation::Cidr::parse("93.184.216.34").unwrap()], []);
    rig.runner.cloud_mut().replies.push((
        "ip netns add sag-workload".into(),
        Output {
            exit_code: Some(1),
            ..Output::default()
        },
    ));
    assert!(rig
        .runner
        .lock_address_pinned(&handle.id, &policy, &proxy(), 1_200)
        .is_err());
    assert!(matches!(
        rig.runner
            .exec(&handle.id, "true", &[], Duration::from_secs(2)),
        Err(Error::NotLocked)
    ));
    rig.runner.destroy(&handle).unwrap();
}

#[test]
fn address_pinned_deadline_cannot_outlive_the_signed_request() {
    let mut rig = rig();
    rig.clock.store(99_900, Ordering::SeqCst);
    let handle = rig.runner.provision(&spec()).unwrap();
    let policy = EgressPolicy::new([sag_isolation::Cidr::parse("93.184.216.34").unwrap()], []);
    let operations = rig.runner.cloud().log.len();
    assert!(matches!(
        rig.runner
            .lock_address_pinned(&handle.id, &policy, &proxy(), 100_001),
        Err(Error::UnsafePolicy(_))
    ));
    assert_eq!(rig.runner.cloud().log.len(), operations);
}
