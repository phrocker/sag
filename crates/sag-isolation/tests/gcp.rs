//! The Google Cloud backend, as the commands it runs. No account is
//! needed: the commands are recorded, not run.

mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use sag_isolation::gcp::{base64_decode, firewall_args, placement, Exec, Gcloud, Machine};
use sag_isolation::host::{self, pinned, quote, Sources};
use sag_isolation::policy::{baseline, locked};
use sag_isolation::system::{self, check, runner_system, Keys, Roles};
use sag_isolation::{Cloud, CloudError, InstanceSpec, Kind, Output, Placement};
use support::*;

/// Records what would be run, and answers from a script.
#[derive(Default)]
struct Recorder {
    ran: Vec<(Vec<String>, Vec<u8>)>,
    replies: Vec<(String, Output)>,
}

impl Exec for Recorder {
    fn exec(
        &mut self,
        argv: &[String],
        stdin: &[u8],
        _timeout: Duration,
    ) -> Result<Output, CloudError> {
        self.ran.push((argv.to_vec(), stdin.to_vec()));
        let line = argv.join(" ");
        let reply = self
            .replies
            .iter()
            .find(|(key, _)| line.contains(key.as_str()))
            .map(|(_, o)| o.clone());
        Ok(reply.unwrap_or(Output {
            exit_code: Some(0),
            ..Output::default()
        }))
    }
}

fn gcloud() -> Gcloud<Recorder> {
    Gcloud::new("my-project", Machine::default(), Recorder::default())
}

fn last(g: &Gcloud<Recorder>) -> String {
    g.exec().ran.last().unwrap().0.join(" ")
}

fn place() -> Placement {
    Placement {
        region: "us-central1".into(),
        zone: "us-central1-b".into(),
    }
}

#[test]
fn every_command_names_the_project_and_never_prompts() {
    let mut g = gcloud();
    g.create_network("sagrun-0123456789ab-net", "SAG runner")
        .unwrap();
    assert_eq!(
        last(&g),
        "gcloud compute networks create sagrun-0123456789ab-net --subnet-mode=custom --description=SAG runner --project=my-project --quiet"
    );
    g.create_subnet("s", "n", "us-central1", &cidr("10.250.0.0/28"))
        .unwrap();
    assert_eq!(
        last(&g),
        "gcloud compute networks subnets create s --network=n --region=us-central1 --range=10.250.0.0/28 --project=my-project --quiet"
    );
    assert!(g
        .exec()
        .ran
        .iter()
        .all(|(argv, _)| argv[0] == "gcloud" && argv.contains(&"--quiet".to_string())));
}

#[test]
fn the_identity_is_created_and_granted_nothing() {
    let mut g = gcloud();
    let email = g
        .create_identity("sagrun-0123456789ab", "SAG runner")
        .unwrap();
    assert_eq!(
        email,
        "sagrun-0123456789ab@my-project.iam.gserviceaccount.com"
    );
    assert_eq!(g.exec().ran.len(), 1, "one command: no role is ever bound");
    assert!(last(&g).starts_with("gcloud iam service-accounts create sagrun-0123456789ab "));
    assert!(!g
        .exec()
        .ran
        .iter()
        .any(|(argv, _)| argv.iter().any(|a| a.contains("add-iam-policy-binding"))));
}

#[test]
fn firewall_rules_are_written_as_given() {
    let rules = baseline("p-fw", &[cidr("35.235.240.0/20")]);
    assert_eq!(
        firewall_args("net", &rules[0]).join(" "),
        "compute firewall-rules create p-fw-base-deny-v4-0 --network=net --direction=EGRESS --action=DENY --rules=all --priority=65000 --destination-ranges=0.0.0.0/0"
    );
    assert_eq!(
        firewall_args("net", &rules[2]).join(" "),
        "compute firewall-rules create p-fw-base-mgmt-v4-0 --network=net --direction=INGRESS --action=ALLOW --rules=tcp:22 --priority=1000 --source-ranges=35.235.240.0/20"
    );
    let lock = locked("p-fw", &policy());
    let deny = firewall_args(
        "net",
        lock.iter()
            .find(|r| r.name == "p-fw-lock-deny-v4-0")
            .unwrap(),
    )
    .join(" ");
    assert!(deny.contains("--action=DENY --rules=all --priority=100 --destination-ranges=0.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,224.0.0.0/4"));
    let allow = firewall_args(
        "net",
        lock.iter()
            .find(|r| r.name == "p-fw-lock-allow-v4-0")
            .unwrap(),
    )
    .join(" ");
    assert!(allow.ends_with("--direction=EGRESS --action=ALLOW --rules=all --priority=1000 --destination-ranges=93.184.216.34/32,198.51.100.0/24"));
    let v6 = firewall_args(
        "net",
        lock.iter()
            .find(|r| r.name == "p-fw-lock-deny-v6-0")
            .unwrap(),
    )
    .join(" ");
    assert!(v6.ends_with("--destination-ranges=::1/128,fc00::/7,fe80::/10,ff00::/8"));
    let mut g = gcloud();
    g.create_firewall_rule("net", &rules[0]).unwrap();
    assert!(last(&g).starts_with(&format!(
        "gcloud {}",
        firewall_args("net", &rules[0]).join(" ")
    )));
}

#[test]
fn the_machine_deletes_itself_has_no_token_and_keeps_its_keys_to_itself() {
    let mut g = gcloud();
    g.create_instance(&InstanceSpec {
        name: "sagrun-0123456789ab-vm".into(),
        placement: place(),
        subnet: "sagrun-0123456789ab-sub".into(),
        identity: "sagrun-0123456789ab@my-project.iam.gserviceaccount.com".into(),
        max_lifetime: Duration::from_secs(5400),
        startup_script: host::startup_script(),
        labels: BTreeMap::from([
            ("sag-run".into(), "0123456789ab".into()),
            ("sag-system".into(), "abcd".into()),
        ]),
        description: "SAG runner 0123456789ab".into(),
    })
    .unwrap();
    let line = last(&g);
    for part in [
        "gcloud compute instances create sagrun-0123456789ab-vm --zone=us-central1-b ",
        "--machine-type=e2-standard-2 --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud --boot-disk-size=30GB ",
        "--subnet=sagrun-0123456789ab-sub ",
        "--service-account=sagrun-0123456789ab@my-project.iam.gserviceaccount.com --no-scopes ",
        "--max-run-duration=5400s --instance-termination-action=DELETE ",
        "--metadata=block-project-ssh-keys=TRUE,enable-oslogin=FALSE ",
        "--metadata-from-file=startup-script=",
        "--labels=sag-run=0123456789ab,sag-system=abcd ",
        "--shielded-secure-boot",
    ] {
        assert!(line.contains(part), "{part}\n{line}");
    }
    assert!(!line.contains("--scopes=") && !line.contains("cloud-platform"));
}

#[test]
fn commands_reach_the_machine_through_the_tunnel_with_the_script_on_standard_input() {
    let mut g = gcloud();
    let out = g
        .run("vm", &place(), "echo 'hi' \"$X\"\n", Duration::from_secs(9))
        .unwrap();
    assert!(out.succeeded());
    let (argv, stdin) = g.exec().ran.last().unwrap().clone();
    assert_eq!(
        argv.join(" "),
        "gcloud compute ssh vm --zone=us-central1-b --tunnel-through-iap --command=sudo bash -c 's=$(cat); exec bash -c \"$s\" < /dev/null' --project=my-project --quiet"
    );
    assert_eq!(
        stdin, b"echo 'hi' \"$X\"\n",
        "the script is not quoted into the command line"
    );

    g.upload("vm", &place(), "/opt/sagrun/it's", b"\x00\x01binary")
        .unwrap();
    let (argv, stdin) = g.exec().ran.last().unwrap().clone();
    assert!(argv.contains(&"--command=sudo dd of='/opt/sagrun/it'\\''s' status=none".to_string()));
    assert_eq!(stdin, b"\x00\x01binary");

    // A file comes back encoded, so that any bytes survive.
    let mut g = Gcloud::new(
        "my-project",
        Machine::default(),
        Recorder {
            replies: vec![(
                "base64".into(),
                Output {
                    exit_code: Some(0),
                    stdout: "AAEC/v8=\n".into(),
                    stderr: String::new(),
                },
            )],
            ..Recorder::default()
        },
    );
    assert_eq!(
        g.download("vm", &place(), "/tmp/f").unwrap(),
        [0, 1, 2, 254, 255]
    );
    assert!(last(&g).contains(&format!(
        "--command={}",
        host::collect_command("/tmp/f").unwrap()
    )));

    // A connection that fails is an error, not a command that failed.
    let mut g = Gcloud::new(
        "my-project",
        Machine::default(),
        Recorder {
            replies: vec![(
                "compute ssh".into(),
                Output {
                    exit_code: Some(255),
                    stdout: String::new(),
                    stderr: "timed out".into(),
                },
            )],
            ..Recorder::default()
        },
    );
    assert!(g
        .run("vm", &place(), "true", Duration::from_secs(1))
        .is_err());
    assert!(g.download("vm", &place(), "/tmp/f").is_err());
    // A command that ran and failed is reported as it ended.
    let mut g = Gcloud::new(
        "my-project",
        Machine::default(),
        Recorder {
            replies: vec![(
                "compute ssh".into(),
                Output {
                    exit_code: Some(3),
                    stdout: "o".into(),
                    stderr: "e".into(),
                },
            )],
            ..Recorder::default()
        },
    );
    let out = g
        .run("vm", &place(), "exit 3", Duration::from_secs(1))
        .unwrap();
    assert_eq!(
        (out.exit_code, out.stdout.as_str(), out.stderr.as_str()),
        (Some(3), "o", "e")
    );
    assert!(g.upload("vm", &place(), "/x", b"").is_err());
}

#[test]
fn deleting_what_is_already_gone_succeeds_and_other_failures_do_not() {
    for gone in [
        "ERROR: The resource 'x' was not found",
        "NOT_FOUND: Unknown service account",
        "notFound",
    ] {
        let mut g = Gcloud::new(
            "my-project",
            Machine::default(),
            Recorder {
                replies: vec![(
                    "delete".into(),
                    Output {
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: gone.into(),
                    },
                )],
                ..Recorder::default()
            },
        );
        g.delete_instance("vm", &place()).unwrap();
        g.delete_firewall_rule("r").unwrap();
        g.delete_subnet("s", "us-central1").unwrap();
        g.delete_network("n").unwrap();
        g.delete_identity("sagrun-0123456789ab").unwrap();
    }
    let mut g = Gcloud::new(
        "my-project",
        Machine::default(),
        Recorder {
            replies: vec![(
                "delete".into(),
                Output {
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: "PERMISSION_DENIED".into(),
                },
            )],
            ..Recorder::default()
        },
    );
    assert!(g.delete_instance("vm", &place()).is_err());
    assert!(g.delete_network("n").is_err());
    assert!(g.delete_identity("i").is_err());
    let mut g = gcloud();
    g.delete_instance("vm", &place()).unwrap();
    assert_eq!(last(&g), "gcloud compute instances delete vm --zone=us-central1-b --delete-disks=all --project=my-project --quiet");
    g.delete_identity("sagrun-0123456789ab").unwrap();
    assert!(last(&g).contains(
        "iam service-accounts delete sagrun-0123456789ab@my-project.iam.gserviceaccount.com"
    ));
    g.delete_subnet("s", "us-central1").unwrap();
    assert!(last(&g).contains("compute networks subnets delete s --region=us-central1"));
}

#[test]
fn a_search_looks_at_every_kind_and_only_by_names_this_crate_makes() {
    let reply = |key: &str, out: &str| {
        (
            key.to_string(),
            Output {
                exit_code: Some(0),
                stdout: out.into(),
                stderr: String::new(),
            },
        )
    };
    let mut g = Gcloud::new(
        "my-project",
        Machine::default(),
        Recorder {
            replies: vec![
                reply("instances list", "sagrun-0123456789ab-vm\n"),
                reply("firewall-rules list", "sagrun-0123456789ab-fw-base-deny-v4-0\nsagrun-0123456789ab-fw-lock-allow-v4-0\n\n"),
                reply("subnets list", "sagrun-0123456789ab-sub\n"),
                reply("networks list", "sagrun-0123456789ab-net\n"),
                reply("service-accounts list", "sagrun-0123456789ab@my-project.iam.gserviceaccount.com\n"),
            ],
            ..Recorder::default()
        },
    );
    let found = g.list("sagrun-0123456789ab").unwrap();
    let kinds: Vec<Kind> = found.iter().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        [
            Kind::Instance,
            Kind::FirewallRule,
            Kind::FirewallRule,
            Kind::Subnet,
            Kind::Network,
            Kind::Identity
        ]
    );
    assert_eq!(found.last().unwrap().name, "sagrun-0123456789ab");
    let lines: Vec<String> = g.exec().ran.iter().map(|(a, _)| a.join(" ")).collect();
    assert_eq!(lines.len(), 5);
    assert!(lines[0].contains("--filter=name~^sagrun-0123456789ab --format=value(name)"));
    assert!(lines[4].contains("--filter=email~^sagrun-0123456789ab --format=value(email)"));
    // A prefix that could mean something else in a filter is not searched.
    for bad in ["", ".*", "sagrun-0123 OR name~.*", "SAGRUN", "a b"] {
        assert!(g.list(bad).is_err(), "{bad:?}");
    }
    assert_eq!(g.exec().ran.len(), 5);
    // If any of the searches fails, the answer is not "nothing".
    let mut g = Gcloud::new(
        "my-project",
        Machine::default(),
        Recorder {
            replies: vec![(
                "subnets list".into(),
                Output {
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: "denied".into(),
                },
            )],
            ..Recorder::default()
        },
    );
    assert!(g.list("sagrun-0123456789ab").is_err());
}

#[test]
fn a_region_or_a_zone_places_a_runner() {
    assert_eq!(
        placement("us-central1"),
        Some(Placement {
            region: "us-central1".into(),
            zone: "us-central1-a".into()
        })
    );
    assert_eq!(
        placement("europe-west4-c"),
        Some(Placement {
            region: "europe-west4".into(),
            zone: "europe-west4-c".into()
        })
    );
    for bad in [
        "",
        "us",
        "US-central1",
        "us-central1-ab",
        "us central1",
        "a-b-c-d",
        "us-central1;rm",
    ] {
        assert_eq!(placement(bad), None, "{bad:?}");
    }
}

#[test]
fn base64_is_decoded_or_refused() {
    assert_eq!(base64_decode("").unwrap(), b"");
    assert_eq!(base64_decode("Zg==").unwrap(), b"f");
    assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
    assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");
    assert_eq!(base64_decode("Zm9v\nYmFy\n").unwrap(), b"foobar");
    assert_eq!(base64_decode("+/8=").unwrap(), [0xfb, 0xff]);
    for bad in ["Z", "Zg=", "Zg==Zg==", "Z===", "Zm9v!", "====", "Zm=v"] {
        assert!(base64_decode(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn words_are_quoted_for_a_shell() {
    assert_eq!(quote("plain").unwrap(), "'plain'");
    assert_eq!(quote("it's").unwrap(), "'it'\\''s'");
    assert_eq!(
        quote("$(rm -rf /); `x` \"y\" \\ \n").unwrap(),
        "'$(rm -rf /); `x` \"y\" \\ \n'"
    );
    assert_eq!(quote("").unwrap(), "''");
    assert!(quote("a\0b").is_none());
    let script = host::command_script(
        "nuclei",
        &["-t".into(), "a b".into(), "; reboot".into()],
        Duration::from_secs(0),
    )
    .unwrap();
    assert!(script.contains("timeout --signal=KILL 1 'nuclei' '-t' 'a b' '; reboot' || rc=$?\n"));
    // Whatever the tool left running is stopped, and the tool's own exit
    // status is what comes back.
    assert!(
        script.ends_with("|| rc=$?\npkill -KILL -u sag-tools 2>/dev/null || true\nexit \"$rc\"\n")
    );
    assert!(script.starts_with("cd /tmp\nrc=0\nsudo -u sag-tools -H env PATH="));
    assert!(script.contains(&format!("HTTPS_PROXY={} ", host::proxy_url())));
    assert!(host::command_script("a\0", &[], Duration::from_secs(1)).is_none());
    assert!(host::command_script("a", &["b\0".into()], Duration::from_secs(1)).is_none());
}

#[test]
fn the_machine_closes_itself_at_every_boot() {
    let boot = host::startup_script();
    let rules = [
        "iptables -C OUTPUT -j SAGRUN 2>/dev/null || iptables -I OUTPUT 1 -j SAGRUN",
        "iptables -A SAGRUN -d 169.254.169.254/32 -p udp --dport 53 -m owner --uid-owner sag-proxy -j ACCEPT",
        "iptables -A SAGRUN -d 169.254.169.254/32 -p tcp --dport 53 -m owner --uid-owner sag-proxy -j ACCEPT",
        "iptables -A SAGRUN -d 169.254.0.0/16 -m owner ! --uid-owner 0 -j REJECT",
        "iptables -A SAGRUN -o lo -p tcp --dport 3128 -m owner --uid-owner sag-tools -j ACCEPT",
        "iptables -A SAGRUN -m owner --uid-owner sag-tools -j REJECT",
        "ip6tables -C OUTPUT -j SAGRUN 2>/dev/null || ip6tables -I OUTPUT 1 -j SAGRUN",
        "ip6tables -A SAGRUN -d fe80::/10 -m owner ! --uid-owner 0 -j REJECT",
        "ip6tables -A SAGRUN -d fd20:ce::254/128 -m owner ! --uid-owner 0 -j REJECT",
        "ip6tables -A SAGRUN -m owner --uid-owner sag-tools -j REJECT",
    ];
    // Every rule is there, and in this order: what is accepted for the
    // proxy's DNS comes before the metadata range is closed, and that
    // before anything is accepted for the tools.
    let mut at = 0;
    for rule in rules {
        let found = boot[at..]
            .find(rule)
            .unwrap_or_else(|| panic!("missing or out of order: {rule}"));
        at += found + rule.len();
    }
    // The only things accepted are the proxy's DNS and the tools' way to
    // the proxy. Nothing is accepted for the resolver service or anyone else.
    let accepts: Vec<&str> = boot.lines().filter(|l| l.contains("-j ACCEPT")).collect();
    assert_eq!(accepts.len(), 3, "{accepts:?}");
    assert!(accepts.iter().all(|l| l.contains("--uid-owner sag-proxy")
        && l.contains("--dport 53")
        && l.contains("-d 169.254.169.254/32")
        || l.contains("--uid-owner sag-tools")
            && l.contains("-o lo")
            && l.contains("--dport 3128")));
    // No local resolver service to ask on the tools' behalf.
    for part in [
        "systemctl disable --now systemd-resolved",
        "systemctl mask systemd-resolved",
        "printf 'nameserver 169.254.169.254\\n' > /etc/resolv.conf",
        "for deny in /etc/cron.deny /etc/at.deny; do",
    ] {
        assert!(boot.contains(part), "{part}");
    }
    assert!(
        boot.find("systemctl mask systemd-resolved").unwrap()
            < boot.find("touch /opt/sagrun/boot-done").unwrap()
    );
    assert!(boot.starts_with("#!/bin/bash\nset -euo pipefail\n"));
}

#[test]
fn the_lock_check_looks_at_what_matters() {
    let canaries: Vec<std::net::IpAddr> = ["142.250.1.1", "8.8.8.8", "2001:db8::1"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let check = host::verify_script(&canaries);
    for part in [
        "iptables -C OUTPUT -j SAGRUN 2>/dev/null || no",
        "ip6tables -C OUTPUT -j SAGRUN 2>/dev/null || no",
        "iptables -C SAGRUN -d 169.254.0.0/16 -m owner ! --uid-owner 0 -j REJECT 2>/dev/null || no",
        "iptables -C SAGRUN -m owner --uid-owner sag-tools -j REJECT 2>/dev/null || no",
        "ip6tables -C SAGRUN -m owner --uid-owner sag-tools -j REJECT 2>/dev/null || no",
        // The accounts exist, so that "cannot connect" is not "cannot run".
        "sudo -u sag-tools true 2>/dev/null || no",
        "sudo -u sag-proxy true 2>/dev/null || no",
        "if sudo -u sag-tools timeout 3 bash -c 'exec 3<>/dev/tcp/169.254.169.254/80' 2>/dev/null; then no",
        "if sudo -u sag-proxy timeout 3 bash -c 'exec 3<>/dev/tcp/169.254.169.254/80' 2>/dev/null; then no",
        "if sudo -u sag-tools timeout 3 bash -c 'exec 3<>/dev/tcp/169.254.169.254/53' 2>/dev/null; then no",
        "if systemctl is-active --quiet systemd-resolved; then no",
        "if sudo -u sag-tools timeout 5 getent hosts example.com >/dev/null 2>&1; then no",
        "if ! sudo -u sag-tools timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3128' 2>/dev/null; then no",
        "grep -q \"uid:$(id -u sag-proxy)\" || no",
        // The cloud's own firewall, tried as root at addresses that answer.
        "for ip in 142.250.1.1 8.8.8.8; do\n  if timeout 5 bash -c \"exec 3<>/dev/tcp/$ip/443\" 2>/dev/null; then no",
        "no() { echo \"$1\" >&2; fail=1; }",
        "if [ \"$fail\" -eq 0 ]; then echo SAGRUN-LOCK-VERIFIED; fi\nexit \"$fail\"",
    ] {
        assert!(check.contains(part), "{part}\n{check}");
    }
    // It goes on past a failed check, to report them all, and so does not
    // stop at the first error.
    assert!(check.starts_with("set -uo pipefail\nfail=0\n"));
    assert!(host::verify_script(&[]).contains("for ip in ; do"));
}

#[test]
fn a_new_proxy_replaces_the_old_one_without_writing_over_a_running_program() {
    let script = host::proxy_script(&proxy()).unwrap();
    let order = [
        "pkill -KILL -u sag-tools",
        "systemctl stop sagrun-proxy",
        "systemctl reset-failed sagrun-proxy",
        "mv -f /opt/sagrun/proxy.new /opt/sagrun/proxy",
        "mv -f /opt/sagrun/scope.new /opt/sagrun/scope",
        "chown root:root /opt/sagrun/proxy /opt/sagrun/scope",
        "chmod 0755 /opt/sagrun/proxy",
        "systemd-run --collect --unit=sagrun-proxy --uid=sag-proxy --property=Restart=always /opt/sagrun/proxy 'proxy' '--scope' '/opt/sagrun/scope' '--port' '3128'",
    ];
    let mut at = 0;
    for step in order {
        at += script[at..]
            .find(step)
            .unwrap_or_else(|| panic!("missing or out of order: {step}"))
            + step.len();
    }
    assert_ne!(host::proxy_binary_upload_path(), host::proxy_binary_path());
    // The service manager would rewrite these, so they are refused.
    for bad in ["$HOME", "100%", "a\0b"] {
        let mut odd = proxy();
        odd.args.push(bad.into());
        assert!(host::proxy_script(&odd).is_none(), "{bad:?}");
    }
    // The approver's text names the program, the rules and each argument.
    let text = host::proxy_canonical(&proxy());
    assert_eq!(text.lines().count(), 2 + proxy().args.len());
    assert!(text.starts_with(&format!(
        "proxy-program sha256 {}\nproxy-rules sha256 {}\n",
        sag_ir::Digest::of(&proxy().binary),
        sag_ir::Digest::of(&proxy().scope)
    )));
    assert!(text.ends_with("proxy-argument \"{port}\"\n"));
    let mut other = proxy();
    other.binary.push(0);
    assert_ne!(host::proxy_canonical(&other), text);
    let mut other = proxy();
    other.scope.push(b'\n');
    assert_ne!(host::proxy_canonical(&other), text);
    let mut other = proxy();
    other.args.push("--allow-all\nproxy-argument \"x\"".into());
    assert_eq!(
        host::proxy_canonical(&other).lines().count(),
        text.lines().count() + 1,
        "an argument cannot forge a line"
    );
}

#[test]
fn a_file_is_collected_as_the_tools_account_and_only_so_much_of_it() {
    let command = host::collect_command("/tmp/it's").unwrap();
    assert!(command.starts_with("sudo -u sag-tools bash -c '"));
    for part in [
        "[ -f \"$1\" ] && [ ! -L \"$1\" ] || { echo \"not a regular file\" >&2; exit 3; }",
        "[ \"$(stat -c %s -- \"$1\")\" -le 67108864 ] || {",
        "head -c 67108864 -- \"$1\" | base64 -w0' _ '/tmp/it'\\''s'",
    ] {
        assert!(command.contains(part), "{part}\n{command}");
    }
    assert!(
        host::collect_command("--version")
            .unwrap()
            .ends_with("_ '--version'"),
        "a path is an argument, never an option"
    );
    assert!(host::collect_command("a\0").is_none());
    const { assert!(sag_isolation::gcp::OUTPUT_LIMIT > host::COLLECT_LIMIT / 3 * 4 + 4) };
}

#[test]
fn only_install_sources_the_configuration_names_open_the_firewall() {
    let mut sources = Sources::ubuntu();
    sources.hosts = vec!["proxy.golang.org".into(), "github.com".into()];
    let printed = "PIN proxy.golang.org 142.250.1.1\nPIN us-central1.gce.archive.ubuntu.com 34.1.2.3\nPIN security.ubuntu.com 91.189.91.1\n\
        PIN evil.example 6.6.6.6\nPIN notubuntu.com 7.7.7.7\nPIN github.com 169.254.169.254\nPIN github.com 127.0.0.1\nPIN github.com 10.1.1.1\n\
        PIN github.com 192.168.0.1\nPIN github.com 100.64.0.1\nPIN github.com 240.0.0.1\nPIN github.com 255.255.255.255\nPIN github.com 198.18.0.1\nPIN github.com 198.19.255.1\nPIN github.com 192.0.0.8\nPIN github.com 0.0.0.0\nPIN github.com 224.0.0.1\nPIN github.com 2606:50c0::1\n\
        PIN github.com not-an-ip\nPIN github.com 1.2.3.4 extra\nSPIN github.com 5.5.5.5\ngithub.com 8.8.8.8\nPIN github.com 140.82.112.3\nPIN github.com 140.82.112.3\n";
    let ips: Vec<String> = pinned(&sources, printed)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        ips,
        ["34.1.2.3", "91.189.91.1", "140.82.112.3", "142.250.1.1"]
    );
    let script = host::resolve_script(&sources).unwrap();
    assert!(script.contains("printf '%s\\n' 'proxy.golang.org' 'github.com' ;"));
    assert!(
        script.contains("getent ahostsv4")
            && script.contains(">> /etc/hosts")
            && script.contains("echo \"PIN $h $ip\"")
    );
    sources.hosts.push("bad\0host".into());
    assert!(host::resolve_script(&sources).is_none());
}

#[test]
fn tools_are_installed_by_recipe_or_not_at_all() {
    let firewall = host::tool("workload-firewall").unwrap();
    assert!(firewall.hosts.is_empty());
    assert!(firewall.install.contains("systemctl mask nftables.service"));
    assert!(firewall
        .install
        .contains("apt-get install -y -q nftables iproute2 util-linux"));
    assert!(host::tool("workload-firewall@latest").is_none());
    let nuclei = host::tool("nuclei").unwrap();
    assert_eq!(
        nuclei.hosts,
        ["proxy.golang.org", "sum.golang.org", "github.com"]
    );
    assert!(nuclei
        .install
        .contains("go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"));
    assert!(nuclei
        .install
        .contains("git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates"));
    assert!(host::tool("nuclei@v3.4.10")
        .unwrap()
        .install
        .contains("nuclei@v3.4.10\n"));
    for bad in [
        "",
        "nmap",
        "nuclei@",
        "nuclei@v3;id",
        "nuclei@$(id)",
        "nuclei@a b",
        "Nuclei",
        "nuclei@v1@v2",
    ] {
        assert!(host::tool(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn a_runner_is_controlled_only_under_a_system_that_gates_every_step() {
    let roles = Roles::default();
    let keys = || Keys {
        operator: key("Operator").public(),
        controller: key("Controller").public(),
        approver: key("Approver").public(),
    };
    let good = runner_system("e", 1, &roles, keys(), 600, true);
    assert!(check(&good.clone().validate().unwrap(), &roles).is_ok());
    // Each engagement is a different system.
    let other = runner_system("f", 1, &roles, keys(), 600, true);
    assert_ne!(
        good.clone().validate().unwrap().digest(),
        other.validate().unwrap().digest()
    );
    assert_ne!(
        good.clone().validate().unwrap().digest(),
        runner_system("e", 2, &roles, keys(), 600, true)
            .validate()
            .unwrap()
            .digest()
    );

    let says = |change: &dyn Fn(&mut sag_ir::Netlist), part: &str| {
        let mut n = good.clone();
        change(&mut n);
        // A change SAG's own validation refuses never gets as far as this check.
        if let Ok(valid) = n.validate() {
            let why = check(&valid, &roles).expect_err(part);
            assert!(why.contains(part), "said: {why}\nwanted: {part}");
        }
    };
    let ungated = |op: &'static str| {
        move |held: &mut sag_authority::Authority| {
            let mut out = sag_authority::Authority::none();
            for p in held.privileges() {
                let gates: Vec<sag_authority::GateId> = if p.operation().0 == op {
                    vec![]
                } else {
                    p.gates().iter().cloned().collect()
                };
                out.insert(
                    sag_authority::Privilege::new(
                        system::RESOURCE,
                        p.operation().0.as_str(),
                        p.constraint().clone(),
                        gates,
                    )
                    .unwrap(),
                )
                .unwrap();
            }
            *held = out;
        }
    };
    for op in [system::PROVISION, system::LOCK_EGRESS, system::DESTROY] {
        says(
            &|n| ungated(op)(n.binds.get_mut(&"Controller".into()).unwrap()),
            "without passing RunnerGate",
        );
        says(
            &|n| ungated(op)(&mut n.origins.get_mut(&"engagement".into()).unwrap().grant),
            "without passing RunnerGate",
        );
        says(
            &|n| {
                n.resources
                    .get_mut(&system::RESOURCE.into())
                    .unwrap()
                    .operations
                    .remove(&op.into());
            },
            "no operation called",
        );
        says(
            &|n| {
                n.resources
                    .get_mut(&system::RESOURCE.into())
                    .unwrap()
                    .operations
                    .get_mut(&op.into())
                    .unwrap()
                    .params
                    .insert("extra".into(), sag_ir::ParamType::Str);
            },
            "must take exactly",
        );
    }
    says(
        &|n| {
            n.gates
                .get_mut(&"RunnerGate".into())
                .unwrap()
                .requires
                .remove(&sag_ir::GatePredicate::ApprovalBoundToAction);
        },
        "exact action",
    );
    // An approval that is not used up could be presented again.
    let mut reusable = good.clone();
    reusable
        .gates
        .get_mut(&"RunnerGate".into())
        .unwrap()
        .consumes_approval = false;
    match reusable.validate() {
        Ok(valid) => assert!(check(&valid, &roles)
            .unwrap_err()
            .contains("more than once")),
        Err(e) => panic!("refused earlier than expected: {e:?}"),
    }
    says(
        &|n| {
            n.origins.get_mut(&"engagement".into()).unwrap().entry = "Approver".into();
        },
        "enters at",
    );
    says(
        &|n| {
            n.resources.remove(&system::RESOURCE.into());
        },
        "no resource called Runner",
    );
    says(
        &|n| {
            n.origins.clear();
        },
        "no origin called engagement",
    );
    says(
        &|n| {
            let held = n.binds[&"Controller".into()].clone();
            n.principals
                .insert("Sidecar".into(), n.principals[&"Controller".into()].clone());
            n.principals.get_mut(&"Sidecar".into()).unwrap().key = Some(key("Sidecar").public());
            n.binds.insert("Sidecar".into(), held);
        },
        "Sidecar can also invoke",
    );
    let other_roles = Roles {
        approver: "Operator".into(),
        ..Roles::default()
    };
    assert!(check(&good.clone().validate().unwrap(), &other_roles)
        .unwrap_err()
        .contains("may not approve"));
    let other_roles = Roles {
        gate: "Nope".into(),
        ..Roles::default()
    };
    assert!(check(&good.validate().unwrap(), &other_roles)
        .unwrap_err()
        .contains("no gate called Nope"));
}

#[test]
fn a_search_keeps_only_the_name_itself_and_what_continues_it() {
    let reply = |key: &str, out: &str| {
        (
            key.to_string(),
            Output {
                exit_code: Some(0),
                stdout: out.into(),
                stderr: String::new(),
            },
        )
    };
    let mut g = Gcloud::new(
        "my-project",
        Machine::default(),
        Recorder {
            replies: vec![
                reply("instances list", "sagrun-aa-0123456789ab-vm\nsagrun-aa-0123456789abc-vm\nsagrun-aa-0123456789abcdef\n"),
                reply("service-accounts list", "sagrun-aa-0123456789ab@my-project.iam.gserviceaccount.com\nsagrun-aa-0123456789abx@my-project.iam.gserviceaccount.com\n"),
            ],
            ..Recorder::default()
        },
    );
    let names: Vec<String> = g
        .list("sagrun-aa-0123456789ab")
        .unwrap()
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(
        names,
        ["sagrun-aa-0123456789ab-vm", "sagrun-aa-0123456789ab"]
    );
}

#[test]
fn the_startup_script_is_handed_over_in_a_file_nobody_else_can_touch() {
    use std::os::unix::fs::PermissionsExt;
    // Looks at the file while the command "runs", as gcloud would.
    struct Peek(Vec<(u32, u32, String)>);
    impl Exec for Peek {
        fn exec(
            &mut self,
            argv: &[String],
            _stdin: &[u8],
            _timeout: Duration,
        ) -> Result<Output, CloudError> {
            let path = argv
                .iter()
                .find_map(|a| a.strip_prefix("--metadata-from-file=startup-script="))
                .expect("the script is passed as a file");
            let path = std::path::Path::new(path);
            let mode =
                |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            self.0.push((
                mode(path.parent().unwrap()),
                mode(path),
                std::fs::read_to_string(path).unwrap(),
            ));
            self.0.push((0, 0, path.display().to_string()));
            Ok(Output {
                exit_code: Some(0),
                ..Output::default()
            })
        }
    }
    let mut g = Gcloud::new("my-project", Machine::default(), Peek(Vec::new()));
    let spec = |name: &str| InstanceSpec {
        name: name.into(),
        placement: place(),
        subnet: "s".into(),
        identity: "i".into(),
        max_lifetime: Duration::from_secs(600),
        startup_script: "#!/bin/bash\necho hello\n".into(),
        labels: BTreeMap::new(),
        description: "d".into(),
    };
    g.create_instance(&spec("vm")).unwrap();
    g.create_instance(&spec("vm")).unwrap();
    let seen = &g.exec().0;
    assert_eq!(
        (seen[0].0, seen[0].1, seen[0].2.as_str()),
        (0o700, 0o600, "#!/bin/bash\necho hello\n")
    );
    // A new place every time, not one that can be guessed from the name,
    // and nothing is left afterwards.
    assert_ne!(seen[1].2, seen[3].2);
    assert!(!seen[1].2.contains("vm"));
    for path in [&seen[1].2, &seen[3].2] {
        assert!(
            !std::path::Path::new(path).exists()
                && !std::path::Path::new(path).parent().unwrap().exists()
        );
    }
    assert_eq!(
        Gcloud::new("my-project", Machine::default(), Recorder::default()).describe(),
        "Google Cloud project my-project, machine e2-standard-2 with 30 GB, image ubuntu-os-cloud/ubuntu-2404-lts-amd64"
    );
}

#[test]
fn commands_on_this_machine_are_run_with_their_input_and_their_output_kept() {
    use sag_isolation::gcp::SystemExec;
    let argv = |script: &str| vec!["sh".to_string(), "-c".into(), script.into()];
    let out = SystemExec
        .exec(
            &argv("cat; echo problem >&2; exit 3"),
            b"hello",
            Duration::from_secs(10),
        )
        .unwrap();
    assert_eq!(
        (out.exit_code, out.stdout.as_str(), out.stderr.as_str()),
        (Some(3), "hello", "problem\n")
    );
    // More input and output than a pipe holds, both ways at once.
    let big = vec![b'x'; 4 * 1024 * 1024];
    let out = SystemExec
        .exec(&argv("cat"), &big, Duration::from_secs(30))
        .unwrap();
    assert_eq!(out.stdout.len(), big.len());
    // Only so much of what a program prints is kept, and a program that
    // prints more is not held up by it.
    let out = SystemExec::run(
        &argv("head -c 3000000 /dev/zero; head -c 3000000 /dev/zero >&2; echo done"),
        b"",
        Duration::from_secs(30),
        1000,
    )
    .unwrap();
    assert_eq!(
        (out.stdout.len(), out.stderr.len(), out.exit_code),
        (1000, 1000, Some(0))
    );
    // A command that never reads its input is not a failure.
    assert!(SystemExec
        .exec(&argv("true"), &big, Duration::from_secs(10))
        .unwrap()
        .succeeded());
    // One that runs too long is ended.
    let out = SystemExec
        .exec(&argv("sleep 30"), b"", Duration::from_secs(1))
        .unwrap();
    assert!(!out.succeeded());
    // One that runs too long is ended, with everything it started, and
    // promptly: nothing is left holding the pipes.
    let began = std::time::Instant::now();
    let out = SystemExec
        .exec(
            &argv("sleep 31.4159 & sleep 31.4159"),
            b"",
            Duration::from_secs(1),
        )
        .unwrap();
    assert!(!out.succeeded());
    assert!(
        began.elapsed() < Duration::from_secs(10),
        "{:?}",
        began.elapsed()
    );
    let still = SystemExec
        .exec(
            &["pgrep".to_string(), "-f".into(), "^sleep 31.4159$".into()],
            b"",
            Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(
        still.exit_code,
        Some(1),
        "something it started is still running: {}",
        still.stdout
    );
    // Something that outlives the program, in a session of its own, is not
    // waited for either.
    let began = std::time::Instant::now();
    let out = SystemExec
        .exec(
            &argv("setsid sleep 4 & echo started"),
            b"",
            Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(out.stdout, "started\n");
    assert!(
        began.elapsed() < Duration::from_secs(10),
        "{:?}",
        began.elapsed()
    );
    assert!(SystemExec
        .exec(
            &["/no/such/program".to_string()],
            b"",
            Duration::from_secs(1)
        )
        .is_err());
}

#[test]
fn a_script_runs_whole_even_when_a_program_in_it_reads_its_input() {
    use sag_isolation::gcp::{SystemExec, RUN_COMMAND};
    // The command, as the machine's shell would run it, without `sudo`.
    let command = RUN_COMMAND
        .strip_prefix("sudo ")
        .expect("the script runs as root");
    let script = "echo one\ncat\necho two\nexit 7\n";
    let argv = vec!["sh".to_string(), "-c".into(), command.into()];
    let out = SystemExec
        .exec(&argv, script.as_bytes(), Duration::from_secs(10))
        .unwrap();
    // `cat` got nothing to read, and the lines after it ran.
    assert_eq!(
        (out.stdout.as_str(), out.exit_code),
        ("one\ntwo\n", Some(7))
    );
    // The same holds for a command run for the caller: what follows the
    // tool in the script is what stops the tool's leftovers.
    let run = host::command_script("cat", &[], Duration::from_secs(5)).unwrap();
    assert!(run.lines().count() >= 4 && run.lines().last() == Some("exit \"$rc\""));
}
