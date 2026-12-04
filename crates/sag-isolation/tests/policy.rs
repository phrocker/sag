//! The translation of a policy into firewall rules, and what a cloud
//! firewall does with them.

use std::net::IpAddr;

use sag_isolation::policy::{
    baseline, egress_verdict, locked, provisioning, Direction, FirewallRule, Ports, Verdict,
    MAX_RANGES_PER_RULE, PRIORITY_ALLOW, PRIORITY_DEFAULT_DENY, PRIORITY_DENY, PRIORITY_PROVISION,
};
use sag_isolation::{Cidr, EgressPolicy};

fn cidr(text: &str) -> Cidr {
    Cidr::parse(text).unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn mandatory() -> Vec<Cidr> {
    [
        "169.254.0.0/16",
        "127.0.0.0/8",
        "100.64.0.0/10",
        "224.0.0.0/4",
        "0.0.0.0/8",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
        "ff00::/8",
    ]
    .map(cidr)
    .to_vec()
}

fn reach(rules: &[FirewallRule], to: &str) -> bool {
    egress_verdict(rules, ip(to), 443) == Verdict::Allow
}

#[test]
fn a_range_is_read_masked_and_tested() {
    assert_eq!(cidr("10.1.2.3/8").to_string(), "10.0.0.0/8");
    assert_eq!(cidr("93.184.216.34").to_string(), "93.184.216.34/32");
    assert_eq!(cidr("2001:db8::1/32").to_string(), "2001:db8::/32");
    assert_eq!(cidr("::1").to_string(), "::1/128");
    assert_eq!(cidr("0.0.0.0/0").to_string(), "0.0.0.0/0");
    for bad in [
        "",
        "10.0.0.0/33",
        "::/129",
        "10.0.0/8",
        "10.0.0.0/x",
        "10.0.0.0/-1",
        "host/8",
        "10.0.0.0/8/8",
    ] {
        assert!(Cidr::parse(bad).is_none(), "{bad:?}");
    }
    let net = cidr("169.254.0.0/16");
    assert!(
        net.contains(ip("169.254.169.254"))
            && net.contains(ip("169.254.0.0"))
            && net.contains(ip("169.254.255.255"))
    );
    assert!(!net.contains(ip("169.253.255.255")) && !net.contains(ip("169.255.0.0")));
    assert!(
        !net.contains(ip("fe80::1")),
        "an IPv6 address is in no IPv4 range"
    );
    assert!(!cidr("::/0").contains(ip("1.2.3.4")));
    assert!(cidr("0.0.0.0/0").contains(ip("255.255.255.255")));
    assert!(cidr("10.0.0.0/8").covers(&cidr("10.9.0.0/16")));
    assert!(!cidr("10.9.0.0/16").covers(&cidr("10.0.0.0/8")));
    assert!(
        !cidr("10.0.0.0/16").covers(&cidr("10.0.0.0/8")),
        "a narrower range at the same address"
    );
    assert!(cidr("10.0.0.0/8").covers(&cidr("10.0.0.0/8")));
    assert!(!cidr("10.0.0.0/8").covers(&cidr("11.0.0.0/16")));
    assert!(cidr("10.0.0.0/8").is_v4() && !cidr("::/0").is_v4());
}

#[test]
fn a_policy_is_the_same_however_it_is_listed() {
    let a = EgressPolicy::new(
        [cidr("198.51.100.0/24"), cidr("93.184.216.34")],
        mandatory(),
    );
    let mut reversed = mandatory();
    reversed.reverse();
    let b = EgressPolicy::new(
        [
            cidr("93.184.216.34/32"),
            cidr("198.51.100.7/24"),
            cidr("93.184.216.34"),
        ],
        reversed,
    );
    assert_eq!(a, b);
    assert_eq!(a.digest(), b.digest());
    assert_eq!(
        a.canonical(),
        "sag-egress-policy v1\nallow 93.184.216.34/32,198.51.100.0/24\ndeny 0.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,224.0.0.0/4,::1/128,fc00::/7,fe80::/10,ff00::/8\ndefault deny\n"
    );
    // Any difference is a different policy and a different digest.
    let wider = EgressPolicy::new(
        [cidr("198.51.100.0/23"), cidr("93.184.216.34")],
        mandatory(),
    );
    let fewer_denies = EgressPolicy::new(a.allow().to_vec(), mandatory()[1..].to_vec());
    assert_ne!(a.digest(), wider.digest());
    assert_ne!(a.digest(), fewer_denies.digest());
    assert!(a.permits(ip("93.184.216.34")) && a.permits(ip("198.51.100.200")));
    assert!(!a.permits(ip("8.8.8.8")) && !a.permits(ip("169.254.169.254")));
    // A denied range wins inside an allowed one.
    let overlap = EgressPolicy::new([cidr("0.0.0.0/0")], mandatory());
    assert!(
        overlap.permits(ip("8.8.8.8"))
            && !overlap.permits(ip("169.254.169.254"))
            && !overlap.permits(ip("127.0.0.1"))
    );
}

#[test]
fn a_network_with_no_rules_lets_everything_out_and_the_baseline_lets_nothing() {
    // The reason the baseline exists: with no rule, a cloud allows egress.
    assert!(reach(&[], "8.8.8.8") && reach(&[], "169.254.169.254"));
    let rules = baseline("sagrun-x-fw", &[cidr("35.235.240.0/20")]);
    for to in [
        "8.8.8.8",
        "93.184.216.34",
        "169.254.169.254",
        "10.0.0.1",
        "2001:db8::1",
        "::1",
    ] {
        assert!(!reach(&rules, to), "{to}");
    }
    let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "sagrun-x-fw-base-deny-v4-0",
            "sagrun-x-fw-base-deny-v6-0",
            "sagrun-x-fw-base-mgmt-v4-0"
        ]
    );
    assert!(rules[..2].iter().all(|r| r.direction == Direction::Egress
        && r.verdict == Verdict::Deny
        && r.priority == PRIORITY_DEFAULT_DENY
        && r.ports == Ports::All));
    assert_eq!(rules[0].ranges, [cidr("0.0.0.0/0")]);
    assert_eq!(rules[1].ranges, [cidr("::/0")]);
    // The one way in is the management tunnel, to SSH only.
    let mgmt = &rules[2];
    assert_eq!(
        (mgmt.direction, mgmt.verdict, mgmt.priority),
        (Direction::Ingress, Verdict::Allow, PRIORITY_ALLOW)
    );
    assert_eq!(
        (&mgmt.ranges[..], &mgmt.ports),
        (&[cidr("35.235.240.0/20")][..], &Ports::Tcp(vec![22]))
    );
    assert_eq!(
        rules
            .iter()
            .filter(|r| r.direction == Direction::Ingress)
            .count(),
        1
    );
}

#[test]
fn install_rules_open_web_ports_to_the_named_addresses_only() {
    let mut rules = baseline("p", &[]);
    rules.extend(provisioning(
        "p",
        &[ip("142.250.1.1"), ip("34.1.2.3"), ip("142.250.1.1")],
    ));
    let install: Vec<&FirewallRule> = rules
        .iter()
        .filter(|r| r.name.contains("-install-"))
        .collect();
    assert_eq!(install.len(), 1);
    assert_eq!(
        install[0].ranges,
        [cidr("34.1.2.3/32"), cidr("142.250.1.1/32")]
    );
    assert_eq!(
        (install[0].priority, &install[0].ports),
        (PRIORITY_PROVISION, &Ports::Tcp(vec![80, 443]))
    );
    for port in [80, 443] {
        assert_eq!(
            egress_verdict(&rules, ip("142.250.1.1"), port),
            Verdict::Allow
        );
    }
    for port in [22, 53, 8080, 444] {
        assert_eq!(
            egress_verdict(&rules, ip("142.250.1.1"), port),
            Verdict::Deny,
            "{port}"
        );
    }
    assert!(!reach(&rules, "142.250.1.2") && !reach(&rules, "93.184.216.34"));
    assert!(provisioning("p", &[]).is_empty());
}

#[test]
fn a_locked_network_reaches_what_the_policy_allows_and_nothing_else() {
    let policy = EgressPolicy::new(
        [
            cidr("93.184.216.34"),
            cidr("198.51.100.0/24"),
            cidr("2001:db8:1::/48"),
        ],
        mandatory(),
    );
    let mut rules = baseline("p", &[]);
    rules.extend(locked("p", &policy));
    for to in [
        "93.184.216.34",
        "198.51.100.1",
        "198.51.100.255",
        "2001:db8:1::5",
    ] {
        assert!(reach(&rules, to), "{to}");
        assert_eq!(
            egress_verdict(&rules, ip(to), 22),
            Verdict::Allow,
            "every port of an allowed target"
        );
    }
    for to in [
        "8.8.8.8",
        "93.184.216.35",
        "198.51.101.1",
        "169.254.169.254",
        "169.254.0.1",
        "127.0.0.1",
        "100.64.0.1",
        "224.0.0.1",
        "0.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "::1",
        "fe80::1",
        "fd00::1",
        "ff02::1",
        "2001:db8:2::1",
    ] {
        assert!(!reach(&rules, to), "{to}");
    }
    // The firewall and the policy agree on every address tried.
    for to in [
        "93.184.216.34",
        "8.8.8.8",
        "169.254.169.254",
        "198.51.100.9",
        "2001:db8:1::5",
        "fe80::1",
        "1.1.1.1",
    ] {
        assert_eq!(reach(&rules, to), policy.permits(ip(to)), "{to}");
    }
}

#[test]
fn a_denied_range_wins_even_when_the_policy_also_allows_it() {
    // A scope may allow a range that contains what must never be reached.
    let policy = EgressPolicy::new(
        [cidr("0.0.0.0/0"), cidr("169.254.169.254"), cidr("::/0")],
        mandatory(),
    );
    let mut rules = baseline("p", &[]);
    rules.extend(locked("p", &policy));
    assert!(reach(&rules, "8.8.8.8") && reach(&rules, "2001:db8::1"));
    for to in [
        "169.254.169.254",
        "127.0.0.1",
        "100.64.1.1",
        "224.0.0.9",
        "0.1.2.3",
        "::1",
        "fe80::1",
        "fd12::1",
        "ff02::2",
    ] {
        assert!(!reach(&rules, to), "{to}");
    }
    let deny: Vec<&FirewallRule> = rules
        .iter()
        .filter(|r| r.name.contains("-lock-deny-"))
        .collect();
    let allow: Vec<&FirewallRule> = rules
        .iter()
        .filter(|r| r.name.contains("-lock-allow-"))
        .collect();
    assert!(deny.iter().all(|r| r.priority == PRIORITY_DENY
        && r.verdict == Verdict::Deny
        && r.ports == Ports::All));
    assert!(allow
        .iter()
        .all(|r| r.priority == PRIORITY_ALLOW && r.verdict == Verdict::Allow));
    const {
        assert!(
            PRIORITY_DENY < PRIORITY_PROVISION
                && PRIORITY_PROVISION < PRIORITY_ALLOW
                && PRIORITY_ALLOW < PRIORITY_DEFAULT_DENY
        )
    };
    // At equal priority a deny still wins.
    let tie = [
        FirewallRule {
            name: "a".into(),
            direction: Direction::Egress,
            verdict: Verdict::Allow,
            priority: 7,
            ranges: vec![cidr("1.2.3.4")],
            ports: Ports::All,
        },
        FirewallRule {
            name: "d".into(),
            direction: Direction::Egress,
            verdict: Verdict::Deny,
            priority: 7,
            ranges: vec![cidr("1.2.3.4")],
            ports: Ports::All,
        },
    ];
    assert!(!reach(&tie, "1.2.3.4"));
    // An ingress rule says nothing about what may leave.
    let ingress = [FirewallRule {
        name: "i".into(),
        direction: Direction::Ingress,
        verdict: Verdict::Deny,
        priority: 1,
        ranges: vec![cidr("0.0.0.0/0")],
        ports: Ports::All,
    }];
    assert!(reach(&ingress, "1.2.3.4"));
}

#[test]
fn rules_hold_one_address_family_and_no_more_ranges_than_a_cloud_takes() {
    let many: Vec<Cidr> = (0..=250u32)
        .map(|i| cidr(&format!("198.51.{}.{}", i / 250, i % 250)))
        .chain((0..3u32).map(|i| cidr(&format!("2001:db8::{i:x}"))))
        .collect();
    let policy = EgressPolicy::new(many.clone(), mandatory());
    let rules = locked("p", &policy);
    assert!(rules
        .iter()
        .all(|r| !r.ranges.is_empty() && r.ranges.len() <= MAX_RANGES_PER_RULE));
    assert!(rules
        .iter()
        .all(|r| r.ranges.iter().all(|c| c.is_v4() == r.ranges[0].is_v4())));
    let names: std::collections::BTreeSet<&str> = rules.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names.len(), rules.len(), "every rule has a name of its own");
    assert!(
        names.contains("p-lock-allow-v4-2")
            && names.contains("p-lock-allow-v6-0")
            && names.contains("p-lock-deny-v6-0")
    );
    // Nothing of the policy is lost in the splitting, and nothing is added.
    let mut allowed: Vec<Cidr> = rules
        .iter()
        .filter(|r| r.verdict == Verdict::Allow)
        .flat_map(|r| r.ranges.clone())
        .collect();
    let mut denied: Vec<Cidr> = rules
        .iter()
        .filter(|r| r.verdict == Verdict::Deny)
        .flat_map(|r| r.ranges.clone())
        .collect();
    allowed.sort();
    denied.sort();
    assert_eq!(allowed, policy.allow());
    assert_eq!(denied, policy.deny());
    // A policy that allows nothing makes no allow rule at all.
    let nothing = locked("p", &EgressPolicy::new([], mandatory()));
    assert!(nothing.iter().all(|r| r.verdict == Verdict::Deny));
}
