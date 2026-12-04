//! An egress policy, and the firewall rules that carry it out.
//!
//! The policy is given to this crate; nothing here decides what a runner
//! may reach. What is here is the translation: which rules, in which
//! order, make a cloud firewall enforce exactly the policy it was handed.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sag_ir::Digest;

/// A range of addresses: an address and a prefix length, with the bits
/// beyond the prefix zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// The range `addr/prefix`. `None` if the prefix is too long for the
    /// address family. Bits beyond the prefix are cleared.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let addr = match addr {
            IpAddr::V4(a) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(prefix))
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
            }
            IpAddr::V6(a) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(prefix))
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
            }
            _ => return None,
        };
        Some(Cidr { addr, prefix })
    }

    /// The single address `addr`.
    pub fn host(addr: IpAddr) -> Self {
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        Cidr { addr, prefix }
    }

    /// Reads `a.b.c.d/n` or an IPv6 range. An address alone is one host.
    pub fn parse(text: &str) -> Option<Self> {
        match text.split_once('/') {
            Some((addr, prefix)) => Self::new(addr.parse().ok()?, prefix.parse().ok()?),
            None => text.parse().ok().map(Self::host),
        }
    }

    /// Whether the range is of IPv4 addresses.
    pub fn is_v4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// Whether `ip` is in the range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        Self::new(ip, self.prefix).is_some_and(|masked| masked.addr == self.addr)
    }

    /// Whether every address of `other` is in this range.
    pub fn covers(&self, other: &Cidr) -> bool {
        self.prefix <= other.prefix && self.contains(other.addr)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// What a locked runner may reach. Anything not allowed is denied, and a
/// denied range wins over an allowed one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressPolicy {
    allow: Vec<Cidr>,
    deny: Vec<Cidr>,
}

impl EgressPolicy {
    /// A policy of these ranges. Order and repeats do not matter.
    pub fn new(
        allow: impl IntoIterator<Item = Cidr>,
        deny: impl IntoIterator<Item = Cidr>,
    ) -> Self {
        let tidy = |ranges: &mut Vec<Cidr>| {
            ranges.sort();
            ranges.dedup();
        };
        let mut allow: Vec<Cidr> = allow.into_iter().collect();
        let mut deny: Vec<Cidr> = deny.into_iter().collect();
        tidy(&mut allow);
        tidy(&mut deny);
        EgressPolicy { allow, deny }
    }

    /// The ranges that may be reached, unless denied.
    pub fn allow(&self) -> &[Cidr] {
        &self.allow
    }

    /// The ranges that may never be reached.
    pub fn deny(&self) -> &[Cidr] {
        &self.deny
    }

    /// Whether the policy lets `ip` be reached.
    pub fn permits(&self, ip: IpAddr) -> bool {
        self.allow.iter().any(|c| c.contains(ip)) && !self.deny.iter().any(|c| c.contains(ip))
    }

    /// The policy as text, the same for equal policies. This is what an
    /// approver is shown and what the approval is bound to.
    pub fn canonical(&self) -> String {
        let list = |ranges: &[Cidr]| {
            ranges
                .iter()
                .map(Cidr::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "sag-egress-policy v1\nallow {}\ndeny {}\ndefault deny\n",
            list(&self.allow),
            list(&self.deny)
        )
    }

    /// The digest of [`canonical`](Self::canonical).
    pub fn digest(&self) -> Digest {
        Digest::of(self.canonical().as_bytes())
    }
}

/// Which way a rule looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Traffic leaving the runner.
    Egress,
    /// Traffic arriving at the runner.
    Ingress,
}

/// What a rule does with what it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Let it through.
    Allow,
    /// Drop it.
    Deny,
}

/// The ports a rule matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ports {
    /// Every protocol and port.
    All,
    /// These TCP ports only.
    Tcp(Vec<u16>),
}

/// One firewall rule, in terms every major cloud has: a direction, a
/// verdict, a priority where the lower number wins, the far-end ranges and
/// the ports. A rule holds addresses of one family only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRule {
    /// The rule's name, unique in the account.
    pub name: String,
    /// Which way it looks.
    pub direction: Direction,
    /// What it does.
    pub verdict: Verdict,
    /// Lower wins. At equal priority a deny wins.
    pub priority: u16,
    /// The far end: destinations for egress, sources for ingress.
    pub ranges: Vec<Cidr>,
    /// The ports.
    pub ports: Ports,
}

/// Priority of the rules that deny what must never be reached. Above
/// everything else.
pub const PRIORITY_DENY: u16 = 100;
/// Priority of the temporary rules that let tools be installed.
pub const PRIORITY_PROVISION: u16 = 900;
/// Priority of the rules that allow what the policy allows.
pub const PRIORITY_ALLOW: u16 = 1000;
/// Priority of the rules that deny everything else. Below every allow, and
/// above the "allow all egress" that clouds imply when no rule matches.
pub const PRIORITY_DEFAULT_DENY: u16 = 65000;
/// The most ranges put in one rule. Clouds limit this; the figure is kept
/// well under the limits we know of.
pub const MAX_RANGES_PER_RULE: usize = 100;

/// The range the management tunnel connects from. On GCP this is the
/// Identity-Aware Proxy's TCP forwarding range.
pub const GCP_IAP_RANGE: &str = "35.235.240.0/20";

fn everything_v4() -> Cidr {
    Cidr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("a zero prefix fits")
}

fn everything_v6() -> Cidr {
    Cidr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("a zero prefix fits")
}

/// Rules named `prefix-label-family-n` over `ranges`, split by address
/// family and into chunks a cloud accepts.
fn spread(
    prefix: &str,
    label: &str,
    direction: Direction,
    verdict: Verdict,
    priority: u16,
    ranges: &[Cidr],
    ports: &Ports,
) -> Vec<FirewallRule> {
    let mut out = Vec::new();
    for (family, v4) in [("v4", true), ("v6", false)] {
        let of_family: Vec<Cidr> = ranges.iter().copied().filter(|c| c.is_v4() == v4).collect();
        for (n, chunk) in of_family.chunks(MAX_RANGES_PER_RULE).enumerate() {
            out.push(FirewallRule {
                name: format!("{prefix}-{label}-{family}-{n}"),
                direction,
                verdict,
                priority,
                ranges: chunk.to_vec(),
                ports: ports.clone(),
            });
        }
    }
    out
}

/// The rules a runner's network has from the moment it exists: nothing
/// leaves, and nothing arrives except the management tunnel.
///
/// The deny-everything rules are explicit because a cloud network with no
/// matching egress rule lets the traffic out.
pub fn baseline(prefix: &str, management: &[Cidr]) -> Vec<FirewallRule> {
    let mut rules = spread(
        prefix,
        "base-deny",
        Direction::Egress,
        Verdict::Deny,
        PRIORITY_DEFAULT_DENY,
        &[everything_v4(), everything_v6()],
        &Ports::All,
    );
    rules.extend(spread(
        prefix,
        "base-mgmt",
        Direction::Ingress,
        Verdict::Allow,
        PRIORITY_ALLOW,
        management,
        &Ports::Tcp(vec![22]),
    ));
    rules
}

/// The temporary rules that let tools be installed: HTTP and HTTPS to
/// these addresses and nothing else.
pub fn provisioning(prefix: &str, sources: &[IpAddr]) -> Vec<FirewallRule> {
    let mut ranges: Vec<Cidr> = sources.iter().copied().map(Cidr::host).collect();
    ranges.sort();
    ranges.dedup();
    spread(
        prefix,
        "install",
        Direction::Egress,
        Verdict::Allow,
        PRIORITY_PROVISION,
        &ranges,
        &Ports::Tcp(vec![80, 443]),
    )
}

/// The rules that carry out `policy` on top of [`baseline`]: its denies
/// above everything, its allows above the default deny. Nothing is added
/// to the policy and nothing is left out of it.
pub fn locked(prefix: &str, policy: &EgressPolicy) -> Vec<FirewallRule> {
    let mut rules = spread(
        prefix,
        "lock-deny",
        Direction::Egress,
        Verdict::Deny,
        PRIORITY_DENY,
        policy.deny(),
        &Ports::All,
    );
    rules.extend(spread(
        prefix,
        "lock-allow",
        Direction::Egress,
        Verdict::Allow,
        PRIORITY_ALLOW,
        policy.allow(),
        &Ports::All,
    ));
    rules
}

/// What a cloud firewall holding `rules` does with a connection from the
/// runner to `ip` on TCP `port`: the matching rule with the lowest
/// priority number decides, a deny winning a tie, and with no matching
/// rule the connection is let out. This is the behaviour the rules above
/// are written for, here so that it can be tested without a cloud.
pub fn egress_verdict(rules: &[FirewallRule], ip: IpAddr, port: u16) -> Verdict {
    rules
        .iter()
        .filter(|r| r.direction == Direction::Egress)
        .filter(|r| r.ranges.iter().any(|c| c.contains(ip)))
        .filter(|r| match &r.ports {
            Ports::All => true,
            Ports::Tcp(ports) => ports.contains(&port),
        })
        .min_by_key(|r| (r.priority, r.verdict == Verdict::Allow))
        .map_or(Verdict::Allow, |r| r.verdict)
}
