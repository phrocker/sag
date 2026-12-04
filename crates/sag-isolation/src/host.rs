//! What runs on the machine itself: the scripts that set it up, install
//! tools, start the proxy and check the lock.
//!
//! A cloud firewall is not enough alone. On Google Cloud a machine can
//! always reach its metadata server, whatever the network's rules say, so
//! the address must be closed on the machine. The scripts here do that
//! with the host's own packet filter: the account the tools run as can
//! reach the local proxy and nothing else, and nothing but root can reach
//! the link-local range at all.

use std::net::IpAddr;
use std::time::Duration;

/// The account scans run as. It can reach the local proxy and nothing
/// else.
pub const TOOLS_USER: &str = "sag-tools";
/// The account the proxy runs as.
pub const PROXY_USER: &str = "sag-proxy";
/// Where everything this crate puts on the machine lives.
pub const HOME: &str = "/opt/sagrun";
/// The port the proxy listens on, on the loopback interface.
pub const PROXY_PORT: u16 = 3128;
/// Printed by the lock check when, and only when, every check passed.
pub const LOCK_VERIFIED: &str = "SAGRUN-LOCK-VERIFIED";
/// Printed by the first-boot script when it has finished.
pub const BOOT_DONE: &str = "/opt/sagrun/boot-done";

/// Quotes a word for a POSIX shell. `None` if it holds a NUL, which no
/// quoting can carry.
pub fn quote(word: &str) -> Option<String> {
    if word.contains('\0') {
        return None;
    }
    Some(format!("'{}'", word.replace('\'', "'\\''")))
}

/// The script a machine runs once at first boot, as root. It creates the
/// two accounts and closes the machine's own network before anything else
/// has a chance to run.
pub fn startup_script() -> String {
    format!(
        r#"#!/bin/bash
set -euo pipefail
mkdir -p {HOME}/bin
id -u {TOOLS_USER} >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin {TOOLS_USER}
id -u {PROXY_USER} >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin {PROXY_USER}
command -v iptables >/dev/null
command -v ip6tables >/dev/null

# The machine's own filter. The cloud firewall cannot close the metadata
# address, so it is closed here: only root may reach the link-local range,
# apart from the resolver's DNS queries.
iptables -N SAGRUN 2>/dev/null || iptables -F SAGRUN
iptables -C OUTPUT -j SAGRUN 2>/dev/null || iptables -I OUTPUT 1 -j SAGRUN
if id -u systemd-resolve >/dev/null 2>&1; then
  iptables -A SAGRUN -d 169.254.169.254/32 -p udp --dport 53 -m owner --uid-owner systemd-resolve -j ACCEPT
  iptables -A SAGRUN -d 169.254.169.254/32 -p tcp --dport 53 -m owner --uid-owner systemd-resolve -j ACCEPT
fi
iptables -A SAGRUN -d 169.254.0.0/16 -m owner ! --uid-owner 0 -j REJECT
# The tools' account reaches the local proxy and nothing else.
iptables -A SAGRUN -o lo -p tcp --dport {PROXY_PORT} -m owner --uid-owner {TOOLS_USER} -j ACCEPT
iptables -A SAGRUN -m owner --uid-owner {TOOLS_USER} -j REJECT
ip6tables -N SAGRUN 2>/dev/null || ip6tables -F SAGRUN
ip6tables -C OUTPUT -j SAGRUN 2>/dev/null || ip6tables -I OUTPUT 1 -j SAGRUN
ip6tables -A SAGRUN -d fe80::/10 -m owner ! --uid-owner 0 -j REJECT
ip6tables -A SAGRUN -m owner --uid-owner {TOOLS_USER} -j REJECT
touch {BOOT_DONE}
"#
    )
}

/// A script that succeeds once the first-boot script has finished.
pub fn ready_script() -> String {
    format!("test -f {BOOT_DONE}")
}

/// A tool this crate knows how to install, and the hosts it must fetch
/// from to do so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tool {
    /// The tool's name.
    pub name: String,
    /// Hosts the install needs, beyond the package mirror.
    pub hosts: Vec<String>,
    /// The install, run as root.
    pub install: String,
}

/// The recipe for a tool asked for by name, optionally as `name@version`.
/// `None` for a tool this crate does not know: it will not guess how to
/// install something.
pub fn tool(request: &str) -> Option<Tool> {
    let (name, version) = request.split_once('@').unwrap_or((request, "latest"));
    let plain = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    if !plain(version) {
        return None;
    }
    match name {
        "nuclei" => Some(Tool {
            name: name.to_string(),
            hosts: vec![
                "proxy.golang.org".into(),
                "sum.golang.org".into(),
                "github.com".into(),
            ],
            install: format!(
                r#"export DEBIAN_FRONTEND=noninteractive HOME=/root
apt-get update -q
apt-get install -y -q golang-go git ca-certificates
export GOPATH={HOME}/go GOBIN={HOME}/bin GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOFLAGS=-mod=mod
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@{version}
git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates {HOME}/nuclei-templates
chmod -R a+rX {HOME}
"#
            ),
        }),
        _ => None,
    }
}

/// Where a machine may fetch from while tools are installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sources {
    /// Hosts allowed by exact name.
    pub hosts: Vec<String>,
    /// The package mirror, by suffix: the machine's own package sources are
    /// read, and a host found there is allowed only if it ends with one of
    /// these.
    pub mirror_suffixes: Vec<String>,
}

impl Sources {
    /// The package mirrors of Ubuntu images, and nothing else.
    pub fn ubuntu() -> Self {
        Sources {
            hosts: Vec::new(),
            mirror_suffixes: vec![".archive.ubuntu.com".into(), ".ubuntu.com".into()],
        }
    }

    fn admits(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h == host)
            || self
                .mirror_suffixes
                .iter()
                .any(|s| host.ends_with(s.as_str()))
    }
}

/// A script that resolves the install sources on the machine, pins what it
/// found in `/etc/hosts` so that the installs use exactly those addresses,
/// and prints one `PIN <host> <address>` line for each.
///
/// The names are resolved on the machine because that is where they will
/// be used: a mirror answers differently in different places.
pub fn resolve_script(sources: &Sources) -> Option<String> {
    let named: Option<Vec<String>> = sources.hosts.iter().map(|h| quote(h)).collect();
    Some(format!(
        r#"set -euo pipefail
hosts="$(printf '%s\n' {} ; cat /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null | grep -oE 'https?://[A-Za-z0-9.-]+' | sed -E 's#https?://##')"
for h in $(printf '%s\n' "$hosts" | sort -u); do
  for ip in $(getent ahostsv4 "$h" | awk '{{print $1}}' | sort -u); do
    echo "$ip $h" >> /etc/hosts
    echo "PIN $h $ip"
  done
done
"#,
        named?.join(" ")
    ))
}

/// The addresses a resolve script reported, keeping only hosts `sources`
/// admits and addresses that are public IPv4. What the machine prints is
/// not trusted to open the firewall to anything else.
pub fn pinned(sources: &Sources, output: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = output
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            match (words.next(), words.next(), words.next(), words.next()) {
                (Some("PIN"), Some(host), Some(ip), None) if sources.admits(host) => {
                    ip.parse().ok()
                }
                _ => None,
            }
        })
        .filter(|ip| match ip {
            IpAddr::V4(v4) => {
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || v4.octets()[0] == 0
                    || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])))
            }
            IpAddr::V6(_) => false,
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// How the proxy is put on the machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    /// The proxy program, built for the machine.
    pub binary: Vec<u8>,
    /// The file it reads its rules from.
    pub scope: Vec<u8>,
    /// Its arguments, with `{scope}` and `{port}` standing for the path of
    /// the rules file and the port.
    pub args: Vec<String>,
}

/// Where the proxy program is put.
pub fn proxy_binary_path() -> String {
    format!("{HOME}/proxy")
}

/// Where the proxy's rules are put.
pub fn proxy_scope_path() -> String {
    format!("{HOME}/scope")
}

/// A script that starts the proxy as its own account and waits for it to
/// listen. `None` if an argument cannot be quoted.
pub fn proxy_script(proxy: &Proxy) -> Option<String> {
    let args: Option<Vec<String>> = proxy
        .args
        .iter()
        .map(|a| {
            quote(
                &a.replace("{scope}", &proxy_scope_path())
                    .replace("{port}", &PROXY_PORT.to_string()),
            )
        })
        .collect();
    let binary = proxy_binary_path();
    let scope = proxy_scope_path();
    Some(format!(
        r#"set -euo pipefail
chown root:root {binary} {scope}
chmod 0755 {binary}
chmod 0644 {scope}
systemctl stop sagrun-proxy 2>/dev/null || true
systemd-run --unit=sagrun-proxy --uid={PROXY_USER} --property=Restart=always {binary} {}
for i in $(seq 1 30); do
  if timeout 1 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{PROXY_PORT}' 2>/dev/null; then exit 0; fi
  sleep 1
done
echo "the proxy did not start listening on port {PROXY_PORT}" >&2
exit 1
"#,
        args?.join(" ")
    ))
}

/// A script that checks, from the machine, that it is locked: the filter
/// rules are in place, the tools' account cannot reach the metadata
/// address, and the proxy answers. It prints [`LOCK_VERIFIED`] only if all
/// of that holds.
pub fn verify_script() -> String {
    format!(
        r#"set -uo pipefail
fail=0
iptables -C SAGRUN -d 169.254.0.0/16 -m owner ! --uid-owner 0 -j REJECT 2>/dev/null || {{ echo "the rule that closes the metadata range is missing" >&2; fail=1; }}
iptables -C SAGRUN -m owner --uid-owner {TOOLS_USER} -j REJECT 2>/dev/null || {{ echo "the rule that confines the tools' account is missing" >&2; fail=1; }}
iptables -C OUTPUT -j SAGRUN 2>/dev/null || {{ echo "the filter is not attached to outgoing traffic" >&2; fail=1; }}
if sudo -u {TOOLS_USER} timeout 3 bash -c 'exec 3<>/dev/tcp/169.254.169.254/80' 2>/dev/null; then
  echo "the tools' account can reach the metadata address" >&2; fail=1
fi
if sudo -u {PROXY_USER} timeout 3 bash -c 'exec 3<>/dev/tcp/169.254.169.254/80' 2>/dev/null; then
  echo "the proxy's account can reach the metadata address" >&2; fail=1
fi
if ! sudo -u {TOOLS_USER} timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{PROXY_PORT}' 2>/dev/null; then
  echo "the tools' account cannot reach the proxy" >&2; fail=1
fi
if [ "$fail" -eq 0 ]; then echo {LOCK_VERIFIED}; fi
exit "$fail"
"#
    )
}

/// A script that runs one command as the tools' account, pointed at the
/// proxy, for at most `timeout`. `None` if a word cannot be quoted.
pub fn command_script(program: &str, args: &[String], timeout: Duration) -> Option<String> {
    let mut words = vec![quote(program)?];
    for a in args {
        words.push(quote(a)?);
    }
    let proxy = format!("http://127.0.0.1:{PROXY_PORT}");
    Some(format!(
        "cd /tmp && sudo -u {TOOLS_USER} -H env PATH={HOME}/bin:/usr/local/bin:/usr/bin:/bin \
         HTTP_PROXY={proxy} HTTPS_PROXY={proxy} ALL_PROXY={proxy} http_proxy={proxy} https_proxy={proxy} \
         timeout --signal=KILL {} {}",
        timeout.as_secs().max(1),
        words.join(" ")
    ))
}
