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

/// The cloud's resolver, which is also its metadata address.
pub const RESOLVER: &str = "169.254.169.254";
/// The most that [`collect_command`] will read from one file.
pub const COLLECT_LIMIT: u64 = 64 * 1024 * 1024;
/// What tools are given as their proxy.
pub fn proxy_url() -> String {
    format!("http://127.0.0.1:{PROXY_PORT}")
}

/// The script a machine runs at every boot, as root. It creates the two
/// accounts and closes the machine's own network before anything else has
/// a chance to run.
///
/// Names are resolved by the cloud's resolver, which sits at the metadata
/// address and which no cloud firewall rule can close. So the machine's
/// own resolver service is stopped (it would answer any local account over
/// a socket, and pass the question on), and only root and the proxy's
/// account may send a query. The tools' account has no way to ask.
pub fn startup_script() -> String {
    format!(
        r#"#!/bin/bash
set -euo pipefail
mkdir -p {HOME}/bin
id -u {TOOLS_USER} >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin {TOOLS_USER}
id -u {PROXY_USER} >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin {PROXY_USER}
command -v iptables >/dev/null
command -v ip6tables >/dev/null

# No local resolver service: names go straight to the cloud's resolver.
systemctl disable --now systemd-resolved 2>/dev/null || true
systemctl mask systemd-resolved 2>/dev/null || true
rm -f /etc/resolv.conf
printf 'nameserver {RESOLVER}\n' > /etc/resolv.conf
# The tools' account leaves nothing behind to run later.
for deny in /etc/cron.deny /etc/at.deny; do
  grep -qx {TOOLS_USER} "$deny" 2>/dev/null || echo {TOOLS_USER} >> "$deny"
done

# The machine's own filter. The cloud firewall cannot close the metadata
# address, so it is closed here: only root may reach the link-local range,
# apart from the proxy's DNS queries.
iptables -N SAGRUN 2>/dev/null || iptables -F SAGRUN
iptables -C OUTPUT -j SAGRUN 2>/dev/null || iptables -I OUTPUT 1 -j SAGRUN
iptables -A SAGRUN -d {RESOLVER}/32 -p udp --dport 53 -m owner --uid-owner {PROXY_USER} -j ACCEPT
iptables -A SAGRUN -d {RESOLVER}/32 -p tcp --dport 53 -m owner --uid-owner {PROXY_USER} -j ACCEPT
iptables -A SAGRUN -d 169.254.0.0/16 -m owner ! --uid-owner 0 -j REJECT
# The tools' account reaches the local proxy and nothing else.
iptables -A SAGRUN -o lo -p tcp --dport {PROXY_PORT} -m owner --uid-owner {TOOLS_USER} -j ACCEPT
iptables -A SAGRUN -m owner --uid-owner {TOOLS_USER} -j REJECT
ip6tables -N SAGRUN 2>/dev/null || ip6tables -F SAGRUN
ip6tables -C OUTPUT -j SAGRUN 2>/dev/null || ip6tables -I OUTPUT 1 -j SAGRUN
ip6tables -A SAGRUN -d fe80::/10 -m owner ! --uid-owner 0 -j REJECT
ip6tables -A SAGRUN -d fd20:ce::254/128 -m owner ! --uid-owner 0 -j REJECT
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
        "workload-firewall" if request == name => Some(Tool {
            name: name.to_string(),
            hosts: Vec::new(),
            // Prevent a distribution service from loading its standalone
            // policy over SAG's existing host firewall during installation.
            install: "set -eu\nsystemctl mask nftables.service\nexport DEBIAN_FRONTEND=noninteractive\napt-get update -q\napt-get install -y -q nftables iproute2 util-linux\n".into(),
        }),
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
export GOPATH={HOME}/go GOBIN={HOME}/bin GOCACHE={HOME}/go-cache GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOFLAGS=-mod=mod
# The archive's Go may be older than the tool needs. A newer toolchain
# comes through the module proxy, which is already an install source.
export GOTOOLCHAIN=auto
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
            mirror_suffixes: vec![".ubuntu.com".into()],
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
hosts="$(printf '%s\n' {} ; {{ cat /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null || true; }} | {{ grep -oE 'https?://[A-Za-z0-9.-]+' || true; }} | sed -E 's#https?://##')"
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
                    || v4.octets()[0] >= 240
                    || (v4.octets()[0] == 198 && (18..20).contains(&v4.octets()[1]))
                    || (v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0)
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

/// Where the proxy program runs from.
pub fn proxy_binary_path() -> String {
    format!("{HOME}/proxy")
}

/// Where the proxy's rules are read from.
pub fn proxy_scope_path() -> String {
    format!("{HOME}/scope")
}

/// Where a new proxy program is uploaded, before the old one is stopped:
/// a running program's file cannot be written over.
pub fn proxy_binary_upload_path() -> String {
    format!("{HOME}/proxy.new")
}

/// Where new rules for the proxy are uploaded.
pub fn proxy_scope_upload_path() -> String {
    format!("{HOME}/scope.new")
}

/// The proxy as text, for an approver to read and an approval to name:
/// the digests of the program and of its rules, and its arguments.
pub fn proxy_canonical(proxy: &Proxy) -> String {
    let mut out = format!(
        "proxy-program sha256 {}\nproxy-rules sha256 {}\n",
        sag_ir::Digest::of(&proxy.binary),
        sag_ir::Digest::of(&proxy.scope)
    );
    for arg in &proxy.args {
        out.push_str(&format!("proxy-argument {arg:?}\n"));
    }
    out
}

/// A script that stops whatever the tools' account left running and the
/// old proxy, puts the uploaded program and rules in place, starts the
/// proxy as its own account and waits for it to listen. `None` if an
/// argument cannot be written safely: one with a NUL, or with a `$` or
/// `%`, which the service manager would rewrite.
pub fn proxy_script(proxy: &Proxy) -> Option<String> {
    if proxy.args.iter().any(|a| a.contains(['$', '%'])) {
        return None;
    }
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
    let new_binary = proxy_binary_upload_path();
    let new_scope = proxy_scope_upload_path();
    Some(format!(
        r#"set -euo pipefail
pkill -KILL -u {TOOLS_USER} 2>/dev/null || true
systemctl stop sagrun-proxy 2>/dev/null || true
systemctl reset-failed sagrun-proxy 2>/dev/null || true
mv -f {new_binary} {binary}
mv -f {new_scope} {scope}
chown root:root {binary} {scope}
chmod 0755 {binary}
chmod 0644 {scope}
systemd-run --collect --unit=sagrun-proxy --uid={PROXY_USER} --property=Restart=always {binary} {}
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

/// A script that checks, from the machine, that it is locked. It prints
/// [`LOCK_VERIFIED`] only if all of this holds:
///
/// - the machine's filter rules are in place, for both address families,
///   and attached to outgoing traffic;
/// - the tools' and the proxy's accounts exist and cannot reach the
///   metadata address, and the tools' account cannot ask for a name;
/// - the proxy's own account is what listens on the proxy's port, and the
///   tools' account can reach it;
/// - as root, which the machine's rules do not confine, none of
///   `must_fail` can be reached on port 443. These are addresses outside
///   the policy that are known to answer, so this checks the cloud's
///   firewall itself.
pub fn verify_script(must_fail: &[IpAddr]) -> String {
    let canaries: Vec<String> = must_fail
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(ToString::to_string)
        .collect();
    format!(
        r#"set -uo pipefail
fail=0
no() {{ echo "$1" >&2; fail=1; }}
iptables -C OUTPUT -j SAGRUN 2>/dev/null || no "the filter is not attached to outgoing traffic"
ip6tables -C OUTPUT -j SAGRUN 2>/dev/null || no "the IPv6 filter is not attached to outgoing traffic"
iptables -C SAGRUN -d 169.254.0.0/16 -m owner ! --uid-owner 0 -j REJECT 2>/dev/null || no "the rule that closes the metadata range is missing"
iptables -C SAGRUN -m owner --uid-owner {TOOLS_USER} -j REJECT 2>/dev/null || no "the rule that confines the tools' account is missing"
ip6tables -C SAGRUN -m owner --uid-owner {TOOLS_USER} -j REJECT 2>/dev/null || no "the IPv6 rule that confines the tools' account is missing"
sudo -u {TOOLS_USER} true 2>/dev/null || no "the tools' account cannot be used"
sudo -u {PROXY_USER} true 2>/dev/null || no "the proxy's account cannot be used"
if sudo -u {TOOLS_USER} timeout 3 bash -c 'exec 3<>/dev/tcp/{RESOLVER}/80' 2>/dev/null; then no "the tools' account can reach the metadata address"; fi
if sudo -u {PROXY_USER} timeout 3 bash -c 'exec 3<>/dev/tcp/{RESOLVER}/80' 2>/dev/null; then no "the proxy's account can reach the metadata address"; fi
if sudo -u {TOOLS_USER} timeout 3 bash -c 'exec 3<>/dev/tcp/{RESOLVER}/53' 2>/dev/null; then no "the tools' account can reach the resolver"; fi
if systemctl is-active --quiet systemd-resolved; then no "the local resolver service is running"; fi
if sudo -u {TOOLS_USER} timeout 5 getent hosts example.com >/dev/null 2>&1; then no "the tools' account can resolve names"; fi
if ! sudo -u {TOOLS_USER} timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{PROXY_PORT}' 2>/dev/null; then no "the tools' account cannot reach the proxy"; fi
ss -Hltnpe 'sport = :{PROXY_PORT}' 2>/dev/null | grep -q "uid:$(id -u {PROXY_USER})" || no "the proxy's port is not held by the proxy's account"
for ip in {canaries}; do
  if timeout 5 bash -c "exec 3<>/dev/tcp/$ip/443" 2>/dev/null; then no "the cloud's firewall let a connection out to $ip, which the policy does not allow"; fi
done
if [ "$fail" -eq 0 ]; then echo {LOCK_VERIFIED}; fi
exit "$fail"
"#,
        canaries = canaries.join(" ")
    )
}

/// The command that reads a file for [`Cloud::download`](crate::Cloud::download):
/// as the tools' account, so that nothing that account could not read
/// comes back; only a regular file, not a link; and no more than
/// [`COLLECT_LIMIT`] bytes. It prints the file in base64. `None` if the
/// path cannot be quoted.
pub fn collect_command(path: &str) -> Option<String> {
    Some(format!(
        "sudo -u {TOOLS_USER} bash -c '[ -f \"$1\" ] && [ ! -L \"$1\" ] || {{ echo \"not a regular file\" >&2; exit 3; }}; \
         [ \"$(stat -c %s -- \"$1\")\" -le {COLLECT_LIMIT} ] || {{ echo \"larger than {COLLECT_LIMIT} bytes\" >&2; exit 4; }}; \
         head -c {COLLECT_LIMIT} -- \"$1\" | base64 -w0' _ {}",
        quote(path)?
    ))
}

/// A script that runs one command as the tools' account, pointed at the
/// proxy, for at most `timeout`, and then stops anything that account
/// left running. `None` if a word cannot be quoted.
///
/// The proxy is given in the environment. A tool that does not read it
/// there must be told in its own arguments ([`proxy_url`]); without the
/// proxy it reaches nothing.
pub fn command_script(program: &str, args: &[String], timeout: Duration) -> Option<String> {
    let mut words = vec![quote(program)?];
    for a in args {
        words.push(quote(a)?);
    }
    let proxy = proxy_url();
    Some(format!(
        "cd /tmp\nrc=0\nsudo -u {TOOLS_USER} -H env PATH={HOME}/bin:/usr/local/bin:/usr/bin:/bin \
         HTTP_PROXY={proxy} HTTPS_PROXY={proxy} ALL_PROXY={proxy} http_proxy={proxy} https_proxy={proxy} \
         timeout --signal=KILL {} {} || rc=$?\npkill -KILL -u {TOOLS_USER} 2>/dev/null || true\nexit \"$rc\"\n",
        timeout.as_secs().max(1),
        words.join(" ")
    ))
}
