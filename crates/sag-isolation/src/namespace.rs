//! Guest policy for the opt-in, address-pinned workload mode.

use crate::host::{quote, HOME, TOOLS_USER};
use crate::EgressPolicy;
use std::fmt::Write;
use std::time::Duration;

const NAME: &str = "sag-workload";

pub(crate) fn arm(policy: &EgressPolicy, expires_unix: u64) -> String {
    let mut rules = String::new();
    for (ranges, verdict) in [(policy.deny(), "drop"), (policy.allow(), "accept")] {
        for range in ranges.iter().filter(|range| range.is_v4()) {
            writeln!(rules, "iifname \"sagwl-host\" ip daddr {range} {verdict}")
                .expect("writing to a string");
        }
    }
    format!(
        r#"set -eu
now=$(date +%s)
test "$now" -lt {expires_unix}
lease=$(({expires_unix} - now))s
expire=$(date -d @{expires_unix} '+%Y-%m-%d %H:%M:%S')
out=$(ip -4 route show default | awk '{{ for (i=1;i<NF;i++) if ($i=="dev") {{print $(i+1); exit}} }}')
case "$out" in ''|*[!a-zA-Z0-9_.-]*) exit 1 ;; esac
ip netns add {NAME}
ip link add sagwl-host type veth peer name sagwl-guest
ip link set sagwl-guest netns {NAME}
ip addr add 172.31.255.253/30 dev sagwl-host
ip -n {NAME} addr add 172.31.255.254/30 dev sagwl-guest
nft -f - <<RULES
table inet sag_workload {{
 set lease {{
  type ipv4_addr; flags timeout;
  elements = {{ 172.31.255.254 timeout $lease }}
 }}
 chain input {{
  type filter hook input priority 0; policy accept;
  iifname "sagwl-host" drop
 }}
 chain output {{
  type filter hook output priority 0; policy accept;
  oifname "sagwl-host" drop
 }}
 chain forward {{
  type filter hook forward priority 0; policy drop;
  iifname "sagwl-host" meta time >= "$expire" drop
  oifname "sagwl-host" meta time >= "$expire" drop
  oifname "sagwl-host" ip daddr @lease ct state established accept
  iifname "sagwl-host" ip saddr @lease jump allowed
 }}
 chain allowed {{
  {rules}
 }}
}}
table ip sag_workload_nat {{
 chain postrouting {{
  type nat hook postrouting priority 100; policy accept;
  ip saddr 172.31.255.254 oifname "$out" masquerade
 }}
}}
RULES
nft list table inet sag_workload >/dev/null
nft list table ip sag_workload_nat >/dev/null
echo 1 > /proc/sys/net/ipv4/ip_forward
ip link set sagwl-host up
ip -n {NAME} link set sagwl-guest up
ip -n {NAME} link set lo up
ip -n {NAME} route add default via 172.31.255.253
test "$(date +%s)" -lt {expires_unix}
"#
    )
}

pub(crate) fn command(
    program: &str,
    args: &[String],
    timeout: Duration,
    expires_unix: u64,
) -> Option<String> {
    let words = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(quote)
        .collect::<Option<Vec<_>>>()?
        .join(" ");
    Some(format!(
        "set -eu\ntest \"$(date +%s)\" -lt {expires_unix}\ncd /tmp\nrc=0\n\
         ip netns exec {NAME} setpriv --reuid={TOOLS_USER} --regid={TOOLS_USER} \
         --clear-groups --no-new-privs --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
         env -i PATH={HOME}/bin:/usr/local/bin:/usr/bin:/bin HOME={HOME} \
         timeout --signal=KILL {} {} || rc=$?\n\
         pkill -KILL -u {TOOLS_USER} 2>/dev/null || true\nexit \"$rc\"\n",
        timeout.as_secs().max(1),
        words
    ))
}
