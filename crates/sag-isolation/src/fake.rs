//! A cloud that exists only in memory, for tests and dry runs.
//!
//! It keeps what was created, applies firewall rules the way a real cloud
//! does ([`crate::policy::egress_verdict`]), records every command sent to
//! the machine, and can be told to fail at a chosen operation. It isolates
//! nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use crate::cloud::{Cloud, CloudError, Found, InstanceSpec, Kind, Output, Placement};
use crate::policy::{egress_verdict, Cidr, FirewallRule, Verdict};

/// A cloud in memory.
#[derive(Default)]
pub struct FakeCloud {
    /// Networks by name.
    pub networks: BTreeSet<String>,
    /// Subnets by name, with their network.
    pub subnets: BTreeMap<String, String>,
    /// Identities by name.
    pub identities: BTreeSet<String>,
    /// Firewall rules by name, with their network.
    pub rules: BTreeMap<String, (String, FirewallRule)>,
    /// Machines by name.
    pub instances: BTreeMap<String, InstanceSpec>,
    /// Files on machines, by machine and path.
    pub files: BTreeMap<(String, String), Vec<u8>>,
    /// Every script run, with the machine it ran on.
    pub scripts: Vec<(String, String)>,
    /// Every operation attempted, in order: `create network x`, ...
    pub log: Vec<String>,
    /// Fail the operation whose log line starts with this, once.
    pub fail_on: Option<String>,
    /// Fail every operation whose log line starts with this.
    pub fail_always: Option<String>,
    /// Fail the operation that would be this one in the log (counting
    /// from nothing), once.
    pub fail_at: Option<usize>,
    /// Programs started on a machine and still running: (machine, path).
    pub running: BTreeSet<(String, String)>,
    /// What the next scripts print: a script containing the key gets the
    /// output.
    pub replies: Vec<(String, Output)>,
}

impl FakeCloud {
    /// A cloud with nothing in it.
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything that exists, of every kind.
    pub fn everything(&self) -> Vec<Found> {
        let mut out: Vec<Found> = Vec::new();
        let mut add = |kind, names: Vec<&String>| {
            out.extend(names.into_iter().map(|n| Found {
                kind,
                name: n.clone(),
            }));
        };
        add(Kind::Instance, self.instances.keys().collect());
        add(Kind::FirewallRule, self.rules.keys().collect());
        add(Kind::Subnet, self.subnets.keys().collect());
        add(Kind::Network, self.networks.iter().collect());
        add(Kind::Identity, self.identities.iter().collect());
        out
    }

    /// The firewall rules on `network`.
    pub fn rules_on(&self, network: &str) -> Vec<FirewallRule> {
        self.rules
            .values()
            .filter(|(n, _)| n == network)
            .map(|(_, r)| r.clone())
            .collect()
    }

    /// Whether the cloud's firewall would let a machine on `network` open
    /// a TCP connection to `ip` on `port`.
    pub fn can_reach(&self, network: &str, ip: IpAddr, port: u16) -> bool {
        egress_verdict(&self.rules_on(network), ip, port) == Verdict::Allow
    }

    fn step(&mut self, line: String) -> Result<(), CloudError> {
        self.log.push(line.clone());
        if self.fail_at == Some(self.log.len() - 1) {
            self.fail_at = None;
            return Err(CloudError(format!("injected failure at: {line}")));
        }
        if self
            .fail_on
            .as_ref()
            .is_some_and(|f| line.starts_with(f.as_str()))
        {
            self.fail_on = None;
            return Err(CloudError(format!("injected failure at: {line}")));
        }
        if self
            .fail_always
            .as_ref()
            .is_some_and(|f| line.starts_with(f.as_str()))
        {
            return Err(CloudError(format!("injected failure at: {line}")));
        }
        Ok(())
    }

    fn fresh(&self, taken: bool, what: &str, name: &str) -> Result<(), CloudError> {
        if taken {
            Err(CloudError(format!("{what} {name} already exists")))
        } else {
            Ok(())
        }
    }

    fn machine(&self, name: &str) -> Result<(), CloudError> {
        if self.instances.contains_key(name) {
            Ok(())
        } else {
            Err(CloudError(format!("no instance called {name}")))
        }
    }
}

impl Cloud for FakeCloud {
    fn create_network(&mut self, name: &str, _description: &str) -> Result<(), CloudError> {
        self.step(format!("create network {name}"))?;
        self.fresh(self.networks.contains(name), "network", name)?;
        self.networks.insert(name.to_string());
        Ok(())
    }

    fn create_subnet(
        &mut self,
        name: &str,
        network: &str,
        _region: &str,
        _range: &Cidr,
    ) -> Result<(), CloudError> {
        self.step(format!("create subnet {name}"))?;
        self.fresh(self.subnets.contains_key(name), "subnet", name)?;
        if !self.networks.contains(network) {
            return Err(CloudError(format!("no network called {network}")));
        }
        self.subnets.insert(name.to_string(), network.to_string());
        Ok(())
    }

    fn create_identity(&mut self, name: &str, _description: &str) -> Result<String, CloudError> {
        self.step(format!("create identity {name}"))?;
        self.fresh(self.identities.contains(name), "identity", name)?;
        self.identities.insert(name.to_string());
        Ok(format!("{name}@fake.invalid"))
    }

    fn create_firewall_rule(
        &mut self,
        network: &str,
        rule: &FirewallRule,
    ) -> Result<(), CloudError> {
        self.step(format!("create rule {}", rule.name))?;
        self.fresh(self.rules.contains_key(&rule.name), "rule", &rule.name)?;
        if !self.networks.contains(network) {
            return Err(CloudError(format!("no network called {network}")));
        }
        if rule.ranges.is_empty() {
            return Err(CloudError(format!("rule {} has no ranges", rule.name)));
        }
        if rule
            .ranges
            .iter()
            .any(|c| c.is_v4() != rule.ranges[0].is_v4())
        {
            return Err(CloudError(format!(
                "rule {} mixes address families",
                rule.name
            )));
        }
        self.rules
            .insert(rule.name.clone(), (network.to_string(), rule.clone()));
        Ok(())
    }

    fn create_instance(&mut self, spec: &InstanceSpec) -> Result<(), CloudError> {
        self.step(format!("create instance {}", spec.name))?;
        self.fresh(
            self.instances.contains_key(&spec.name),
            "instance",
            &spec.name,
        )?;
        if !self.subnets.contains_key(&spec.subnet) {
            return Err(CloudError(format!("no subnet called {}", spec.subnet)));
        }
        self.instances.insert(spec.name.clone(), spec.clone());
        Ok(())
    }

    fn run(
        &mut self,
        instance: &str,
        _placement: &Placement,
        script: &str,
        _timeout: Duration,
    ) -> Result<Output, CloudError> {
        self.step(format!("run on {instance}"))?;
        self.machine(instance)?;
        self.scripts
            .push((instance.to_string(), script.to_string()));
        // Enough of a shell to follow a file that is uploaded under one
        // name and moved to another, and to know which program is running.
        for line in script.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            if let ["mv", "-f", from, to] = words[..] {
                if let Some(bytes) = self.files.remove(&(instance.to_string(), from.to_string())) {
                    self.files
                        .insert((instance.to_string(), to.to_string()), bytes);
                }
            }
            if line.starts_with("systemctl stop ") {
                self.running.retain(|(machine, _)| machine != instance);
            }
            if let Some(program) = words
                .iter()
                .position(|w| *w == "systemd-run")
                .and_then(|_| words.iter().find(|w| w.starts_with('/')))
            {
                self.running
                    .insert((instance.to_string(), program.to_string()));
            }
        }
        let reply = self
            .replies
            .iter()
            .find(|(key, _)| script.contains(key.as_str()))
            .map(|(_, out)| out.clone());
        Ok(reply.unwrap_or(Output {
            exit_code: Some(0),
            ..Output::default()
        }))
    }

    fn upload(
        &mut self,
        instance: &str,
        _placement: &Placement,
        path: &str,
        contents: &[u8],
    ) -> Result<(), CloudError> {
        self.step(format!("upload {path} to {instance}"))?;
        self.machine(instance)?;
        if self
            .running
            .contains(&(instance.to_string(), path.to_string()))
        {
            // As on a real machine: a running program's file is busy.
            return Err(CloudError(format!("{path}: Text file busy")));
        }
        self.files
            .insert((instance.to_string(), path.to_string()), contents.to_vec());
        Ok(())
    }

    fn download(
        &mut self,
        instance: &str,
        _placement: &Placement,
        path: &str,
    ) -> Result<Vec<u8>, CloudError> {
        self.step(format!("download {path} from {instance}"))?;
        self.machine(instance)?;
        self.files
            .get(&(instance.to_string(), path.to_string()))
            .cloned()
            .ok_or_else(|| CloudError(format!("{instance} has no file {path}")))
    }

    fn delete_instance(&mut self, name: &str, _placement: &Placement) -> Result<(), CloudError> {
        self.step(format!("delete instance {name}"))?;
        self.instances.remove(name);
        self.files.retain(|(machine, _), _| machine != name);
        Ok(())
    }

    fn delete_firewall_rule(&mut self, name: &str) -> Result<(), CloudError> {
        self.step(format!("delete rule {name}"))?;
        self.rules.remove(name);
        Ok(())
    }

    fn delete_subnet(&mut self, name: &str, _region: &str) -> Result<(), CloudError> {
        self.step(format!("delete subnet {name}"))?;
        if self.instances.values().any(|i| i.subnet == name) {
            return Err(CloudError(format!("subnet {name} is in use")));
        }
        self.subnets.remove(name);
        Ok(())
    }

    fn delete_network(&mut self, name: &str) -> Result<(), CloudError> {
        self.step(format!("delete network {name}"))?;
        let in_use =
            self.subnets.values().any(|n| n == name) || self.rules.values().any(|(n, _)| n == name);
        if in_use {
            return Err(CloudError(format!("network {name} is in use")));
        }
        self.networks.remove(name);
        Ok(())
    }

    fn delete_identity(&mut self, name: &str) -> Result<(), CloudError> {
        self.step(format!("delete identity {name}"))?;
        self.identities.remove(name);
        Ok(())
    }

    fn describe(&self) -> String {
        "an in-memory cloud".into()
    }

    fn list(&mut self, prefix: &str) -> Result<Vec<Found>, CloudError> {
        self.step(format!("list {prefix}"))?;
        Ok(self
            .everything()
            .into_iter()
            .filter(|f| {
                f.name == prefix
                    || f.name
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with('-'))
            })
            .collect())
    }
}
