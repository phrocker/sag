//! What a cloud must be able to do for a runner to live in it.
//!
//! The trait is in terms every major provider has: a private network, a
//! subnet, firewall rules, an identity with no permissions, and one
//! machine. A provider is a type that implements [`Cloud`]; the lifecycle
//! in [`crate::Runner`] is written once against it.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use crate::policy::{Cidr, FirewallRule};

/// Why a cloud operation did not succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudError(pub String);

impl fmt::Display for CloudError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CloudError {}

/// The kind of a cloud resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A virtual machine, with its disks.
    Instance,
    /// A firewall rule.
    FirewallRule,
    /// A subnet.
    Subnet,
    /// A private network.
    Network,
    /// A service identity.
    Identity,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Kind::Instance => "instance",
            Kind::FirewallRule => "firewall rule",
            Kind::Subnet => "subnet",
            Kind::Network => "network",
            Kind::Identity => "identity",
        })
    }
}

/// A resource found in the cloud.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Found {
    /// What it is.
    pub kind: Kind,
    /// Its name.
    pub name: String,
}

/// Where a runner is placed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    /// The region, for the subnet.
    pub region: String,
    /// The zone, for the machine.
    pub zone: String,
}

/// The machine to create.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceSpec {
    /// Its name.
    pub name: String,
    /// Where it goes.
    pub placement: Placement,
    /// The subnet it is attached to.
    pub subnet: String,
    /// The identity it runs as. That identity has no permissions.
    pub identity: String,
    /// The machine deletes itself, disks included, after this long, whether
    /// or not anything asks it to.
    pub max_lifetime: Duration,
    /// Run once at first boot, as root.
    pub startup_script: String,
    /// Labels, for finding what belongs to what.
    pub labels: BTreeMap<String, String>,
    /// A sentence saying what this is and whose.
    pub description: String,
}

/// What a command printed and how it ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// The exit status, if the command ended by itself.
    pub exit_code: Option<i32>,
    /// What it wrote to standard output.
    pub stdout: String,
    /// What it wrote to standard error.
    pub stderr: String,
}

impl Output {
    /// Whether the command ran and exited with zero.
    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0)
    }
}

/// A cloud a runner can live in.
///
/// Every `delete_*` succeeds when the thing is already gone: tearing down
/// twice, or after a creation that half failed, must work. Nothing here
/// decides policy; the rules it is given are applied as given.
pub trait Cloud {
    /// Creates an empty private network: no subnets, no rules.
    fn create_network(&mut self, name: &str, description: &str) -> Result<(), CloudError>;
    /// Creates a subnet of `network`.
    fn create_subnet(
        &mut self,
        name: &str,
        network: &str,
        region: &str,
        range: &Cidr,
    ) -> Result<(), CloudError>;
    /// Creates an identity with no permissions at all and returns how the
    /// cloud refers to it.
    fn create_identity(&mut self, name: &str, description: &str) -> Result<String, CloudError>;
    /// Creates a firewall rule on `network`, exactly as given.
    fn create_firewall_rule(
        &mut self,
        network: &str,
        rule: &FirewallRule,
    ) -> Result<(), CloudError>;
    /// Creates the machine.
    fn create_instance(&mut self, spec: &InstanceSpec) -> Result<(), CloudError>;

    /// Runs a shell script on the machine as root and waits for it.
    fn run(
        &mut self,
        instance: &str,
        placement: &Placement,
        script: &str,
        timeout: Duration,
    ) -> Result<Output, CloudError>;
    /// Writes a file on the machine, owned by root.
    fn upload(
        &mut self,
        instance: &str,
        placement: &Placement,
        path: &str,
        contents: &[u8],
    ) -> Result<(), CloudError>;
    /// Reads a file from the machine.
    fn download(
        &mut self,
        instance: &str,
        placement: &Placement,
        path: &str,
    ) -> Result<Vec<u8>, CloudError>;

    /// Deletes the machine and its disks.
    fn delete_instance(&mut self, name: &str, placement: &Placement) -> Result<(), CloudError>;
    /// Deletes a firewall rule.
    fn delete_firewall_rule(&mut self, name: &str) -> Result<(), CloudError>;
    /// Deletes a subnet.
    fn delete_subnet(&mut self, name: &str, region: &str) -> Result<(), CloudError>;
    /// Deletes a network.
    fn delete_network(&mut self, name: &str) -> Result<(), CloudError>;
    /// Deletes an identity.
    fn delete_identity(&mut self, name: &str) -> Result<(), CloudError>;

    /// Where machines are made and what they are made of, in a line, for
    /// an approver to read: the account, the machine's size and its image.
    fn describe(&self) -> String;

    /// Everything that exists whose name is `prefix` or starts with
    /// `prefix-`.
    fn list(&mut self, prefix: &str) -> Result<Vec<Found>, CloudError>;
}
