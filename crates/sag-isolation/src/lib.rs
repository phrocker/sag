//! Disposable cloud runners with locked egress, each consequential step a
//! signed and approved SAG action.
//!
//! A runner is one throwaway machine in a network of its own. It is for
//! running something you do not fully trust, a scanner and the templates
//! it loads, somewhere that can reach only what an engagement allows and
//! that leaves nothing behind.
//!
//! # The lifecycle
//!
//! 1. [`Runner::provision`] makes the network, an identity with no
//!    permissions and the machine, with nothing allowed out, then opens
//!    egress to the install sources only and installs the tools. The
//!    machine is set to delete itself after its maximum lifetime.
//! 2. [`Runner::lock_egress`] replaces the install rules with an
//!    [`EgressPolicy`] it is handed, starts a proxy on the machine, and
//!    checks from the machine that the lock holds.
//! 3. [`Runner::exec`] and [`Runner::collect`] run commands and fetch
//!    files. `exec` is refused until the lock has succeeded.
//! 4. [`Runner::destroy`] removes everything and then searches the cloud
//!    to make sure.
//!
//! # What SAG adds
//!
//! Provisioning, locking and destroying are operations of a `Runner`
//! resource in a SAG system ([`system`]). Each one is carried out by the
//! reference monitor, and so only with a request the engagement's
//! operator signed, a request to act signed by the controller, and an
//! approval signed by the approver for that exact step: the approval
//! names the digest of the machine's specification or of the egress
//! policy. Every signature is over the system's digest, which is how a
//! runner is bound to one engagement. [`Runner::records`] keeps each step
//! with its signatures, and [`StepRecord::verify`] checks one later.
//!
//! # What this crate does not decide
//!
//! The egress policy. It is given a policy and applies exactly that; the
//! one thing it will do is refuse a policy that allows the cloud's
//! metadata address.
//!
//! # Providers
//!
//! The lifecycle is written against [`Cloud`]. [`gcp::Gcloud`] is Google
//! Cloud; [`fake::FakeCloud`] is an in-memory cloud for tests. Another
//! provider is another implementation of the trait.
//!
//! # What has and has not been run
//!
//! Everything here is tested against the in-memory cloud, and the
//! `gcloud` commands are tested as text. Nothing in this crate has yet
//! been run against a real Google Cloud project from this repository's
//! tests: that needs credentials, and is behind the `live-gcp` feature.

#![forbid(unsafe_code)]

pub mod cloud;
pub mod fake;
pub mod gcp;
pub mod host;
mod namespace;
pub mod policy;
mod runner;
pub mod system;

pub use cloud::{Cloud, CloudError, Found, InstanceSpec, Kind, Output, Placement};
pub use host::{Proxy, Sources};
pub use policy::{Cidr, EgressPolicy};
pub use runner::{Approve, Ask, Config, Error, RunHandle, RunSpec, Runner, Sign, StepRecord};
