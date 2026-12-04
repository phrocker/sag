//! Google Cloud, through the `gcloud` command-line tool.
//!
//! Every operation is one `gcloud` invocation, built here as a list of
//! arguments and run by an [`Exec`]. The arguments are what the tests
//! check; running them needs an account and is left to the live tests.
//!
//! What this backend relies on, all of it Google Cloud's documented
//! behaviour:
//!
//! - A network made with `--subnet-mode=custom` has no subnets and no
//!   rules of its own. With no matching rule, egress is allowed and
//!   ingress is denied, which is why the runner's baseline denies all
//!   egress explicitly.
//! - A machine created with `--max-run-duration` and
//!   `--instance-termination-action=DELETE` is deleted by Compute Engine
//!   when the time is up, with its boot disk. Nothing has to be running
//!   elsewhere for that to happen.
//! - A service account that has been granted no roles can do nothing, and
//!   a machine created with `--no-scopes` gets no access token for it.
//! - A machine can always reach its metadata server at 169.254.169.254;
//!   firewall rules do not apply to that traffic. The address is closed on
//!   the machine itself (see [`crate::host`]).
//! - Commands reach the machine over SSH through Identity-Aware Proxy, so
//!   the only ingress the network allows is from that service's range.
//!   With `block-project-ssh-keys`, the key `gcloud` makes for this goes
//!   in the machine's own metadata and is gone when the machine is.

use std::io::{Read, Write as _};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::cloud::{Cloud, CloudError, Found, InstanceSpec, Kind, Output, Placement};
use crate::host::{collect_command, quote};
use crate::policy::{Cidr, Direction, FirewallRule, Ports, Verdict};

/// Runs a program and waits for it.
pub trait Exec {
    /// Runs `argv` with `stdin` as its input, for at most `timeout`.
    fn exec(
        &mut self,
        argv: &[String],
        stdin: &[u8],
        timeout: Duration,
    ) -> Result<Output, CloudError>;
}

/// The most of a command's output, or of its error output, that is kept.
/// What a machine prints is not trusted to be small. Large enough for a
/// collected file of [`COLLECT_LIMIT`](crate::host::COLLECT_LIMIT) bytes
/// in base64.
pub const OUTPUT_LIMIT: u64 = 128 * 1024 * 1024;

/// The command a machine is given to run a script sent on standard input.
pub const RUN_COMMAND: &str = r#"sudo bash -c 's=$(cat); exec bash -c "$s" < /dev/null'"#;

/// Runs programs on this machine.
pub struct SystemExec;

/// What a reader thread has kept so far, and whether it has finished.
type Kept = std::sync::Arc<std::sync::Mutex<(Vec<u8>, bool)>>;

/// Reads at most `limit` bytes into what is kept and throws the
/// rest away, so that the program is never blocked and memory is never
/// exhausted.
fn capped(mut from: impl Read + Send + 'static, limit: u64) -> Kept {
    let kept: Kept = Kept::default();
    let into = kept.clone();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let n = match from.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut held = into
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let room = usize::try_from(limit)
                .unwrap_or(usize::MAX)
                .saturating_sub(held.0.len());
            held.0.extend_from_slice(&buffer[..n.min(room)]);
        }
        into.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1 = true;
    });
    kept
}

/// What was kept, waiting a moment for the reader to finish. Something
/// the program started may have outlived it and still hold the pipe open;
/// that is not waited for.
fn taken(kept: Option<Kept>) -> String {
    let Some(kept) = kept else {
        return String::new();
    };
    for _ in 0..50 {
        if kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let held = kept
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    String::from_utf8_lossy(&held.0).into_owned()
}

impl Exec for SystemExec {
    fn exec(
        &mut self,
        argv: &[String],
        stdin: &[u8],
        timeout: Duration,
    ) -> Result<Output, CloudError> {
        SystemExec::run(argv, stdin, timeout, OUTPUT_LIMIT)
    }
}

impl SystemExec {
    /// Runs `argv` with `stdin` as its input for at most `timeout`,
    /// keeping at most `limit` bytes of its output and as much of its
    /// error output. When the time is up, the program and everything it
    /// started are ended.
    pub fn run(
        argv: &[String],
        stdin: &[u8],
        timeout: Duration,
        limit: u64,
    ) -> Result<Output, CloudError> {
        let fail = |what: &str, e: std::io::Error| CloudError(format!("{what} {}: {e}", argv[0]));
        let mut command = Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // A process group of its own, so that when its time is up the
        // program and everything it started can be ended together.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command.spawn().map_err(|e| fail("could not start", e))?;
        // Output is read while input is written, so that neither side can
        // fill a pipe and stop the other, and input is written off this
        // thread, so that a program that never reads cannot hold it up.
        let stdout = child.stdout.take().map(|out| capped(out, limit));
        let stderr = child.stderr.take().map(|out| capped(out, limit));
        if let Some(mut input) = child.stdin.take() {
            let bytes = stdin.to_vec();
            std::thread::spawn(move || {
                // A command that does not read its input closes the pipe;
                // that is not a failure of the command.
                let _ = input.write_all(&bytes);
            });
        }
        let deadline = std::time::Instant::now() + timeout.max(Duration::from_secs(1));
        let status = loop {
            match child
                .try_wait()
                .map_err(|e| fail("could not wait for", e))?
            {
                Some(status) => break status,
                None if std::time::Instant::now() >= deadline => {
                    let group = format!("-{}", child.id());
                    let _ = Command::new("kill")
                        .args(["-KILL", "--", &group])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    let _ = child.kill();
                    break child.wait().map_err(|e| fail("could not wait for", e))?;
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        Ok(Output {
            exit_code: status.code(),
            stdout: taken(stdout),
            stderr: taken(stderr),
        })
    }
}

/// Writes `contents` to a new file only this user can read, in a new
/// directory only this user can enter, and returns both paths. The names
/// are not guessable and nothing that already exists is written to.
fn private_file(contents: &[u8]) -> std::io::Result<(std::path::PathBuf, std::path::PathBuf)> {
    use std::hash::{BuildHasher, Hasher};
    // The standard library seeds this from the operating system.
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    let dir = std::env::temp_dir().join(format!("sagrun-{:016x}", hasher.finish()));
    let mut make = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
    make.create(&dir)?;
    let file = dir.join("startup.sh");
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    open.open(&file)?.write_all(contents)?;
    Ok((dir, file))
}

/// How machines are made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    /// The machine type.
    pub machine_type: String,
    /// The image family.
    pub image_family: String,
    /// The project the image family is in.
    pub image_project: String,
    /// The size of the boot disk, in gigabytes.
    pub disk_gb: u32,
}

impl Default for Machine {
    fn default() -> Self {
        Machine {
            // Building a scanner from source needs the memory and the disk.
            machine_type: "e2-standard-2".into(),
            image_family: "ubuntu-2404-lts-amd64".into(),
            image_project: "ubuntu-os-cloud".into(),
            disk_gb: 30,
        }
    }
}

/// Google Cloud, in one project.
pub struct Gcloud<E: Exec> {
    project: String,
    machine: Machine,
    exec: E,
}

/// The placement for a region or zone hint: a zone is used as given, and
/// a region gets its `a` zone. `None` if the hint is not the name of
/// either.
pub fn placement(hint: &str) -> Option<Placement> {
    let plain = !hint.is_empty()
        && hint
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let parts: Vec<&str> = hint.split('-').collect();
    if !plain {
        return None;
    }
    match parts.as_slice() {
        [_, _] => Some(Placement {
            region: hint.to_string(),
            zone: format!("{hint}-a"),
        }),
        [a, b, zone] if zone.len() == 1 => Some(Placement {
            region: format!("{a}-{b}"),
            zone: hint.to_string(),
        }),
        _ => None,
    }
}

impl<E: Exec> Gcloud<E> {
    /// Google Cloud in `project`, with `gcloud` run by `exec`.
    pub fn new(project: &str, machine: Machine, exec: E) -> Self {
        Gcloud {
            project: project.to_string(),
            machine,
            exec,
        }
    }

    /// The runner of programs, to look at what was run.
    pub fn exec(&self) -> &E {
        &self.exec
    }

    fn email(&self, identity: &str) -> String {
        format!("{identity}@{}.iam.gserviceaccount.com", self.project)
    }

    fn gcloud(
        &mut self,
        args: &[&str],
        stdin: &[u8],
        timeout: Duration,
    ) -> Result<Output, CloudError> {
        let mut argv: Vec<String> = vec!["gcloud".into()];
        argv.extend(args.iter().map(|a| a.to_string()));
        argv.push(format!("--project={}", self.project));
        argv.push("--quiet".into());
        self.exec.exec(&argv, stdin, timeout)
    }

    /// Runs a command that must succeed.
    fn must(&mut self, what: &str, args: &[&str]) -> Result<Output, CloudError> {
        let out = self.gcloud(args, b"", Duration::from_secs(600))?;
        if out.succeeded() {
            Ok(out)
        } else {
            Err(CloudError(format!("{what}: {}", out.stderr.trim())))
        }
    }

    /// Runs a delete, which also succeeds if the thing is already gone.
    fn gone(&mut self, what: &str, args: &[&str]) -> Result<(), CloudError> {
        let out = self.gcloud(args, b"", Duration::from_secs(600))?;
        let missing = ["was not found", "NOT_FOUND", "notFound", "does not exist"]
            .iter()
            .any(|m| out.stderr.contains(m));
        if out.succeeded() || missing {
            Ok(())
        } else {
            Err(CloudError(format!("{what}: {}", out.stderr.trim())))
        }
    }

    fn ssh(
        &mut self,
        instance: &str,
        placement: &Placement,
        command: &str,
        stdin: &[u8],
        timeout: Duration,
    ) -> Result<Output, CloudError> {
        let zone = format!("--zone={}", placement.zone);
        let command = format!("--command={command}");
        let out = self.gcloud(
            &[
                "compute",
                "ssh",
                instance,
                &zone,
                "--tunnel-through-iap",
                &command,
            ],
            stdin,
            timeout,
        )?;
        // 255 is how ssh says the connection itself failed.
        if out.exit_code == Some(255) {
            return Err(CloudError(format!(
                "could not connect to {instance}: {}",
                out.stderr.trim()
            )));
        }
        Ok(out)
    }

    fn names(&mut self, kind: Kind, args: &[&str], prefix: &str) -> Result<Vec<Found>, CloudError> {
        let filter = format!("--filter=name~^{prefix}");
        let mut full: Vec<&str> = args.to_vec();
        full.push(&filter);
        full.push("--format=value(name)");
        let out = self.must("listing", &full)?;
        Ok(out
            .stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|name| Found {
                kind,
                name: name.to_string(),
            })
            .collect())
    }
}

fn ranges(list: &[Cidr]) -> String {
    list.iter()
        .map(Cidr::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The arguments of the `gcloud` command that creates `rule` on
/// `network`, after `gcloud`.
pub fn firewall_args(network: &str, rule: &FirewallRule) -> Vec<String> {
    let (direction, far_end) = match rule.direction {
        Direction::Egress => ("EGRESS", "--destination-ranges"),
        Direction::Ingress => ("INGRESS", "--source-ranges"),
    };
    let action = match rule.verdict {
        Verdict::Allow => "ALLOW",
        Verdict::Deny => "DENY",
    };
    let ports = match &rule.ports {
        Ports::All => "all".to_string(),
        Ports::Tcp(ports) => ports
            .iter()
            .map(|p| format!("tcp:{p}"))
            .collect::<Vec<_>>()
            .join(","),
    };
    vec![
        "compute".into(),
        "firewall-rules".into(),
        "create".into(),
        rule.name.clone(),
        format!("--network={network}"),
        format!("--direction={direction}"),
        format!("--action={action}"),
        format!("--rules={ports}"),
        format!("--priority={}", rule.priority),
        format!("{far_end}={}", ranges(&rule.ranges)),
    ]
}

/// Decodes standard base64, ignoring line breaks. `None` if it is not
/// base64.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let clean: Vec<u8> = text.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    let last = clean.len() / 4;
    for (i, chunk) in clean.chunks(4).enumerate() {
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != last) {
            return None;
        }
        let mut word = 0u32;
        for c in &chunk[..4 - pad] {
            word = (word << 6) | value(*c)?;
        }
        word <<= 6 * pad as u32;
        let bytes = word.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

impl<E: Exec> Cloud for Gcloud<E> {
    fn create_network(&mut self, name: &str, description: &str) -> Result<(), CloudError> {
        let description = format!("--description={description}");
        self.must(
            "creating the network",
            &[
                "compute",
                "networks",
                "create",
                name,
                "--subnet-mode=custom",
                &description,
            ],
        )
        .map(|_| ())
    }

    fn create_subnet(
        &mut self,
        name: &str,
        network: &str,
        region: &str,
        range: &Cidr,
    ) -> Result<(), CloudError> {
        let (network, region, range) = (
            format!("--network={network}"),
            format!("--region={region}"),
            format!("--range={range}"),
        );
        self.must(
            "creating the subnet",
            &[
                "compute", "networks", "subnets", "create", name, &network, &region, &range,
            ],
        )
        .map(|_| ())
    }

    fn create_identity(&mut self, name: &str, description: &str) -> Result<String, CloudError> {
        let (description, display) = (
            format!("--description={description}"),
            format!("--display-name={name}"),
        );
        // Created, and granted nothing: no role binding is ever made for it.
        self.must(
            "creating the service account",
            &[
                "iam",
                "service-accounts",
                "create",
                name,
                &description,
                &display,
            ],
        )?;
        Ok(self.email(name))
    }

    fn create_firewall_rule(
        &mut self,
        network: &str,
        rule: &FirewallRule,
    ) -> Result<(), CloudError> {
        let args = firewall_args(network, rule);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.must("creating a firewall rule", &args).map(|_| ())
    }

    fn create_instance(&mut self, spec: &InstanceSpec) -> Result<(), CloudError> {
        let (dir, script) = private_file(spec.startup_script.as_bytes())
            .map_err(|e| CloudError(format!("could not write the startup script: {e}")))?;
        let labels: Vec<String> = spec
            .labels
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let args = [
            "compute".to_string(),
            "instances".into(),
            "create".into(),
            spec.name.clone(),
            format!("--zone={}", spec.placement.zone),
            format!("--machine-type={}", self.machine.machine_type),
            format!("--image-family={}", self.machine.image_family),
            format!("--image-project={}", self.machine.image_project),
            format!("--boot-disk-size={}GB", self.machine.disk_gb),
            format!("--subnet={}", spec.subnet),
            format!("--service-account={}", spec.identity),
            "--no-scopes".into(),
            format!("--max-run-duration={}s", spec.max_lifetime.as_secs()),
            "--instance-termination-action=DELETE".into(),
            "--metadata=block-project-ssh-keys=TRUE,enable-oslogin=FALSE".into(),
            format!("--metadata-from-file=startup-script={}", script.display()),
            format!("--labels={}", labels.join(",")),
            format!("--description={}", spec.description),
            "--shielded-secure-boot".into(),
        ];
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let made = self.must("creating the machine", &args).map(|_| ());
        let _ = std::fs::remove_dir_all(&dir);
        made
    }

    fn run(
        &mut self,
        instance: &str,
        placement: &Placement,
        script: &str,
        timeout: Duration,
    ) -> Result<Output, CloudError> {
        // The script goes in on standard input, so nothing in it has to
        // survive being quoted. It is read whole before any of it runs,
        // and then runs with no input: otherwise a program the script
        // starts could read the rest of the script as its own input, and
        // the lines after it would never run.
        self.ssh(instance, placement, RUN_COMMAND, script.as_bytes(), timeout)
    }

    fn upload(
        &mut self,
        instance: &str,
        placement: &Placement,
        path: &str,
        contents: &[u8],
    ) -> Result<(), CloudError> {
        let path = quote(path)
            .ok_or_else(|| CloudError("the path cannot be written in a command".into()))?;
        let out = self.ssh(
            instance,
            placement,
            &format!("sudo dd of={path} status=none"),
            contents,
            Duration::from_secs(600),
        )?;
        if out.succeeded() {
            Ok(())
        } else {
            Err(CloudError(format!(
                "could not write {path}: {}",
                out.stderr.trim()
            )))
        }
    }

    fn download(
        &mut self,
        instance: &str,
        placement: &Placement,
        path: &str,
    ) -> Result<Vec<u8>, CloudError> {
        let command = collect_command(path)
            .ok_or_else(|| CloudError("the path cannot be written in a command".into()))?;
        let out = self.ssh(instance, placement, &command, b"", Duration::from_secs(600))?;
        if !out.succeeded() {
            return Err(CloudError(format!(
                "could not read {path}: {}",
                out.stderr.trim()
            )));
        }
        base64_decode(&out.stdout)
            .ok_or_else(|| CloudError(format!("what came back for {path} was damaged")))
    }

    fn delete_instance(&mut self, name: &str, placement: &Placement) -> Result<(), CloudError> {
        let zone = format!("--zone={}", placement.zone);
        self.gone(
            "deleting the machine",
            &[
                "compute",
                "instances",
                "delete",
                name,
                &zone,
                "--delete-disks=all",
            ],
        )
    }

    fn delete_firewall_rule(&mut self, name: &str) -> Result<(), CloudError> {
        self.gone(
            "deleting a firewall rule",
            &["compute", "firewall-rules", "delete", name],
        )
    }

    fn delete_subnet(&mut self, name: &str, region: &str) -> Result<(), CloudError> {
        let region = format!("--region={region}");
        self.gone(
            "deleting the subnet",
            &["compute", "networks", "subnets", "delete", name, &region],
        )
    }

    fn delete_network(&mut self, name: &str) -> Result<(), CloudError> {
        self.gone(
            "deleting the network",
            &["compute", "networks", "delete", name],
        )
    }

    fn delete_identity(&mut self, name: &str) -> Result<(), CloudError> {
        let email = self.email(name);
        self.gone(
            "deleting the service account",
            &["iam", "service-accounts", "delete", &email],
        )
    }

    fn describe(&self) -> String {
        format!(
            "Google Cloud project {}, machine {} with {} GB, image {}/{}",
            self.project,
            self.machine.machine_type,
            self.machine.disk_gb,
            self.machine.image_project,
            self.machine.image_family
        )
    }

    fn list(&mut self, prefix: &str) -> Result<Vec<Found>, CloudError> {
        // The prefix goes into a filter. Only names this crate makes do.
        if prefix.is_empty()
            || !prefix
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(CloudError(format!("{prefix} is not a prefix to search by")));
        }
        let mut found = self.names(Kind::Instance, &["compute", "instances", "list"], prefix)?;
        found.extend(self.names(
            Kind::FirewallRule,
            &["compute", "firewall-rules", "list"],
            prefix,
        )?);
        found.extend(self.names(
            Kind::Subnet,
            &["compute", "networks", "subnets", "list"],
            prefix,
        )?);
        found.extend(self.names(Kind::Network, &["compute", "networks", "list"], prefix)?);
        let filter = format!("--filter=email~^{prefix}");
        let accounts = self.must(
            "listing service accounts",
            &[
                "iam",
                "service-accounts",
                "list",
                &filter,
                "--format=value(email)",
            ],
        )?;
        found.extend(
            accounts
                .stdout
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(|email| Found {
                    kind: Kind::Identity,
                    name: email.split('@').next().unwrap_or(email).to_string(),
                }),
        );
        // The filters match by beginning. Keep exactly the prefix and what
        // continues it after a hyphen, so that a longer name that merely
        // starts the same way is never taken for one of ours.
        let continued = format!("{prefix}-");
        found.retain(|f| f.name == prefix || f.name.starts_with(&continued));
        Ok(found)
    }
}
