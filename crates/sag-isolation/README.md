# sag-isolation

Disposable machines in a cloud account, for running tools that must reach
a fixed set of addresses and nothing else, where every step that creates,
opens or removes something is approved and signed under a SAG system.

It was written for a scanner orchestrator: make a throwaway machine,
install the tools, lock its network to the engagement's targets, run,
collect, destroy.

**Status.** The logic is tested against an in-memory cloud, and the
Google Cloud backend is tested as the commands it would run. **Nothing
here has yet been run against a real Google Cloud project.** The live test
is in `tests/live_gcp.rs`; until it has passed in your project, treat the
backend as unproven. The parts most likely to need adjusting on a first
run are listed under [What a live run must confirm](#what-a-live-run-must-confirm).

## The lifecycle

| Step | What happens | Approval |
|---|---|---|
| `provision` | A network and subnet of its own, a firewall that lets nothing out, an identity with no permissions, one machine that deletes itself after `max_lifetime`. Tools are installed with egress open only to the install sources, on TCP 80 and 443. If anything fails, what was made is removed | signed, names the digest of the spec |
| `lock_egress` | The install rules go. The policy's denies are written above everything, its allows above the default deny. The proxy is uploaded and started, and the machine is asked to confirm it is confined. Only then does the runner count as locked | signed, names the digest of the policy |
| `exec` | A command, as the tools' account, with the proxy set. `NotLocked` before a successful lock | none: it cannot reach anything the lock does not allow |
| `collect` | A file from the machine | none |
| `destroy` | Machine and disks, firewall rules, subnet, network, identity. Then the cloud is searched for anything with the run's name; success means the search found nothing. Safe to repeat, and works for a run this process did not create | signed |

## What SAG adds

The three steps are operations of a resource called `Runner` in a SAG
system (`system::runner_system` builds one; `system::check` refuses a
system that would let a step through ungated). For each step:

1. The approver is shown the step in full (`Ask::detail`: the spec, or the
   policy as canonical text) and signs an approval for that exact action,
   which carries the digest of what was shown.
2. The controller signs a request to act.
3. The monitor checks both, and that the engagement's request is live,
   and only then calls the code that touches the cloud.
4. A `StepRecord` is kept with both signatures. `StepRecord::verify`
   checks one later, from the system file and the request's digest alone.

Every signature is over the system's digest, so approvals for one
engagement mean nothing in another. The machine is labelled with the
digest too. Sign with keys that are not on the machine that runs this, or
the approval adds nothing: `Approve` is a trait so that it can be a person
at a prompt, a hardware key, or another service.

## What confines the machine

Two layers, because the first cannot do all of it.

**The cloud's firewall** carries the policy: deny rules at priority 100,
allow rules at 1000, deny-everything at 65000. The default deny is
explicit because a network with no matching egress rule lets traffic out.
The policy is applied as given. It is never widened, and if it would
permit `169.254.169.254` it is refused, not repaired.

**The machine itself** closes what the firewall cannot. On Google Cloud,
[firewall rules do not apply to the metadata server](https://cloud.google.com/firewall/docs/firewalls#alwaysallowed):
`169.254.169.254` is always reachable from the machine, whatever the rules
say. So the machine's first-boot script adds packet-filter rules: only
root may reach `169.254.0.0/16` (with one exception, the system resolver's
DNS), and the tools' account may reach only the proxy on the loopback
interface. The machine's identity has no roles and the machine is created
with `--no-scopes`, so there is no access token to steal in any case.
`lock_egress` runs a check on the machine that the rules are present and
that the tools' and proxy's accounts cannot open a connection to the
metadata address, and reports locked only if it passes.

The machine has a public address, because that is how it reaches the
install sources and the targets without more infrastructure. Nothing may
arrive at it except SSH from the cloud's own tunnel range, and it accepts
only the key made for that session.

What this does not cover:

- **Root on the machine can reach the metadata server.** The guest agent
  needs it. A tool that gains root on the runner can read instance
  metadata (no credentials are there) and remove the packet-filter rules.
  It still cannot pass the cloud's firewall.
- **The proxy is not the boundary.** The cloud's firewall is. The proxy
  narrows further (it can refuse by name and port) and is what the tools'
  account is forced through.
- **Install sources are trusted for what they serve.** During `provision`
  the machine reaches the package mirror, the Go module proxy and checksum
  database, and GitHub. Their names are resolved on the machine and only
  names the configuration lists are opened, but what they serve is run.
- **The dead-man's switch is the cloud's.** `--max-run-duration` with
  `--instance-termination-action=DELETE` removes the machine and its disk.
  The network, firewall rules and identity are free of charge and inert
  without it, but remain until `destroy` runs. `destroy` works from the
  run's id alone, so a later process can finish the job.

## Other clouds

`Cloud` is the whole surface a provider implements: about a dozen
operations (make and delete a network, subnet, identity, firewall rule,
machine; run, upload, download; list by name prefix). The lifecycle, the
approvals, the translation of a policy into rules and all the failure
handling are above it and shared. `FirewallRule` is written in terms AWS
and Azure also have (direction, verdict, priority, ranges, ports); a
backend for either has to check two things this one found the hard way:
whether its metadata address can be blocked at the network, and what its
firewall does when no rule matches.

## Using it

```rust,ignore
let cloud = Gcloud::new("my-project", Machine::default(), SystemExec);
let mut runner = Runner::new(
    cloud, netlist, sag_evidence::hybrid::verify,
    &evidence, request,             // the engagement's signed request
    Box::new(controller_key),       // impl Sign
    Box::new(approver),             // impl Approve
    Box::new(unix_time),
    Config::gcp(),
)?;
let run = runner.provision(&spec)?;
runner.lock_egress(&run.id, &policy, &proxy)?;
let out = runner.exec(&run.id, "nuclei", &args, timeout)?;
let findings = runner.collect(&run.id, "/tmp/findings.json")?;
runner.destroy(&run)?;
```

The account that runs this needs, in the project: Compute Instance Admin,
Compute Security Admin, Compute Network Admin, Service Account Admin,
Service Account User, and IAP-secured Tunnel User. The APIs needed are
Compute Engine, IAM and Identity-Aware Proxy.

## Testing

```sh
cargo test -p sag-isolation                      # no account needed
python3 scripts/mutation_test.py sag-isolation   # every rule has a fault its tests catch
```

The live test creates and destroys real resources and costs a few cents:

```sh
SAG_GCP_PROJECT=my-project SAG_GCP_REGION=us-central1 \
  cargo test -p sag-isolation --features live-gcp --test live_gcp -- --nocapture
```

## What a live run must confirm

These were written from documentation, not from a run:

1. That the first-boot script completes on the stock Ubuntu 24.04 image
   (`iptables` present, `systemd-resolve` the resolver's account name).
2. That `gcloud compute ssh --tunnel-through-iap` connects with
   `block-project-ssh-keys=TRUE,enable-oslogin=FALSE` and passes standard
   input through to `sudo bash -s`.
3. That the install hosts listed for `nuclei` are all it needs. The Go
   toolchain from the Ubuntu archive is used so that no toolchain download
   is needed; if `go install` asks for a newer one, the host it fetches
   from must be added to `Sources`.
4. That the on-machine lock check passes on a healthy runner and fails
   when a rule is removed by hand.
5. That a search after `destroy` finds nothing, and that the machine
   deletes itself at `max_lifetime` if left alone.
