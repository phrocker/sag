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
| `provision` | A network and subnet of its own, a firewall that lets nothing out, an identity with no permissions, one machine that deletes itself after `max_lifetime`. Tools are installed with egress open only to the install sources, on TCP 80 and 443. If anything fails, what was made is removed | signed; names the digest of the spec, which includes the cloud account, the machine and image, and who may connect |
| `lock_egress` | The install rules go. The policy's denies are written above everything, its allows above the default deny. The proxy is uploaded and started, and the machine is asked to confirm it is confined (below). Only then does the runner count as locked | signed; names the digest of the policy and the digest of the proxy (its program, its rules, its arguments) |
| `exec` | A command, as the tools' account, with the proxy set; afterwards anything that account left running is stopped. `NotLocked` before a successful lock | none, but refused once the engagement's request has expired or been revoked |
| `collect` | A file from the machine: read as the tools' account, a regular file only, at most 64 MiB | none, with the same condition |
| `destroy` | Machine and disks, firewall rules, subnet, network, identity. Then the cloud is searched for anything with the run's name; success means the search found nothing. Safe to repeat, and works for a run this process did not create | signed |

Every resource is named `sagrun-<8 hex of the system's digest>-<12 hex run
id>`. The run id is random. Because the system is in the name, a runner
for one engagement cannot form the name of another engagement's
resources, so it cannot delete them whatever id it is given.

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
say, and it is also the resolver. So the machine's boot script:

- adds packet-filter rules: only root may reach `169.254.0.0/16`, except
  that the proxy's account may send DNS queries to the resolver; and the
  tools' account may reach only the proxy on the loopback interface;
- stops and masks the local resolver service, which would otherwise take
  questions from any account over a socket the packet filter never sees.
  The tools' account has no way to resolve a name. It asks the proxy for a
  host, and the proxy resolves it if its rules allow the host;
- denies the tools' account `cron` and `at`.

The machine's identity has no roles and the machine is created with
`--no-scopes`, so the metadata server has no access token to give.

`lock_egress` reports locked only if a check run on the machine passes:
the rules are present for both address families; the tools' and proxy's
accounts exist and cannot connect to the metadata address; the tools'
account cannot resolve a name; the proxy's port is held by the proxy's
account; and, **as root**, connections to every install source that was
open a moment ago and to two addresses that always answer (`1.1.1.1`,
`8.8.8.8`) fail unless the policy allows them. That last part tests the
cloud's firewall itself, including anything outside this crate that
overrides it, such as an organisation-level policy.

The machine has a public address, because that is how it reaches the
install sources and the targets without more infrastructure. Nothing may
arrive at it except SSH from the cloud's own tunnel range. `gcloud` puts
your Compute Engine SSH key on that one machine; project-wide keys are
blocked.

What this does not cover:

- **DNS is a way out that the firewall cannot close.** The resolver
  answers for any name on the internet. The tools' account cannot reach
  it. The proxy's account can, and so can root: whoever controls either
  can pass data out and in through DNS queries. The proxy should resolve
  only names its rules allow (Snizzle's does), which leaves root.
- **Root on the machine is not confined by the machine.** A tool that
  gains root can read instance metadata, can remove the packet-filter
  rules, and can use DNS as above. It still cannot open a connection the
  cloud's firewall does not allow. The metadata server will also give root
  a signed identity token naming the machine's service account. That
  account has no permissions, so the token grants nothing in your
  project, but a service elsewhere that trusted any Google identity token
  would accept it.
- **The proxy is not the boundary.** The cloud's firewall is. The proxy
  narrows further (it can refuse by name and port) and is what the tools'
  account is forced through. A tool that ignores the proxy settings in
  its environment reaches nothing; give such a tool the proxy in its own
  arguments (`host::proxy_url()`; for nuclei, `-proxy`).
- **Install sources are trusted for what they serve, and are wider than
  their names.** During `provision` the machine reaches the package
  mirror, the Go module proxy and checksum database, and GitHub, by
  address on TCP 80 and 443. Those addresses are shared front ends: for
  as long as the install runs, the machine can reach whatever else is
  served from them. What the sources serve is run as root. `nuclei` with
  no version is whatever is latest that day, and its templates are the
  head of their repository; ask for `nuclei@v3.x.y` to pin the program.
- **Connections already open are not cut.** Cloud firewalls track
  connections; one opened during the install could outlive the rule that
  allowed it. Nothing runs as the tools' account before the lock, and what
  that account leaves running is killed at each lock and after each
  command, but this crate does not prove no such connection exists.
- **The dead-man's switch is the cloud's.** `--max-run-duration` with
  `--instance-termination-action=DELETE` removes the machine and its disk.
  The network, firewall rules and identity are free of charge and inert
  without it, but remain until `destroy` runs. `destroy` works from the
  run's id alone, so a later process can finish the job.
- **Approvals do not expire a machine.** When the engagement's request
  ends, `exec` and `collect` stop. The machine exists until `destroy`
  (which needs a live request and an approval) or its lifetime runs out.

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

1. That the boot script completes on the stock Ubuntu 24.04 image:
   `iptables` and `ss` present, the resolver service stops cleanly and
   names still resolve for root through `/etc/resolv.conf`, `sudo` works
   without it.
2. That `gcloud compute ssh --tunnel-through-iap` connects with
   `block-project-ssh-keys=TRUE,enable-oslogin=FALSE` and passes standard
   input through to the command that reads the script, and that the first connection (when
   the key is made and propagated) settles within the retries. An
   organisation policy that requires OS Login or forbids public addresses
   will stop this; it has to be lifted for the project.
3. That `nuclei` builds: the archive's Go fetches the newer toolchain it
   needs through the module proxy (`GOTOOLCHAIN=auto`), on the default
   `e2-standard-2` machine with a 30 GB disk.
4. That the lock check passes on a healthy runner, in particular the line
   that looks for the proxy's account on its port (`ss -Hltnpe`), and
   fails when a rule is removed by hand.
5. That `--max-run-duration` with deletion is accepted for a standard
   machine without further flags.
6. That a search straight after `destroy` no longer lists the service
   account. Listing can lag deletion; if it does, `destroy` reports the
   account as left behind and a second `destroy` succeeds.
7. That the machine deletes itself at `max_lifetime` if left alone.
