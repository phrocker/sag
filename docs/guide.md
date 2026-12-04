# Getting started

This walks through the whole of the preview: declare a system, check it,
sign a request, pass it on, verify it, and see an attempt to take more
than was given refused. Every command below is run in CI exactly as
written (`scripts/check_guide.py`), so if it is here, it works.

It uses the example system and its example keys. Those keys are public
and prove nothing; they are for following along. The last section makes
real ones.

## Build the tool

```sh skip
cargo build --release -p sag-cli
export PATH="$PWD/target/release:$PATH"
```

## 1. A system is a file

`examples/ledger_os.sag` declares LedgerOS: an operator's request enters
at an analyst, who can read a ledger and call a model, and can hand a
writer the right to append, which works only with an approval. The
language is described in [language.md](language.md).
`examples/ledger_os.keyed.sag` is the same system with a key for each
principal.

```sh
sagc check examples/ledger_os.keyed.sag
```

`check` compiles the text and validates the system. The digest it prints
is the system's name: every signature made for this system is over that
digest, so evidence for one system is no use in another, and changing
anything in the file (a key, a constraint, a gate) makes a different
system.

```sh
sagc digest examples/ledger_os.keyed.sag
```

A mistake is reported with its place:

```sh fails
printf 'SYSTEM Broken VERSION 1;\nBIND Ghost -> Ledger.read;\n' > broken.sag
sagc check broken.sag
```

## 2. A request is a signed artifact

Authority enters a system only at a declared origin, signed by that
origin's principal. Write the request down, naming the system by its
digest. It may hold at most what the origin grants.

```sh
cat > request.sagev <<END
EVIDENCE FOR "$(sagc digest examples/ledger_os.keyed.sag)";

ARTIFACT {
  ORIGINATE operator-request NONCE 1;
  AT Analyst;
  MAY Ledger.read WHERE account in {"acct-7"};
  MAY Ledger.append WHERE account in {"acct-7"} VIA CommitGate;
  MAY Model.complete;
  EXPIRES 4000000000;
}
END
sagc sign examples/ledger_os.keyed.sag request.sagev examples/keys/operator.key > signed.sagev
sagc verify examples/ledger_os.keyed.sag signed.sagev
```

`EXPIRES` is a time in seconds; `verify` compares it with the clock, or
with the time given after `--now`. The operator asked for one account
although the origin would have granted two: a request can always ask for
less.

`sign` put a comment above the artifact giving its name. A later step
refers to it by that name.

```sh
ROOT=$(grep '^# ' signed.sagev | head -1 | cut -c3-)
echo "$ROOT"
```

## 3. Passing it on can only narrow it

The analyst sends the request to the writer over the declared channel.
The message may carry at most what the request holds and the channel
forwards, and it is the analyst who signs.

```sh
cat signed.sagev > chain.sagev
cat >> chain.sagev <<END

ARTIFACT {
  CONTINUE "$ROOT" OVER analyst-to-writer DO propose;
  AT Writer;
  MAY Ledger.append WHERE account in {"acct-7"} VIA CommitGate;
  EXPIRES 4000000000;
}
END
sagc sign examples/ledger_os.keyed.sag chain.sagev examples/keys/analyst.key > chain.signed.sagev
sagc verify examples/ledger_os.keyed.sag chain.signed.sagev
```

`verify` reports, for each artifact, where the request now is and what it
may still do there. That answer is computed from the system and the
signatures. Nothing in it is taken on the artifact's word.

## 4. Taking more is refused

Suppose the analyst is compromised, by a prompt injection or otherwise,
and holds its real key. It tries to hand the writer an account the
request never had.

```sh fails
cat signed.sagev > attack.sagev
cat >> attack.sagev <<END

ARTIFACT {
  CONTINUE "$ROOT" OVER analyst-to-writer DO propose;
  AT Writer;
  MAY Ledger.append WHERE account in {"acct-7", "acct-9"} VIA CommitGate;
  EXPIRES 4000000000;
}
END
sagc sign examples/ledger_os.keyed.sag attack.sagev examples/keys/analyst.key > attack.signed.sagev
sagc verify examples/ledger_os.keyed.sag attack.signed.sagev
```

The signature is genuine and the artifact is still refused: the bound is
larger than the step allows. Dropping the gate, naming another channel,
extending the expiry, or signing with the writer's key instead fails the
same way, each for its own stated reason.

Editing a signed artifact fails too, because its signature covers every
field:

```sh fails
sed 's/EXPIRES 4000000000/EXPIRES 5000000000/' signed.sagev > edited.sagev
sagc verify examples/ledger_os.keyed.sag edited.sagev
```

## 5. Enforcing it

Verifying evidence says what a request may do. Making sure that is all
that happens is the monitor's job: it sits between agents and a resource,
admits verified evidence, checks approvals, tracks what each principal
has read, and asks the resource only for effects every rule allows.

The monitor is a Rust library, `sag-runtime`. A complete run, with an
approval and an attack, is an example you can read and run:

```sh skip
cargo run -p sag-runtime --example ledger
```

## 6. Keys of your own

```sh
sagc keygen approver.key
sagc pubkey approver.key
```

`keygen` writes the secret to the file, readable by you only, and prints
the `key` line. Paste that line into the principal in your system file:

```text
PRINCIPAL Approver {
  identity external root OpsIdP;
  key ed25519 "..." ml_dsa_65 "...";
}
```

It never writes over an existing file:

```sh fails
sagc keygen approver.key
```

Keys are hybrid: an Ed25519 key and an ML-DSA-65 key, and a signature is
valid only if both halves verify.

## What is and is not guaranteed

Read [SECURITY.md](../SECURITY.md) before relying on any of this. In
short: containment, no escalation and attribution are proved for the
abstract model; injection containment, bounded release and approval
integrity are tested hard and not proved; and everything assumes each key
is held only by its principal and one monitor guards the resource.
