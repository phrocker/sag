# The SAG system language

A system is declared in a text file and compiled to a netlist. The
netlist is what is validated, digested, signed for and enforced; the text
is a way to write one. `sagc check FILE` compiles and validates,
`sagc digest FILE` names the system, and `sagc fmt FILE` prints it in
canonical form.

This is the language of the `0.1` preview. It will change before 1.0.

## An example

`examples/ledger_os.sag` is the running example of RFC-0001, with
comments. The `*.keyed.sag` files beside it are the three systems the
test suite uses, with their published example keys: they check as valid,
and anyone can sign for them, so they are for trying things and never
for use.

## Text

- Comments start with `#` or `//` and run to the end of the line.
- A name starts with a letter or `_` and continues with letters, digits,
  `_`, and `-` between two of those: `acct-7`, `per_request`.
- A string is in double quotes on one line. Inside it, `\"` is a quote and
  `\\` is a backslash; no other escape exists.
- A number is a 64-bit integer, with an optional leading `-`.
- Layout does not matter. Declarations may come in any order, except
  that a `TYPE` comes before its first use.
- The text is a policy that people review, so only characters that show
  as themselves are allowed. That is printable ASCII, tab, and line ends
  (a line feed, or a carriage return directly before one); and, inside
  strings and comments, letters and digits of other scripts. Everything
  else is refused wherever it appears, comments included: other control
  codes, a carriage return on its own, other line separators and spaces,
  zero-width and blank characters, combining marks, bidirectional
  controls, and punctuation or symbols outside ASCII. Letters of two
  scripts that merely look alike are not told apart.

## Declarations

A file starts with its heading and then holds any number of declarations.

```text
SYSTEM <name> VERSION <number>;
```

### Labels

```text
LABEL CONFIDENTIALITY public < internal < secret;
LABEL INTEGRITY untrusted < reviewed;
```

Lowest first. Each order is declared at most once. A label should belong
to one order only.

### Types

```text
TYPE AccountId = Str;
```

The built-in types are `Str`, `Int` and `Opaque`. A `TYPE` names one of
them, or another declared type. A value of an `Opaque` parameter cannot be
constrained.

### Principals

```text
PRINCIPAL Analyst {
  identity measured;            # or: identity external root <name>;
  instance per_request;         # or: long_lived, which it is if absent
  ambient none;                 # optional; says what is always true
  key ed25519 "<64 hex digits>" ml_dsa_65 "<3904 hex digits>";
}
```

`identity` is required.

`instance` says how far what the principal has read follows it. A
`long_lived` principal is one thing across all requests: once it has read
untrusted or secret data, that counts on every later request. A
`per_request` principal is tracked request by request. Say `per_request`
only if whatever runs the agent really gives it no memory between
requests; `SECURITY.md` says what rests on that.

`key` is the hybrid verifying key the principal
signs with; `sagc keygen` makes one. A principal without a key can be
declared, but nothing it signs can be verified, and an approver must have
one.

### Resources

```text
RESOURCE Ledger {
  OP read(account: AccountId) ACCEPTS ledger YIELDS ledger, untrusted;
  OP append(account: AccountId, entry: Entry) ACCEPTS ledger;
}
```

`ACCEPTS` is the highest confidentiality the operation's arguments may
carry; without it the operation accepts only the lowest. `YIELDS` names
what its result carries: at most one confidentiality label and one
integrity label, in either order. **Without a `YIELDS` label of a kind
the result is taken to be public, or fully trusted.** An operation that
returns anything from outside (a model's output, a web page, a file
someone else wrote) should say `YIELDS` with your lowest integrity label.

A call must give exactly the declared parameters, each of its type; the
monitor refuses any other.

### Privileges

A privilege is written the same way wherever it appears:

```text
<Resource>.<operation> [WHERE <constraint> AND ...] [VIA <Gate>, ...]
```

A constraint is on one parameter, and each parameter is constrained at
most once:

| Form | Allows |
|---|---|
| `account in {"a", "b"}` | exactly these values (strings or numbers) |
| `amount in 1..500` | the whole numbers from 1 to 500, both included |
| `path prefix "/srv/"` | strings that start this way |

`VIA` lists the gates every use must pass.

### Origins

```text
ORIGIN operator-request: Operator -> Analyst {
  GRANT Ledger.read WHERE account in {"acct-7", "acct-9"};
  GRANT Ledger.append VIA CommitGate;
}
```

Where authority enters: requests signed by `Operator` start at `Analyst`
holding at most this. Without a name the origin is called
`<principal>-request`, in lower case.

### Channels

```text
CHANNEL Analyst -> Writer {
  ALLOW DO propose(account: AccountId, entry: Entry);
  FORWARD Ledger.append VIA CommitGate;
  ACCEPTS ledger;
  ENDORSES reviewed;
}
```

`ALLOW DO` lists the verbs that may be sent; parameters shown after a verb
(`name: Type, ...`) are for the reader and are not kept. `ACCEPTS` and
`ENDORSES` may each be given once. `FORWARD` is the most authority a
message may carry. `ACCEPTS` is the highest confidentiality a message may
carry.

`ENDORSES` says the sender vouches for what it sends: a message over the
channel arrives at that integrity level even if the sender itself has
taken in something lower. Without it, a message arrives no higher than its
sender. A principal's own level only ever falls: it becomes the lowest of
everything it has received, and no message brings it back up. So
`ENDORSES` is a point of trust. Put it only on a channel from a principal
whose job is to check what it passes on, and remember that a reviewer the
attacker controls will vouch for anything. Without a name the channel is called `<from>-to-<to>`, in
lower case; two channels between the same pair need names.

### Bindings

```text
BIND Writer -> Ledger.append VIA CommitGate;
```

What the principal can do itself, if a request lets it. An effect happens
only when the request's bound and the principal's bindings both allow it.

### Gates and approvers

```text
GATE CommitGate {
  REQUIRE approval.bound_to_action;
  REQUIRE approval.rendered_trusted;
  REQUIRE integrity >= reviewed;
  APPROVAL LIFETIME 15m;          # s, m or h
  CONSUME approval;
}
CHANNEL Approver -> CommitGate { ALLOW APPROVE; RENDER trusted; }
```

A `CHANNEL` to a gate that allows `APPROVE` names an approver and does
nothing else. `RENDER trusted` there is for the reader, and is accepted
only where the gate has `REQUIRE approval.rendered_trusted`, which is what
is enforced.

A gate must require something: an empty gate, or one with only an
approval lifetime, is refused when the system is checked, because every
action would pass it.

### Joins

```text
JOIN Writer OVER analyst-to-writer, reviewer-to-writer;
```

`Writer` may combine messages that arrived over these channels on one
request. The result holds no more than every one of them allows.

### Declassifiers

```text
DECLASSIFY band:    Analyst FROM ledger TO Mail.send FIELD 3 BITS BUDGET 2;
DECLASSIFY status:  Analyst FROM ledger TO CHANNEL analyst-to-notifier FIELD 1 BITS BUDGET 3;
DECLASSIFY signoff: Analyst FROM ledger TO Mail.report HUMAN VIA ReleaseGate BUDGET 1;
```

The only way data above a sink's level reaches it. `BUDGET` is the number
of releases per request.

`FIELD n BITS` is a release of a number. The width is enforced, so it is
accepted only where it can be:

- **To an operation**, the operation must take one `Int` parameter and
  nothing else. That parameter is the field. A release must give a number
  from 0 up to, not including, 2 to the power `n` (`n` at most 62); any
  other is refused. Any second parameter would be a second way out, so
  where a field release goes there is none: fix the recipient in the
  resource, not in the call.
- **Over a channel**, `n` must be 1, and the channel must allow one verb
  and forward nothing. Such a message can say one thing only, that it was
  sent, and that is the bit.

With the budget, a request's field releases therefore add up to a known
number of bits: 6 for `band` above.

`HUMAN VIA <gate>` is a release that a person approves at the gate, for
the exact action. What it reveals is whatever they approved.

### Invariants

```text
INVARIANT Analyst NEVER DIRECT Ledger.append;
INVARIANT Analyst NEVER CAUSES Ledger.append WITHOUT CommitGate;
INVARIANT ledger NEVER FLOWS_TO public;
INVARIANT ledger NEVER FLOWS_TO RESOURCE Mail;
```

Claims about the system, recorded in the netlist and its digest. **They
are not checked yet.** `sagc check` says how many it recorded.

## What compiling does not check

Compiling checks the text. Whether the names it uses exist, whether
constraints fit their parameters, and whether the gates and keys make
sense is validation, which `sagc check` runs next and reports in the same
way.

## Keys

```text
sagc keygen approver.key       # writes the secret; prints the key line
sagc pubkey approver.key       # prints the key line again
```

The secret file holds two 32-byte seeds and is created readable by its
owner only. `keygen` never writes over an existing file. Paste the printed
`key` line into the principal. The system's digest covers every key, so
changing a key makes a different system.

## Evidence files

Evidence is the chain of signed steps that carried a request from its
origin to where it is. It is written in the same text conventions, in a
file of its own. `sagc sign` signs the artifacts in a file that have no
signature yet, and `sagc verify` checks every artifact against a system.
[guide.md](guide.md) walks through both.

```text
EVIDENCE FOR "<the system's digest, 64 hex digits>";

# <the artifact's name; written by the tool, ignored when read>
ARTIFACT {
  ORIGINATE operator-request NONCE 1;
  AT Analyst;
  MAY Ledger.read WHERE account in {"acct-7"};
  EXPIRES 4000000000;
  SIGNATURE "<hex>";
}
```

An artifact has exactly one step, one `AT` and one `EXPIRES`, any number
of `MAY` lines (privileges, written as everywhere else), and a
`SIGNATURE` once it is signed. The items may come in any order.

| Step | Meaning | Signed by |
|---|---|---|
| `ORIGINATE <origin> NONCE <n>` | a request enters at the origin's entry | the origin's principal |
| `CONTINUE "<parent>" OVER <channel> DO <verb>` | the context is sent on | the sender |
| `ATTENUATE "<parent>"` | the context gives up some of what it holds | the holder |
| `JOIN "<parent>", "<parent>", ...` | branches of one request are combined | the holder |

A parent is named by the 64 hex digits of its artifact's name. An
artifact's name covers every field except the signature. `EXPIRES` and
`NONCE` are whole numbers up to 9223372036854775807.

Every deadline includes its last moment. An artifact with `EXPIRES 100`
verifies at time 100 and is refused at 101; an approval is good through
the last second of its lifetime, and a gate's `APPROVAL LIFETIME` is the
most an approval may be given.

Reading a file verifies nothing. Only `sagc verify`, or the library's
verifier, says whether an artifact holds.
