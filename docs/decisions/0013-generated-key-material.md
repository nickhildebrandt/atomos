# 0013 — A build delivers an image and the operator's key material

**Date:** 2026-09-26 · **Status:** superseded in part; accepted; since
2026-10-19 the key is OpenSSL's and OpenSSH's file format is written here,
without `ssh-key` and `ring` ([0040](0040-openssl-everywhere.md)) ·
**Paragraphs:** §4, §5, §13; [decision 0010](0010-the-tree-is-data.md);
[decision 0012](0012-the-vault-format.md); Q-039, Q-048 · **Superseded in
part by:** [0040](0040-openssl-everywhere.md); Q-489 (2026-12-16, amended
2026-12-20), as amended below on 2026-12-24

## Context

`ssh.users.keys: generate` has been in the schema from the start and was
refused at planning time, because the private half of a generated pair has to
reach the person running the build and nothing else — and nothing in this
project could express that.

It is not a module's job. Decision 0010 says a module receives the image and
writes into it, and that is all it can do: nothing between the registry and the
image touches a disk. A private key must reach the operator's filesystem and
must *not* reach the image, which is exactly the one thing a module has no way
to say.

And it is not one key. A self-signed certificate with the CA that signed it, a
WireGuard server key, a reverse proxy's client certificate: all of them are
material a build produces, the operator keeps, and the image gets only half of.

## Decision

### A build has two outputs

`atomos_engine::build::build` writes the image and returns the material beside
it. The CLI writes both. Neither the engine nor a module ever opens a file in
the operator's directory: what was already there is handed *in* (`Delivery`),
what came back is written *out* (`atomos_cli::material`). The engine's half is
`Material::produced`, which is a pure function of a configuration and what it
was given.

The material goes in one directory, `<configuration>.keys/`, beside the
configuration and named like its vault — because it belongs to the machine the
configuration describes rather than to wherever the last image happened to be
written. `--keys <dir>` says otherwise.

### Fresh, unless it is already there

A key two builds agree on was derived from something both builds had, so it is
not a secret: generation is fresh randomness every time, and that is the second
named exception to §13's byte identity.

But a second image of one machine is an **update**. Material found in the
directory is read and used again, unchanged and not even re-encoded, so that
clients that trusted a CA still do and peers that pinned a key still connect.
Per key, not per directory: adding an account re-keys nobody.

**Nothing is ever overwritten.** A file that is there is used; a file that is
there and is not a key stops the build, naming it. The operator holds the only
copy, so the failure mode this avoids is the one that cannot be undone.

### The public half travels through the plan

A module cannot read the material at run time. It is handed the public halves
when it is asked what it would do (`Module::steps(&Config, &Generated)`) and
puts what it took **into the step**, which puts it into the step's cache key.
A step that looked identical for two different keys would be served the
previous key's `authorized_keys` — the §13 defect that Q-040 was about.

So the material rides in `plan::Auxiliary`, beside the digests of what steps
read, because it is the same idea: what comes from outside the configuration
and must reach a key. A module only ever sees public halves — there is no
private half in `Generated`, so there is nothing to leak into an image by
mistake.

`atomos validate` derives its plan against `Generated::unknown()` and makes no
key: reading a configuration should not leave a private key on somebody's disk.
A module distinguishes that from a build that produced nothing for it, which is
a defect and stops (§6a).

### What this is not

Runtime secrets are unaffected. The SSH **host** key is made on the target at
first boot and goes into the runtime vault (decision 0012, and
[the first boot](../planning/the-first-boot.md)). This is about what the
*operator* keeps, which is the one category a machine cannot make for itself.

## The two new dependencies

| Crate | For | Why this one |
| --- | --- | --- |
| `ssh-key` 0.7.0-rc.11 | OpenSSH's private key format, and the `authorized_keys` line | The encoding is a nested length-prefixed structure with a check word and its own padding; a hand-rolled writer would be wrong in a way `ssh-keygen` accepts and `sshd` does not. RustCrypto, the same family as the vault's primitives |
| `ring` 0.17 | The public half of an ed25519 key, from its seed | **Already in the graph** through `rustls`, so it is not a new name in the supply chain |

`ssh-key` is taken with `default-features = false, features = ["alloc",
"std"]`, which is the shape that survives `cargo deny`: its own `ed25519`
feature pulls `curve25519-dalek-derive` and a second `syn`, and 0.6 pulls a
whole earlier RustCrypto generation. Without that feature it encodes and
decodes but does no arithmetic — which is why `ring` derives the public half.
A release candidate is accepted deliberately: 0.7.0-rc.11 is the version whose
dependency set this workspace can hold, and the alternative is five duplicate
crates.

`zeroize` is a third name in the manifest and not a new one in the tree
(decision 0012): the private half is `Zeroizing<String>` from the moment it
exists.

## What checks it

`ssh-keygen`, in the `mechanism` stage, on a key this build just made: it derives
the public half from our private one and the two lines have to match, and it says
what kind of key it is. And the other direction — a key `ssh-keygen` made is
handed to `Material::produced` as material the operator already had, and has to
come back byte for byte with its own comment.

That is §7's rule rather than an extra: the tool that will read the file decides
whether the file is right. Nothing else here would notice padding, a check word
or a length prefix that is subtly wrong, and `sshd` would — at three in the
morning, on somebody else's machine.

## Alternatives

| | Why not |
| --- | --- |
| **The CLI generates the key** before the build and hands the public half in as an ordinary input | Puts a cryptographic decision in the layer that parses arguments, and the next thing to generate — a certificate that depends on the configuration — would not fit through it |
| **`plan::gather` generates it** as an auxiliary input | Gathering *reads*; this writes. And the private half would then be inside the planner, which is the one place that is supposed to be a pure function |
| **A module writes the private half** somewhere | Decision 0010 forbids it, and rightly: a module that can write outside the image is a module that can write anywhere |
| **Reuse to make builds reproducible** | Tempting, and the wrong way round: it would mean a key that is stable because it is derivable. Reuse is for continuity, which is why it is keyed to the operator's directory and not to the configuration |
| **`ssh-keygen`** | §3: no program is invoked on a build path, and the §15.5 grant is the package module's alone |

## Consequences

Two builds of one configuration differ in the bytes of one file, which §13 now
names. A build that produces material says so on the terminal, once, because
that is the only moment the private half exists anywhere the operator can
reach.

Every module's `steps` gained a parameter that almost none of them use. That is
the price of the material reaching the cache key by construction rather than by
everybody remembering to put it there.

Reversing this would mean deciding that a build produces only an image, and
then `keys: generate`, the certificate options and the WireGuard server key all
need somewhere else to live — which is the argument for it.

## Amended 2026-12-24: no second vault

Q-489 (the owner, 2026-12-16; amended 2026-12-20, R-23) puts private keys in
three places only -- people, the project's vault, a machine's TPM -- and
makes the project's vault the only one. The keys directory this decision
made is no place of a private key of the project's any more, and leaves it
by parts (roadmap M4.58):

- **Built (secondvault):** a machine's own vault, which a build kept as
  `vault` in the machine's keys directory, is kept in the project's vault's
  compartment of the machine, `machines/<machine>`, with its passphrase
  ([projects](../planning/projects.md#the-compartments)). One left in a keys
  directory is refused, never read (decision 0082). What stays of it there
  is public: `vault.kept`, the witness that a build kept it, one line of
  the compartment's name and the identity of the vault kept in it -- by
  which a compartment lost is refused rather than met with a vault made
  anew, and one that keeps another vault (a merge that kept another
  computer's first vault of the machine, or the machine set up anew
  elsewhere) is refused rather than carried, each before the build writes
  anything, with its ways out (the coordinator, 2026-12-24 18:30, on the
  review of secondvault2).
- **The identity says nothing of the vault's secret.** It is the framed
  SHA-256, domain `atomos vault identity`, of 32 bytes the vault derives
  from its master key with HKDF-SHA256 under the label `atomos vault
  identity` (`atomos_vault::Vault::identity`, beside the vault's other
  derivations, the runtime vault's key and the pools'). The master key is
  32 random bytes drawn when the vault is made; none of them come from the
  passphrase, which only wraps it. So the identity gives an attacker
  nothing to try passphrases against: a guessed passphrase reaches the
  master key only through the vault's own wrapping of it, and whoever holds
  the vault -- the one thing a guess can be checked against -- can try
  guesses there already, the identity or not; without the vault, a guess
  leads to no master key to compare. Guessing the master key itself is 2^256
  tries. And the digest gives back neither the derived value, the master
  key, nor any key the vault derives for a use: each is derived under a
  label of its own, and SHA-256 is one-way.
- **Its limit:** the witness is the computer's alone, as the keys directory
  is. A computer where no build kept the machine's vault -- a fresh clone --
  has none, and there a project's vault that lost the compartment, because
  nobody committed it after the first build, is met with a vault made anew.
  The build's note asks for the commit; no check holds it.
- **Still here, each with its carrier:** the Secure Boot db key and the PCR
  policy key, until L2 holds on real firmware (R-23 as the coordinator ruled
  it, 2026-12-24 13:00; roadmap M4.58); a foreign device's WireGuard key and
  the file it is handed, which Q-487 has shown once and never stored
  (01-wireguardpeers); the private halves of `keys: [generate]`, which are
  never kept in the project's vault (the coordinator's ruling of
  2026-12-24 13:00; their home stays the question of archreview-r11 and the
  personal-secrets addendum).
