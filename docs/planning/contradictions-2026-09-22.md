# Contradictions between the network/security follow-up and the existing rules

22 September 2026

The follow-up prompt asked for contradictions with existing paragraphs to be
**named rather than resolved silently**. This is the sweep. Each entry says
what stood before, what the follow-up says, and — where the follow-up is
plainly the later decision — that it wins.

Three of these need a decision that the follow-up does not make. They are in
[QUESTIONS.md](../QUESTIONS.md) as Q-014 to Q-016.

---

## C-1 — The DNS challenge was the recommended route. It is now dropped.

**Was** (master prompt section 13):

> A public domain with a valid certificate, without any port being open to the
> outside — via DNS challenge. If nothing is open to the outside, the DNS
> challenge is the rule, not the exception.

**Now:** the DNS challenge is dropped entirely — not implemented, not
configurable, not documented. Certificates go through the HTTP challenge, or
TLS-ALPN-01 where 443 is open anyway.

**Resolution:** the follow-up wins and section 13 is rewritten. This is the
largest single reversal in the batch, because the old text did not merely
permit the DNS challenge, it recommended it for the case the project cares
about most. Anyone reading the old section would design for it.

Consequence worth stating: **a certificate now always costs an open port.** The
old model allowed a publicly-trusted certificate on a machine with nothing open
at all; that is no longer possible. The follow-up accepts this and requires the
check step to report the case where it bites — a public certificate together
with "exposure exclusively over WireGuard".

---

## C-2 — The vault was unlocked by the TPM. Now it is always a password.

**Was** (master prompt section 20, and [decision 0001](../decisions/0001-argon2-parameters.md)):

> On machines with a TPM the vault secret is sealed to the firmware, so that
> nothing has to be entered at startup.

**Now:**

> It is unlocked at start by entering a device password — there is no other
> way.

**This is a direct contradiction and it is not a wording difference.** It
decides whether an atomos machine can boot unattended. A point-of-sale system
or a router in a rack that requires a password at every boot is a different
product from one that seals to the TPM, and the follow-up names both as target
deployments.

D-35 ("TPM: first release. Sealing of the vault secret and the storage key")
also falls if the follow-up is taken literally.

**Not resolved here.** See `Q-014`.

---

## C-3 — A generated SSH private key must not enter the vault. WireGuard's must.

**Was** (Q-011, answered 2026-09-20, and now in the schema documentation):

> A generated private key never enters the image and **never enters the
> vault**. It is emitted to the person running the build, once, and that is the
> only copy.

**Now:**

> Private keys never enter the image and are **always secured in the vault**;
> the server always obtains its private key from there on first start.

These are not the same key, which is why this is a trap rather than a plain
conflict. The WireGuard *server* key has to survive a reboot, so it must live
somewhere, and the vault is the right somewhere. A generated SSH *user* key is
the user's, and putting it in the machine's vault gives the machine a copy of a
credential that authenticates a person.

**Resolution:** both stand, and the rule is stated by key kind rather than by
protocol:

| Key | Where the private half lives |
| --- | --- |
| WireGuard server key | Vault. It must survive a reboot |
| SSH host key | Generated at first boot on the machine (section 14). Never anywhere else |
| SSH user key, generated | Handed to the operator once. Never the image, never the vault |
| WireGuard peer key, generated for a client | Same as the SSH user key: it belongs to the peer |

The sentence "private keys are always secured in the vault" is therefore true
of the keys the *machine* uses and false of the keys a *person* uses, and the
documentation has to say which it means.

---

## C-4 — `files`: three rules reverse at once

The follow-up rewrites the `files` module in three ways that each contradict
what is implemented:

| Was | Now |
| --- | --- |
| Mode defaults to `"0644"` | No default. The filesystem's default applies — the source file's mode is inherited |
| Mode is an octal string only | Octal **and** absolute symbolic (`rw-r--r--`). Relative forms (`u+x`) are an error |
| A setuid or setgid mode is **refused outright** ([the files slice](../schema/README.md)) | Setuid is permitted **when written explicitly**; what is refused is *inheriting* it silently from the source |
| A numeric owner is rejected in favour of a name | Numeric ids are passed through; names are cross-checked against `users` |

The setuid reversal is the one worth dwelling on, because the reasoning
inverts. I refused it on the grounds that "a file copy is not where a way into
the system should appear". The follow-up's position is better: the danger is
not the explicit setuid bit, which is visible in the file and reviewable, but
the **inherited** one, which appears in the image without being written
anywhere. Refusing the explicit case while silently inheriting the implicit one
had it exactly backwards.

**Resolution:** the follow-up wins on all four. The implementation changes.

**Amended 2026-12-23** ([decision
0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md), block
setidclear): the explicit setuid or setgid mode is refused again, now for
every source of a file, not because a file copy is the wrong place: no file
of an image raises a privilege (the owner, 2026-12-22). The inherited bit
stays never carried.

---

## C-5 — The socket interface is a thirteenth crate, and §5 fixes twelve

**Was** (§5): twelve crates, listed by name, created on day one, with the
dependency direction enforced by the pipeline. `atomos-init`, `atomos-testd`
and `atomos-vault` are the three that run on the target system.

**Now:** a Rust interface over a local Unix socket through which WireGuard
profiles, networks and access are read and written at runtime. That is a
fourth thing running on the target, and nothing in the twelve is it.

`atomos-vault` is the closest fit — the runtime vault is already edited over a
socket — but the follow-up's socket also reads and writes *networks* and
*WireGuard profiles*, which is not vault work.

**Not resolved here.** See `Q-015`.

---

## C-6 — "Every commit leaves the pipeline green" versus tiered tests

**Was** (§9): *Every commit leaves the pipeline green. There is no fixing it up
in the next commit.* And §7: *No merge without a green pipeline.*

**Now:** the smaller tests run per commit, the full checks run on merge.

This is not a contradiction of intent — both want a green history — but it does
change what "the pipeline" means, and §9 as written says the whole thing.
Left unstated, the two readings differ exactly where it matters: whether a
commit that has not run the QEMU tests counts as green.

**Resolution:** §9 and §10 gain a tier. The pipeline has a **commit tier** and
a **merge tier**; "green" in §9 means the commit tier, and the merge tier is
what §7 means by "no merge without a green pipeline". The stage list stays one
list; the tier decides which stages run.

This also matches what was already observed in practice: the full per-commit
sweep over the history had grown slow enough to be skipped, and a check that
gets skipped is a check that does not exist (§10).

---

## C-7 — The runtime vault needs a partition; a network-booted system has none

**Was:** `target: network_boot` is rejected together with `storage` pools,
because disks are bound to pools by the installer and a network-booted machine
never runs it.

**Now:** the runtime vault lives on its own partition or subvolume, outside the
image, and is a hard precondition at start.

A network-booted machine therefore has nowhere to put the runtime vault, and
the check step currently forbids it from declaring the storage that would hold
one.

**Not resolved here.** See `Q-016`.

---

## C-8 — Q-013's answer removes the escape hatch I proposed

**Was:** my recommendation closed with a suggestion that `atomos validate`
should gain a switch to skip the input checks, reporting the skip loudly, so
that a machine holding only the YAML could still validate it.

**Now:**

> There is no switch to disable this check — not even a loudly reporting one.

**Resolution:** the follow-up wins, and the reasoning is sound. A skip that is
loud is still a skip, and the whole point of the third part is that
`atomos validate` answers *"would this build run through here and now"*. A
switch would turn it back into a question about the text.

The consequence is accepted rather than worked around: validating a
configuration requires the files it refers to.

---

## Smaller adjustments, noted without ceremony

- **`domains` as a list** (master prompt section 8 schema table) becomes
  exactly one domain per instance, with explicit per-subnet subdomains. The
  block changes shape.
- **`firewall.allow: all | none`** as implemented is too coarse for the
  network-to-network matrix plus ACLs, security groups and rate limits. It is
  not contradicted, but it is superseded.
- **The rule I derived that `allow: all` may only go provider → participant**
  survives as a special case of the follow-up's "a pure consumer has a
  practically empty matrix, and the check step must prevent it becoming a
  router".
- **Branch strategy**: the environment's default guidance is to branch before
  committing when on the main branch. The follow-up explicitly overrides it —
  a single branch until the project is stable.
