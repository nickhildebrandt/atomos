# 0268 -- SSH host certificates from the project's vault

**Date:** 2026-12-22 · **Status:** accepted (the owner, by voice, 2026-12-22
~12:10: "SSH host certificates, yes"; the CA key in the project vault, per
administrator, never on a machine; built by block sshcerts; its review's
findings settled by the coordinator, 2026-12-22, two departures from Q-485
named below for the owner); **amended 2026-12-25** (block fingerprintout;
the owner, by voice, 2026-12-22 20:38, D-20261222-2038: no interim, no
person comparing numbers): the admission of a machine's key by a
fingerprint an administrator read on its console, and `host_keys`, removed;
no build issues a certificate and no image carries one until the one
mechanism that admits a device gives the issuance its input; `atomos ssh
revoke` takes the key -- the amendment below · **Paragraphs:**
§11d, §12 · roadmap M18.44, M18.48, M18.11 · **Builds on:**
[0057](0057-the-administrators-trust-model.md) (the vault encrypted per
administrator), [0033](0033-the-runtime-vault.md) and
[0065](0065-the-signed-pcr-policy.md) (where a machine keeps the host key
it made) · **Amends:** Q-621 and Q-511 for the SSH host authority alone (see
"Against the earlier decisions")

## Context

A client trusts an SSH server by its host key (RFC 4251, §4.1): the first
connection shows a fingerprint and asks, and every later one compares. Each
administrator answers that question once for each machine, on each computer
they use, and a machine whose key changed -- a board replaced, a TPM
cleared, a db or dbx update before M8.20 -- asks it again, which teaches the
habit of answering yes. And the hostkeystable block found what no reading of
a sealed key's headers stops: whoever can seal to a machine's TPM can plant a
host key it opens as the machine's own (`docs/modules/ssh.md`, "What is held
to the sealing"). A TPM seal keeps a key secret; it does not say who made it.

OpenSSH has the answer (`PROTOCOL.certkeys`, `ssh-keygen(1)` "CERTIFICATES"):
an authority signs a host's key into a certificate naming the host, and a
client that trusts the authority -- one `@cert-authority` line in
`known_hosts` -- trusts every host it certified, for the names it certified,
and nothing else.

## Decision

**The project has an SSH host authority, and every single machine SSH
answers on shows a certificate of it.** *Amended 2026-12-25
(D-20261222-2038):* none does until the device admission certifies the key
it proves.

- **The authority** is an Ed25519 key -- the standard's SSH signature under
  its standing exception EX-4, made and used by `atomos-cryptography`
  (decision 0074) -- made by the first build of a machine
  SSH answers on (`ssh_host_authority`, a key the project derives, as the
  internal CA's root is), kept in the project's vault -- encrypted to every
  owner's key (decision 0057) -- and nowhere else: never on a machine, never
  on a VM. Its public half lies beside the project's keys
  (`ssh-host-authority.pub`). `atomos vault rotate ssh_host_authority` makes
  it anew -- through a transition (below).
- **The machine's key stays the machine's.** It is made on the machine at
  its first boot and kept there -- by the vault's runtime half or sealed to
  its TPM (Q-128, M4.54) -- and never anywhere else. *Amended 2026-12-25
  (D-20261222-2038):* the project records no machine's key; the admission
  by a fingerprint an administrator read on the machine's console, and the
  project file's `host_keys` it wrote, are removed (the amendment below).
- **The authority certifies the key the device admission proves.** *Amended
  2026-12-25:* no build issues a certificate, and no image carries one,
  until the one mechanism that admits a device gives the issuance its
  input; what follows is the issuance that mechanism brings back. Where it
  issues, it opens the authority from the
  vault -- where the administrator's key opens it, on their computer -- and
  issues `ssh-ed25519-cert-v01@openssh.com`, of the type host, for the
  machine's names: where the project has a domain, its name under it and
  under each subdomain of a network it is on -- never the bare name, which
  every project may give a machine (below); where it has none, its bare
  name. Valid from an hour before it is issued, for 365 days, and issued
  again by a build in its last 60, or for another key, other names or
  another authority. The image carries it (`HostCertificate` beside the
  agent's key, M4.54), never a class's image: a class's devices share one
  image, which a certificate of one device's key would be in (Q-485).
- **Only an owner's key opens the authority.** *Amended 2026-12-25:* with
  no certificate issued or shipped, nothing ends and nothing is said; the
  warning below is removed (`ssh-host-certificate-ending`, among the
  findings raised no more) and comes back with the device admission's
  issuance. 365 days, signed where an
  owner's key opens the vault and never on a machine -- the owner's "that
  is what we have the vault for" (2026-12-22), and Q-485's offline root.
  Q-485 sizes the validity to the update rhythm and has the CLI warn well
  before expiry and the risk analysis say when devices lag: an automatic
  security update (Q-620) is built without the vault, so it renews
  nothing. It ships the certificate the machine has and says plainly how
  long it holds; from 60 days before a certificate ends, `atomos validate`
  and `atomos build` of the machine say so -- `ssh-host-certificate-ending`,
  operational, once for each machine that lags, as each machine's
  validation is its risk analysis -- and a build without an owner's key
  that has no certificate to ship says the image carries none. Two months
  is long enough for an owner to build once more on a monthly rhythm, and
  short enough that a machine updated only automatically is said for weeks
  before its peers refuse it.
- **Revocation is a key revocation list in every image.** `atomos ssh revoke
  --key <key>` adds the key to `revoked_host_keys` (*amended 2026-12-25*: by the
  key itself, as no machine's key is recorded) -- one a board, a disk or a
  TPM that left took with it, whose certificate would otherwise hold for
  the rest of its year; every image carries OpenSSH's key revocation list of
  them (`PROTOCOL.krl`), each key by its blob, which revokes every
  certificate of the key too, and its SSH client is told it
  (`RevokedHostKeys`).
- **The names trusted are the project's alone.** Where the project has a
  domain, the authority is trusted for `*.<domain>` and nothing else: a
  bare `gw` is any project's, and a computer that trusts two projects with
  a `gw` each would take either authority's `gw` for the other's. A
  project without a domain has only bare names -- each single machine's
  and pair member's. `atomos ssh trust` refuses to trust a project where
  another project's authority is trusted on that computer for patterns
  that take a name this project's take -- decided by OpenSSH's own pattern
  rules, `*`, `?` and `!` as `ssh_config(5)` defines them, so that
  `*.example` meets `*.office.example` and `g?` meets `gw`, not by
  comparing the patterns' text -- and names both projects, their patterns
  and the name.
- **Clients refuse what the authority did not certify.** Every machine SSH
  answers on trusts the authority for the project's names in OpenSSH's
  global `known_hosts`, and its client refuses a key of those names the
  authority did not certify (`StrictHostKeyChecking yes`, atomos's own
  client settings), so the machines trust each other the same way and
  never on trust. A project of classes alone, without a domain, has no name
  to trust it for, and trusts none. `atomos ssh trust` does the same for an
  administrator's client: `@cert-authority` and `@revoked` lines in its
  `known_hosts`, marked `atomos:<project>` and replaced as a whole; the keys
  revoked in `atomos-<project>.revoked`; and a file of its own,
  `atomos-<project>.conf` -- `Host <the project's names>`,
  `StrictHostKeyChecking yes`, `RevokedHostKeys` naming that list --
  included by one marked `Include` at the top of `~/.ssh/config`, where
  OpenSSH's first value wins over any later `Host *`. An uncertified key of
  a project's machine is refused, never asked about.
- **Rotation has a transition.** `atomos vault rotate ssh_host_authority`
  keeps the replaced public half as `ssh-host-authority.previous.pub`;
  every machine built and every client `atomos ssh trust` writes for trusts
  it beside the new one, so that a machine not built again yet still shows
  a certificate its peers take, and its next build issues one of the new.
  `atomos ssh retire` ends the transition, refused while a machine carries
  a certificate of the old one (*amended 2026-12-25*: no machine carries
  one, so it is refused only where no transition is open; the refusal
  comes back with the issuance). Where the authority's key left with
  somebody -- a leaver held the vault -- `--at-once` keeps nothing of the old
  one: from the next build on, and from the next `atomos ssh trust`, it is
  trusted no longer. Either way the rotation's summary names `atomos ssh
  trust`.

## Threats

What the authority is trusted with, each threat with what answers it and
the test that holds it:

| Threat | Answer | Held by |
| --- | --- | --- |
| A removed administrator, or one who lost `full`, or whoever saw the old recovery key's paper, kept a copy of the vault and with it the authority's key | Every removal, appointment that takes `full` away and replacement of the recovery key names the authority among what to rotate, **at once**: `atomos vault rotate ssh_host_authority --at-once`, then `atomos build` of every machine, then `atomos ssh trust` on each remaining administrator's computer. The transition a routine rotation keeps would leave the key they hold trusted by every machine and client until it ends | the unit test `every_kind_of_entry_is_said_with_how_it_is_made_anew`; the CLI test `a_holder_removed_is_told_to_rotate_the_authority_at_once_and_a_routine_rotation_keeps_its_transition` |
| Two projects' authorities trusted on one computer for patterns that take a name in common: either vouches for the other's machine | `atomos ssh trust` refuses the second, by OpenSSH's own pattern semantics (`atomos_vault::ssh::pattern::overlap`, an exact search of the patterns' automata) | the unit tests of `pattern` (nested domains in both orders, a wildcard against a literal it covers, disjoint lists, negation); the property test `the_overlap_decided_is_the_overlap_the_manual_s_rules_give` against a reference matcher written from the manual; the CLI test `a_project_whose_names_another_trusted_project_takes_is_refused` |
| A machine's key planted by whoever can seal to its TPM | A key the authority did not certify refused; no key admitted by a person's comparison (amended 2026-12-25, D-20261222-2038) -- the device admission proves the key it certifies | the QEMU acceptance test |
| A key replaced or revoked, its certificate valid for the rest of its year | The key revocation list in every image and `@revoked` on administrators' computers | `ssh:hosts_revoked`; the QEMU acceptance test |

## What each piece is checked by

- OpenSSH itself (the `mechanism` stage): `ssh-keygen -L` reads a
  certificate atomos issued field by field, `ssh-keygen -Q` finds a key and
  its certificate in the list atomos writes, atomos reads a certificate
  `ssh-keygen -s` issued; Debian's `sshd` shows the certificate and Debian's
  `ssh` takes the host by it, a host re-keyed and certified again by the
  same one line, and refuses a key with no certificate, one certified by
  another authority, and a revoked one -- by the list and by `@revoked`;
  and Debian's `ssh -G` reads the settings `atomos ssh trust` writes as
  `StrictHostKeyChecking yes` and the project's `RevokedHostKeys` for a
  machine of the project, over a person's own weaker `Host *`, and leaves
  every other host to the person's settings.
- The claims on a booted machine (amended 2026-12-25: `ssh:host_certified`,
  its own client taking it by its certificate, is removed with the
  certificate and comes back with the issuance): `ssh:host_uncertified_refused`
  -- its own client, trusting nothing but the authority, refusing it; and
  `ssh:hosts_revoked`, `ssh-keygen -Q` finding every revoked key in the
  list the client reads. The QEMU acceptance test
  asserts on the booted machines (amended 2026-12-25): refused uncertified,
  and its key, once revoked, refused as revoked by the client `atomos ssh
  trust` wrote and held in the list of the next image. Taken by its
  certificate waits for the device admission.
- The reader of a certificate is fuzzed (`read_ssh_host_certificate`).

## Alternatives

| | Why not |
| --- | --- |
| The host key made by the build, in the project's vault, and certified there | No first contact needed -- but against Q-128 and Q-039 (the machine makes its key) and M3.9's class rule, and every administrator could read every machine's private key, for the machine's life, in the repository's history |
| The key recorded automatically at the first push, from the report the receiver's pinned key authenticates (decision 0098) | Superseded (2026-12-25) by the one device admission the owner asked for on 2026-12-22 at 20:38, the same the first time and ever after; no second way beside it |
| The authority inside atomos CA's online service (M18.11) | The owner's decision of 2026-12-22 puts the key in the vault; a host certificate is issued at a build, where the vault opens anyway, and needs nothing online |
| Revocation by serial | A machine re-keyed has a new key, and the old key is what must never be taken again: revoked by the key, every certificate of it is |
| `@revoked` lines in every image instead of a list | The owner named the list; it is one file for the client, and it fails closed: a list that cannot be read refuses every host key |
| Only `known_hosts` lines on an administrator's computer | A client asked about a key (`StrictHostKeyChecking ask`, OpenSSH's default) would still be asked about one the authority did not certify, and a person who answers yes once undoes the certificate: the brief's "no TOFU" needs the client told. The file is atomos's own and the `Include` one marked line, so a person's own settings stay theirs |
| Bare names trusted beside the domain's | Two projects with a `gw` each vouch for the other's: trusted below the domain alone where there is one |
| A machine signing its own renewal, or the authority on a build host | Against the owner's decision and Q-485's offline root: a key on a machine is a key a machine's compromise takes. The renewal waits for an owner's build, and the lag is said (amended 2026-12-25: once the device admission issues again) |
| Rotation trusting the new authority alone at once | Every machine not built again yet is refused until it is; the transition is the default, `--at-once` the leaver's case |

## Against the earlier decisions

- **Q-621 struck the command line's CA (M18.34) and Q-511 gives image
  projects no CA.** Both are about the X.509 CA and its online service. The
  owner's decision of 2026-12-22 is later and says the SSH host authority's
  key lies in the project vault and never on a machine: the build on the
  administrator's computer signs (amended 2026-12-25: once the device
  admission gives it the key). So every project with a machine SSH
  answers on has the authority, image projects included. The user
  certificates of M18.11 stay the plane's online CA's.
- **Q-485** issues certificates "by every build and update for the recorded
  keys and delivered with it, never inside a shared image", with "the CLI
  warning well before expiry, the risk analysis when devices lag": this,
  but for two departures, which are the owner's to decide (his evening
  list) and built meanwhile as a reversible interim, Q-485 amended for the
  SSH host authority alone:
  1. **Withdrawn 2026-12-25 (the owner, 2026-12-22 20:38,
     D-20261222-2038).** The interim admitted a key by a fingerprint an
     owner read at the machine's console in place of Q-485's fresh TPM
     quote, "until atomos Setup (M8.24) hands the host key back". The owner
     ruled any interim and any person comparing numbers out: the key is
     admitted by the one mechanism that proves the device, and until it is
     built no key is admitted.
  2. **A class's devices are not certified yet.** Q-485 delivers each
     device's certificate with its build and update; a class's devices
     share one image, and the earlier text deferred them to the plane's
     enrolment (M18.10) -- which image projects do not have (Q-511). Each
     device's certificate through atomos Setup, kept outside the shared
     image, is roadmap M18.48.
- **Q-484** admits a device at its installation, the certificate completing
  at the first contact: the one device admission (amended 2026-12-25) gives
  the issuance the key it proves, and nothing stands in its place before
  it.

## Consequences

- *Amended 2026-12-25:* no machine has a certificate until the device
  admission certifies the key it proves. Until then a client trusting the
  authority alone refuses every machine of the project, and only an
  administrator at its console reaches it -- the consequence of "no
  interim" (D-20261222-2038), stated for the owner, not a question.
- A client that never ran `atomos ssh trust` is not told: it asks about a
  host key under OpenSSH's default, as before.
- The authority's key in the vault is readable by every owner, as every
  secret is (decision 0057): a leaver's rotation includes it -- `--at-once`
  -- and the machines not built again since are refused until they are.
- A machine built only by automatic updates for a year is refused by its
  peers on its certificate's last day; it is said from 60 days before.
  *Amended 2026-12-25:* no certificate is shipped, so none ends; this
  stands again with the device admission's issuance.
- Not yet: the device admission's proven key as the issuance's one input;
  a class's devices certified one by one (M18.48).
- The fleet's tooling: no command of atomos opens an SSH connection to a
  machine today -- the prober and the backup hold their own pinned
  `known_hosts` for what they reach -- so the one that will (the
  administrators' shell with the SSH CA's certificates, roadmap M18.11;
  amended 2026-12-23: decision 0096's diagnostics principal, named here
  before, is removed) takes the machines by the lines `atomos ssh trust`
  writes, and nothing is to be changed for it now.

## Amendment (2026-12-25, block fingerprintout): no admission by a person's comparison

The owner decided on 2026-12-22 at 20:38 (D-20261222-2038, evening item
10.1): "no interim, no person comparing numbers" -- one mechanism admits a
device, the same the first time and ever after, orderly and right by every
security standard; the admission by the fingerprint read at a machine's
console is not kept "until the TPM path is ready". The one mechanism is the
device identity: a device admitted once in Setup by an administrator's key,
then proven by its TPM at every contact, the first included. Its design is
decided -- the owner, 2026-12-24 13:37 (D-20261224-1337), "the device
design is decided" -- though not yet a record here; only its build waits,
in roadmap M18.44 and M18.48.

What the block took out, and what stands:

- **Removed:** `atomos ssh admit` and the project file's `host_keys`, with
  their tests and documentation. A project file that still writes
  `host_keys` is refused at its line, naming the ruling (decision 0082:
  nothing translated before 1.0).
- **Removed with them:** the build's issuance step. Its one input was the
  key `host_keys` recorded; with none left, no build opens the authority to
  issue, and no second input is set beside the one the device admission
  will give (roadmap M18.44's note). The authority's own issuance --
  `atomos_vault::ssh::HostCertificate::issued` -- stands, with its tests.
- **Removed too, as a second way in:** shipping a certificate kept beside
  the project for the machine. Any certificate the authority signs is an
  admission, and one kept there was either the removed step's or one an
  owner signed by hand -- a person's admission beside the one mechanism.
  With it go the image's `HostCertificate`, the claim
  `ssh:host_certified`, the finding `ssh-host-certificate-ending` (listed
  among the findings raised no more), the risk analysis's lagging
  certificates, and `atomos ssh retire`'s refusal while a machine carries a
  certificate of the authority replaced. The device admission brings them
  back with its issuance: delivery, renewal, the warning and the refusal.
- **Stands:** the authority, made by a build in the vault, its public half
  beside the project's keys; every image's trust in it for the project's
  names, `StrictHostKeyChecking yes` and the revocation list; `atomos ssh
  trust`; the rotation, its transition and `atomos ssh retire`.
- **Changed:** `atomos ssh revoke` takes the key itself -- the line, or a
  file holding it -- since no machine's key is recorded to revoke by its
  name; it stays until the device admission's revocation act replaces it.

**The consequence, for the owner's report:** between this amendment and
the device admission, a new machine has no SSH host trust: a client that
trusts the project's authority alone refuses it, and only an administrator
at its console reaches it.
