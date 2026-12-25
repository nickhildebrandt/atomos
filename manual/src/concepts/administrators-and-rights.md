---
type: explanation
area: security
---

# Administrators and their rights

Every atomos project has administrators: the people who change it, sign its
versions and look after its machines. Not all of them need everything. A
helpdesk that looks at a machine at night needs to read its state; a
technician at a branch office needs to roll out an update there. This page
explains how atomos says who may do what, where that is decided, and what
each machine does with it.

## The list, and nothing else

The project file's `administrators` block is the one list of who
administers the project. Each entry names a person, their mail address,
their public key and the rights they hold:

```text
- name: dora
  mail: dora@example.org
  key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
  external: true
  rights:
    - right: diagnostics
    - right: lock
      sites: [berlin]
  admitted:
    by: ada
    signature: ...
```

Every place that decides whether an administrator may do something reads
this list, and only this list:

{{#diagram administrators-and-rights}}

The list lives in the project's Git repository, so its history is the record
of who held what and when, and it is the same whether or not the project runs
atomos Identity. Identity shows the list, and when it disables a person it
revokes their key; it never grants a right. A service that can grant is one
more service whose compromise grants, and the list stays the one source.

## Five rights, fixed by atomos

atomos defines the rights. A project cannot define its own, and it cannot
combine them into roles:

| Right | What it allows | Where it can be held |
| --- | --- | --- |
| `full` | Everything: author and sign a new version of the project, admit and remove administrators, open the whole vault | The whole project |
| `rollout` | Start, pause and advance the rollout of a version already signed, and of security updates | The project, some machines, or some sites |
| `enrol` | Install a device and admit it to the project | The project, some machines, or some sites |
| `diagnostics` | Read a machine's state, without changing it | The project, some machines, or some sites |
| `lock` | Lock a device, and unlock it again | The project, some machines, or some sites |

This is least privilege (NIST SP 800-53, AC-6) with a catalogue the product
decides. Systems that let each customer define roles -- Active Directory's
delegated groups, custom roles in a cloud -- show in their incident reports
that privilege creeps in the custom roles, which nobody tested against every
place they apply. A fixed catalogue is small enough to test every right at
every place that enforces it, and atomos does.

The catalogue refuses what makes no sense: the same right twice, a right
beside `full` (which already holds them all), `full` narrowed to some
machines, a scope that names nothing or a machine or site the project does
not have.

An administrator who holds `full` is an *owner*. Only an owner admits
another administrator, appoints one anew, removes another and publishes a
version.

## Your administrator key

Each administrator has one key of their own, an Ed25519 key in OpenSSH's
format. It signs what they do in a project -- an admission, a version,
an approval and, where they choose, their Git commits -- and it opens the vault
where they are an owner.

`atomos admin init` lists you in a project. Where you have no key, it makes
one, at the path `ATOMOS_ADMIN_KEY` names or at `~/.ssh/id_atomos`, beside
OpenSSH's own keys, under a passphrase it asks for twice. The key is yours
for every project you administer, so whoever comes by its file -- from a
backup, or a laptop left behind -- can try passphrases against it offline
for as long as they like. The passphrase is therefore held to the password
policy's standard, whatever a project sets for its users:

- At least fifteen characters.
- Not on the list of compromised passwords that each release of atomos
  ships, and not made of the word atomos.
- Typed in its normal form. OpenSSH reads the key too and normalises
  nothing, so a passphrase that changes under normalisation, with
  full-width letters or a ligature in it, would open the key in one program
  and not in the other.

Where you have a key already, `atomos admin init` asks for its passphrase
once and makes nothing. Your entry in the project file holds your name, your
mail address, your public key, the day the key was made and the day it
expires, a year later.

In a project with no administrator yet, you are its first: admitted by
yourself, holding `full`, with the vault made for your key. A vault that is
already there with no administrator listed to open it is refused. In a
project that has administrators, your entry asks to be admitted: commit it,
and an owner admits you with `atomos admin add`.

A project checked out as its files alone -- one of atomos's examples among
them -- lists no administrator yet and has no vault, and `atomos vault
init` refuses it: `atomos admin init <project> <your name> --mail
<address>` admits you as its first and makes the vault, which is what every
command that lacks the vault names. A machine whose image carries a vault
of its own, made from the project's, is then built only once the project is
founded so: its first administrator admitted, the choices `atomos
validate` names written and its secrets put in with `atomos vault set`;
the build asks the passphrase of your administrator key before its first
step, and without the vault it is refused, naming the step that makes it.

With `--sign-commits`, `atomos admin init` also sets up the project's Git
repository to sign every commit and tag with your key: it writes
`gpg.format ssh`, `user.signingKey`, `commit.gpgSign` and `tag.gpgSign`
into the repository's configuration -- for a worktree, into its
repository's. It finds the repository before it makes anything.

## Signed when an administrator is admitted

An administrator holding `full` admits another with `atomos admin add
--right ...`. The admission is a signature by the admitting owner's key over
the new administrator's key record and then their appointment: mail, whether
they are external, and every right with its scope. A right edited into the
file by hand, or copied from another entry, no longer matches its signature,
and atomos refuses the project wherever it reads it.

Renewing a key signs the key alone, so renewing never changes what one
holds. An owner changes an administrator's rights with `atomos admin rights`,
which signs the appointment anew.

A signature cannot be taken back, though. An admission an owner removed, or
replaced with a narrower one, is still validly signed, and anyone who can
commit to the repository could put it back. So the vault keeps a sealed
record of the list as the owners last wrote it, its *anchor*: every owner's
key, and every other administrator's admission with the appointment it
vouches for. Only a holder of the vault's key writes it, and atomos holds the
project file to it wherever the vault is opened. Every change an owner makes
to the list writes it; an admission put back by hand differs from it, and
atomos refuses the project and names the difference. A scoped administrator
who removes themselves cannot write the vault; the list without them is no
difference, and the next owner's write keeps it.

## What each machine does with it

Each machine is built knowing the project's administrators by name. What
reaches the machine today is who signs an update: a machine takes a new
version only if an administrator holding `full` signed it, and the list of
their keys, `/etc/atomos/administrators`, is in the image.

No right is a login. An administrator holding `diagnostics` on a machine
has no account and no key on it: the machine's SSH server lets in exactly
the accounts its configuration names, whatever the administrators hold.

## The vault belongs to the owners

The vault is encrypted to every administrator holding `full`, and to the
recovery key. An administrator who holds only scoped rights is never a
recipient: none of those rights needs a secret today. Taking `full` from
someone seals the vault under a new key, as removing them would.

## External administrators

A person of another organisation -- a contractor, a service provider's
helpdesk -- is admitted with `external: true`. atomos then raises
`external-administrator`,
a build error until the project acknowledges it with who the person works
for. The organisation reaches its own staff by their contracts and knows the
day they leave; it reaches an external person only through their employer
(ISO/IEC 27001:2022, controls 5.19 to 5.22). Give them only the rights their
contract needs, and let their key expire when the contract ends.

## What is not built yet

- Root on a machine: only the administrators who hold `full` there act as
  root, through `run0` and under their own names. No group and no `sudo`
  grant it, and no other right and nobody else does. `run0` asks atomos's
  own authority, which is not built yet (roadmap M4.125); until it is, no
  person's account on a machine reaches root.
- `rollout`, `enrol` and `lock` are signed into the list, and the velocity
  brake asks the list who may co-sign an act; the places that enforce them
  arrive with the Management Server's rollouts, enrolment and lock command.
- `diagnostics` admits an administrator to the machine's attested report,
  read from afar over atomos's own TLS; the report arrives with the
  Management Server's fleet view and `atomos status`.
- The vault has one group of recipients. When a scoped right first needs a
  secret, each distinct scope gets a compartment of its own, sealed to its
  holders and the owners.
- Mail addresses are personal data, and Git keeps them in earlier commits
  after an administrator leaves. A functional address such as
  `helpdesk@example.org` keeps a person's own out of the history.

## Related

- [Trust and keys](trust-and-keys.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
