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

## No login at a console

No atomos machine has a login at any of its consoles: not on the screen's
text consoles, not on the serial line of a virtual machine or a server,
not on a hypervisor's console. A machine is administered over SSH, by the
accounts its configuration names. What a console shows is what the machine
says by itself:

- the kernel's messages and systemd's, as far as the console's level lets
  them through;
- the question for the vault's passphrase, on a machine whose vault opens
  by one, and the answer typed there;
- why a start failed. Emergency and rescue mode say that they were entered
  and ask for root's password, which no account has: no shell opens there,
  and pressing Enter starts the machine's own start again.

One shell can still open on a console, and only when someone asks for it
before the machine starts: the **rescue shell** (decision 0102). It is a
root shell with no login, which the machine opens on its console when a
start fails -- in the initramfs when the image itself would not mount, or
in the image when only its init failed -- if, and only if, the kernel's
command line says `atomos.rescue`. A machine that starts under Secure Boot
takes its command line from its signed image alone, so there the shell opens
only where the image's own line says so. Without Secure Boot, whoever stands at the machine
can add `atomos.rescue` to the boot loader's line for one start, and is
given that shell when the start fails; a machine others can reach in person
is kept under Secure Boot for that reason as well.

A machine whose network does not come up is therefore not reached at its
console. Read what its console says, then:

1. Reach it over another network its configuration gives SSH, where it has
   one.
2. Start the version before from the boot menu, where the machine took an
   update: the previous version is still there, unchanged.
3. Build the configuration with its network corrected, and install the
   machine again from its installer medium.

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
