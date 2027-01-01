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
each machine does with it. It begins with the one table that says it.

## Who may do what here

Rights are given in the services, finely, and never by devices. Holding a
device -- a laptop handed to a person, a server a team looks after, a
screen in a meeting room -- gives no right of any kind and no sign-in.
What a device has are the administrators' rights that atomos defines, and
where each of them holds: a scope says where an administrator's right
applies, and it is no right that a device gives.

| Right | What it allows | Where it can be held | In the catalogue today |
| --- | --- | --- | --- |
| `full` | Everything but acting for persons: author and sign a new version of the project, admit and remove administrators, open the whole vault and act as root on every machine | The whole project | yes |
| `rollout` | Start, pause and advance the rollout of a version already signed, and of security updates | The project, some machines or some sites | yes |
| `enrol` | Install a device and admit it to the project | The project, some machines or some sites | yes |
| `diagnostics` | Read a machine's state, without changing it | The project, some machines or some sites | yes |
| `lock` | Lock a device or report it lost; unlocking it is an owner's act | The project, some machines or some sites | yes |
| `administer` | Act as root on the machines it is held on, and never on a router, the Management Plane, Identity's database, a backup hub or any other machine that serves others | Some machines, some sites or some images, never the whole project | no: decided, not built yet |
| `persons` | Answer a person's request about their data, the answer going to the person or to the project's data protection contact and never to the administrator who holds the right | The project or some sites | no: decided, not built yet |

The last column says whether atomos's catalogue has the right today. It
does not say that every place that enforces the right is built: those that
are not are named under *What is not built yet*.

Images are to become a scope too, decided with `administer` and not built
yet, for every right but `full`: an image is the project's one way to
group machines, as the machines built from it share one configuration, so
a right held on an image is to hold on every machine built from it.

Besides the rights, two things decide what happens on a device:

- **Signing in** is what a role of the project allows: the role names the
  images, sites or machines where its members may sign in, and atomos
  Identity says which groups hold the role -- or, without Identity, the
  project's file does. Where no role names a machine, every person of the
  project may sign in on a machine with a desktop for people, and only the
  administrators on a machine without one. Administrators sign in where
  they are root. A laptop meant for one person is said by a role, not by
  handing it over. Each person's data is sealed for that person, so a
  second person at the machine reads nothing of the first's. This is
  decided and not built yet; today a machine lets in the accounts its
  configuration names.
- **The person who holds a device** may report it lost, and nothing else;
  every administrator is told of the report. This is decided and not
  built yet.

Root on a machine is decided so, and not built yet: `full` is root on
every machine, and `administer` on the machines it is held on that are not
infrastructure. One function decides it wherever root is asked for, and no
group, no `sudo` and no other right grants it. Root reads the machine's
secrets and, while a person is signed in there, the data that person has
open, as root by `full` can; once SELinux enforces on the image, a root
session is to open no person's files and no unlocked passwords, as atomos
builds it unless the owner decides otherwise. Nobody but the person opens
the data of a person who is signed out, nor any backup of it. Today no
person's account on a machine reaches root, as *What is not built yet*
says below.

No machine is to keep a list of administrators either, which is decided
and not built yet: an administrator who acts as root shows a short
certificate, issued through atomos Identity, or through the vault where
Identity cannot be reached, for the rights they hold there, and the
machine checks that it leads to the project's own root, that it is still
valid and that its key is not locked -- nothing by name. Each time an
administrator becomes root, the administrators' own log records who,
where, by which right and for how long; the person at the machine is not
told. Until then a machine is built knowing its owners' keys, as *What
each machine does with it* says.

Two commands are planned to say all of it: one lists who may do what on
a machine and by which line -- a signed act with its signer and day, a
line of the project's file or a default rule -- and one answers whether a
person may do a thing there, and why or why not.

This is least privilege (NIST SP 800-53, AC-6) with a catalogue the product
decides. Systems that let each customer define roles -- Active Directory's
delegated groups, custom roles in a cloud -- show in their incident reports
that privilege creeps in the custom roles, which nobody tested against every
place they apply. A fixed catalogue is small enough to test every right at
every place that enforces it, and atomos does.

The catalogue refuses what makes no sense: the same right twice, a right
beside `full` (which already holds every other right that is built),
`full` narrowed to some machines, a scope that names nothing or a machine
or site the project does not have.

An administrator who holds `full` is an *owner*. Only an owner admits
another administrator, appoints one anew, removes another and publishes a
version.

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
of who held what and when. Who is an administrator follows the project's
groups: from atomos Identity where the project's Management Plane runs it,
and from this list without one (the owner, 2026-12-27,
D-20261227-1526-31). A project without a plane has one administrator, who
may do everything; several are a plane's (the owner, 2026-12-25,
D-20261225-0852, and again 2026-12-29, D-20261229-2152-16). Either way
an administrator is in force only once an administrator who holds `full`
has signed their entry (the owner, 2026-12-28, D-20261228-0305-4).
atomos Identity shows and proposes, and a membership there makes nobody an
administrator until it is signed. A service that can grant alone is one
more service whose compromise grants, so whoever breaks into Identity
makes no administrator, and the signed list stays the trust anchor every
machine reads. Identity takes a right away and never grants one: when it
disables a person who holds an administrator's grant or SSH keys, or such
a person leaves a group their grant names, the plane logs the suspension
of their keys in the admission register at once, under a rule the project
signs once and through [the velocity brake](the-velocity-brake.md). Where
they hold `full` and fewer than two holders of `full` would stay
unsuspended, nothing is logged, and every holder of `full` is told. That is
the owner's Q-483, restored on 2026-12-31 (D-20261231-0543-12); it is
decided, and neither Identity nor the suspension is built yet (roadmap
M6.6, M6.25). An entry nobody has signed is said by `atomos validate`, as
`administrator-not-admitted`.

## How many owners

An owner's key reads every secret of the project alone (D-20261225-0846).
The owner decided on 2026-12-27 that every act of atomos goes by the
permission of the one who does it, under their own signature alone, with
no act waiting for a second administrator (D-20261227-1912). That is
decided and not yet built everywhere: until the admission register's and
the velocity brake's own rules carry it (roadmap M18.57 names the work),
the step from one owner to two still asks the recovery key's signature,
and a burst of acts the brake holds asks a second administrator's. Either
way, how many people hold `full` matters both ways. atomos counts the
owners once -- the entries holding `full`, one per mail address, never by
their keys -- and says three things of that count:

- **Too few** in a large project, 250 people or machines or more: fewer
  than two owners is
  `sole-owner-at-organisation-scale`.
  Not for a second signature, which the owner's decision does away with,
  but because with one
  owner nobody else notices what that owner does, and nobody else can act
  when they are away or their key is lost. Without a plane one owner is
  all a project has, and the finding names the plane as the way to a
  second.
- **Too many** at any scale: more than four owners is
  `too-many-owners`. Each is
  one more key whose theft is the whole administration. Only a project
  with a plane has more than one.
- **All of them** in a team of three or more: where every administrator
  holds `full`, `every-administrator-an-owner` says so as a hint, never
  held; a team is a plane's too. A key that holds one right does only that when it is lost or
  misused; one that holds `full` reads every secret of the project.

The bounds are published ones, not atomos's own: control 1.1.3 of the CIS
Microsoft 365 Foundations Benchmark asks between two and four holders of
the role that holds everything, and Microsoft recommends fewer than five.
Single rights are recommended for everyone else, where their work is done.

A project without a Management Plane has one administrator (the owner,
D-20261225-0852 and D-20261229-2152-16). `atomos validate` refuses its
file where it admits a second person, at that admission, and `atomos admin
add` refuses to admit one before anything is written, the admission
register's act included. A project that wants several administrators
writes its `plane`, whose atomos Identity admits them; each person makes
their key and is admitted by an owner. When
atomos Identity is down, nothing changes for the administrators: the list
their machines read is the signed one, their keys are their own, and the
recovery key opens the project's vault as before (Q-353).

Where the project's plane runs atomos Identity, its administrators come
from there (D-20261227-1526-31): each entry of the list is one of
Identity's active persons, by the mail address it names, and an entry that
names nobody, or a person whose account Identity has turned off, is an
error. A membership of the group that proposes administrators is a
proposal and nothing more until an owner has signed the person's entry
(D-20261228-0305-4), so that whoever breaks into Identity makes no
administrator. The rule is built; reading it from a running Identity
waits for Identity's persons (roadmap M6.25, M6.26).

## Your administrator key

Each administrator has one key of their own, an Ed25519 key in OpenSSH's
format. It signs what they do in a project -- an admission, a version --
and it opens the vault where they are an owner.

`atomos admin init` lists you in a project. Where you have no key, it makes
one, at the path `ATOMOS_ADMIN_KEY` names or at `~/.ssh/id_atomos`, beside
OpenSSH's own keys, under a passphrase it asks for twice. The key is yours
for every project you administer, so whoever comes by its file -- from a
backup, or a laptop left behind -- can try passphrases against it offline
for as long as they like. atomos proposes a passphrase of eleven words from
the recovery key's word list, about 121 bits, shown on your terminal only:
write it down where you keep the recovery words, press Enter to take it,
and type it once more from what you wrote. Your own passphrase is held to the password policy's standard,
whatever a project sets for its users:

- At least fifteen characters.
- Not on the list of compromised passwords that each release of atomos
  ships, and not made of the word atomos.
- Typed in its normal form. OpenSSH reads the key too and normalises
  nothing, so a passphrase that changes under normalisation, with
  full-width letters or a ligature in it, would open the key in one program
  and not in the other.

Beside the key, at `~/.ssh/id_atomos.seed`, `atomos admin init` keeps your
seed: 32 random bytes sealed under the same passphrase. From the seed come
the keys atomos moves to before 1.0 -- a post-quantum signing key, a
post-quantum key for the vault to be encrypted to, and your SSH login key --
each made the same way every time, so the one file is all there is to keep.

Where you have a key already, `atomos admin init` asks for its passphrase
once, and makes the seed under it where there is none yet -- where it is a
passphrase a new key would be made under. A key under a weaker one is
given no seed: make a key anew. Your entry in the project file holds your
name, your mail address, your public key, the day the key was made and the
day it expires, a year later, and the public halves of your seed's keys
(`signing`, `recipient` and `login`), with your key's signature over them
(`proof`), so that nobody who writes the file puts other keys in their
place. `atomos admin init` prints the three keys' fingerprints: read them
out to whoever admits you, as you read your key's, and `atomos admin add`
shows them the same three.

An entry made before atomos kept a seed names none of these keys, and no
command adds them to it: the administrator is removed with `atomos admin
remove`, runs `atomos admin init` again, and is admitted anew with `atomos
admin add`. A project whose only owner they are is founded anew, and so is
a project that keeps an admission register: its acts carry the three keys
now, and a register written before does not read.

Your SSH login key is never written to a file. `atomos ssh add` hands it to
your SSH agent (`SSH_AUTH_SOCK`) for eight hours, under two conditions the
agent keeps: it asks you before each use, and it signs only for the
machines whose host keys the project recorded (`atomos ssh admit`). An
agent that cannot keep both -- OpenSSH's before 8.9 -- is given nothing,
and `atomos ssh add` says which it lacks. The agent asks you through the
program `SSH_ASKPASS` names; OpenSSH's agent takes the key without one, and
refuses at your first login instead.

In a project with no administrator yet, you are its first: admitted by
yourself, holding `full`, with the vault made for your key. A vault that is
already there with no administrator listed to open it is refused. In a
project that has administrators, your entry asks to be admitted: commit it,
and an owner admits you with `atomos admin add`.

A project checked out as its files alone -- one of atomos's examples among
them -- lists no administrator yet and has no vault, and `atomos vault
init` refuses it:
`atomos admin init <project> <your name> --mail <address>` admits you as
its first and makes the vault, which is what every command that lacks the
vault names. A machine whose image carries a vault
of its own, made from the project's, is then built only once the project is
founded so: its first administrator admitted, the choices `atomos
validate` names written and its secrets put in with `atomos vault set`;
the build asks the passphrase of your administrator key before its first
step, and without the vault it is refused, naming the step that makes it.

## Signed when an administrator is admitted

An administrator holding `full` admits another with `atomos admin add
--right ...`. The admission is a signature by the admitting owner's key over
the new administrator's key record and then their appointment: mail, whether
they are external, and every right with its scope. A right edited into the
file by hand, or copied from another entry, no longer matches its signature,
and atomos refuses the project wherever it reads it.

Before it signs anything, `atomos admin add` names the key the file lists
for the person by its fingerprint, and you vouch for it: you type `yes` at
the terminal or, where nobody is asked or under `--yes`, you give
`--fingerprint` as the person reads it to you. A key that somebody swapped
into their entry is refused there. A person who is not listed yet can be
listed and admitted in one step, with their public key and mail address. An
admission is refused for a key that is not an administrator's of the
project or that has expired, and for you where you do not hold `full`.

Renewing a key signs the key alone, so renewing never changes what one
holds. An owner changes an administrator's rights with `atomos admin set`,
which signs the appointment anew. Gaining `full` seals the vault for their
key as well. Losing it seals the vault under a new key without them, and
names every entry they could read, as removing them does.

## Renewing a key

An administrator's key expires a year after it was made. `atomos key
rotate administrator` renews yours, before it expires or within the month
after:

- It makes a new key under the same passphrase, signs the new key's entry
  with the old key and keeps the old one in the entry under `renewed`.
- It signs every admission you made again, with the new key.
- It seals the vault for the new key in place of the old. There is no
  fingerprint to vouch for, because the key is the one just made.
- It keeps the old key file as `<key>.previous`. Running the same command
  in each other project you administer carries the new key there, signed by
  the old one. Once every project is renewed, `atomos key retire
  administrator` removes the old key; it is refused while this project
  still lists it.

Everything is checked before anything is written. Each file is written
next to itself and renamed into place, and a failure puts back what was
written before it. A renewal cut short is finished by the next run.

Past the month after the key's day, renewing is refused: another
administrator admits you again with a new key. A key you believe stolen is
not renewed either, because a renewal is signed by the very key that was
stolen. Another administrator removes its holder and admits them again.

`atomos validate`, `atomos build` and `atomos test` warn of a key's day
before it comes, with their other warnings at the end. They name each
administrator whose key expires within thirty days,
`administrator-key-expiring`, or has expired and can still be renewed,
`administrator-key-expired`, with the person and the day. Your own key,
which they find by the `.pub` file beside it, gets a warning of its own, in
capitals: `own-administrator-key-expiring`. A key past the month after its
day is refused by them, at its `expires` line, until another administrator
acts.

## Removing an administrator

`atomos admin remove` takes an administrator out of the project. An owner
removes another administrator. You can remove yourself, without anybody
else's key, only where you admitted nobody, did not found the project and
signed nothing of the recovery key.

Where the person who leaves held `full`, the vault is sealed under a new
key, for those who stay and the recovery key. Everyone they admitted is
admitted again by you, and where they were the project's first
administrator, you become the first.

Sealing the vault anew stops future reads; it does not take back what the
person could read, and a copy of the vault they kept still opens with their
key. So the summary names every entry, with how to change it:

- **A key the project derives** is made anew with `atomos key rotate`.
  For the SSH host authority that is `--at-once`, never through a
  transition; then every machine is built again, and every remaining
  administrator runs `atomos ssh trust`.
- **A machine's own vault and its passphrase** are made anew by `atomos
  vault delete <project> machines/<machine>`, the next build and the
  machine installed anew from it.
- **A secret a person put in** is changed where it is used, and then put
  in again with `atomos vault set`.

A person who vouched for the recovery key may still hold its paper. They
are removed only with `--rotate-recovery`, which replaces the recovery key
first: shown, or written to a file, its emergency sheet first with
`--blank-sheet-output`, and typed back from the paper. Every
other removal reminds you to replace the recovery key if the
person ever saw it. What they signed of the recovery key, its replacements,
is signed again by you, and their confirmations of the recovery key's uses
leave with them.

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

The anchor lies in the vault, though, and a vault put back brings its
anchor back with it. A person removed who can still commit could revert
their removal -- the list and the vault back together -- and the two would
agree again. The vault they held before their removal opens with their key,
and so would everything written into it after. So the computer that wrote
the removal keeps, beside the vault, the fingerprint of every key it took
out of the vault ([The vault this computer wrote
last](trust-and-keys.md#the-vault-this-computer-wrote-last)), and refuses a
vault sealed to one of them again: at a build, a test, a publication that
builds and every command that writes the vault, though not at `atomos
validate`, which opens no vault. What neither finds is a removal put back
on a computer that never wrote it -- a clone made afterwards, or another
administrator's -- and a vault the removed person, who holds the vault of
before, seals anew to another key of their own. No guard for that is built
yet: take a removed person's write access to the repository away at once,
and read the repository's history for a revert before you build.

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
- why a start failed. Where the system started and could not go on --
  emergency mode -- the screen and each console show the version that
  runs, the units that failed, and the step to take: "atomos cannot start:
  starting the system failed (… failed); choose the version before or its
  atomos Setup in the boot menu, which holding the space bar shows as the
  machine starts; if neither starts, start the machine from an atomos
  installation medium." No login and no shell open there; the machine
  waits, and pressing Enter tries its start again. Rescue mode, which only
  a request starts, says so and which units failed, and waits alike. On a new
  version on trial the sentence says instead that the machine starts
  again by itself, within the time it names, and falls back to the
  version before; pressing Enter starts it again sooner.

No shell opens on a console at all, before a start or after one fails:
the machine's boot image carries none, and a word added to the boot
loader's line to ask for one stops the start rather than opening anything.
A start that fails says why on the console instead, in one sentence: what
was being attempted, the cause, and what comes next. A new version that
does not start gives way to the version before by itself
([Troubleshoot a boot](../guides/installing/troubleshoot-a-boot.md)).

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

Whom the vault is sealed for is the vault's to say, not the project
file's. The file is anyone's who can write to the repository; the vault's
recipients change only by the hand of someone who holds its key. So
`atomos admin add` and `remove`, and `atomos key create recovery`, `atomos
key rotate recovery` and `atomos key rotate administrator`, compare the two
before they change anything: the administrators the file admits and its
recovery key on one side, the keys the vault is sealed for on the other. An
administrator the vault is not sealed for, or a key the vault is sealed for
that the file does not admit, is refused and named with its fingerprint. A
list changed behind the vault's back is never signed, and the vault is never
sealed for it. `atomos admin remove` seals the vault anew for the vault's
own recipients, without the one who leaves, the recovery key among them.

## The recovery key

Every project has one recovery key. It is the way back in when no
administrator is left: when the only owner's laptop is wiped, or the last
owner leaves without handing over.

`atomos init` makes it with the project, and `atomos key create recovery`
makes one for a project that has none. Its 27 words are shown once, on
the terminal, in nine numbered rows of three under the title `PROJECT
RECOVERY KEY` -- or written to the file `--recovery-key-output` names,
which must not exist yet -- and never down a pipe: where standard output is
no terminal and no file is named, the command refuses before its first
step. atomos keeps the key nowhere else: not in the vault and not in the
project. Write the words on paper by hand, word by word as numbered, and
keep the paper where you keep other documents that must not be lost. Then
type them back from the paper. A script's run, under `--yes`, writes them
to a file, never to the terminal, and reads them back from the file
`--recovery-key-file` names; a person's run never reads them back from the
file they were written to. Only once they match is the key derived, for the scope its block records, the
project's name that day. An administrator vouches for it with their key,
and the vault is sealed for it as well. A mistake typed back names its
place, never a word; nothing typed, or a third mistake, ends the command
with nothing made. If the project file or the vault cannot be written, the
file is removed again and both are put back as they were.

`--blank-sheet-output <file>`, given to the command that shows the words,
writes their emergency sheet to a file that must not exist yet, before
the words are shown: a file of PDF for any printer, on A4 or Letter, that
says the project's name, domain and root, holds the 27 numbered boxes
empty and says where the paper is kept, with the cold-start card on pages
of its own after it ([When everything was off](when-everything-was-off.md)).
The words go in by hand, never through a printer, as a printer's spool
keeps what it prints. Each print is recorded in the project's file, signed
by you, and `atomos validate`, `build` and `test` say
`emergency-sheet-outdated` once the project's name, domain or root is no
longer what the sheet says. Nobody and no window asks you for the words:
to recover, an administrator types them into `atomos admin add --recovery`
on their own computer.

### Admitting an administrator with it

Where no administrator is left to admit anyone, `atomos admin add
--recovery` admits one with the recovery key. You type its 27 words as the
paper shows them, on one line or several, in upper or lower case, with the
rows' numbers or without; each word is known by its first four letters. A
word that is none is refused at its place. One word miscopied is corrected
and said -- "word 14 is probably 'alarm'; correct your paper too" -- and
two are refused by the check words. The words can be read from a file
instead, with `--recovery-key-file`, or from standard input where it names
`-`. Words that are not the project's
recovery key are refused: a code of another kind, or the key of another
project, as the key is derived for the scope its block records. The
person's key is vouched for by its fingerprint, as for any
admission. The recovery key then signs their entry and appointment, which
then say `admitted.by: recovery`. The vault is opened with the recovery
key, without any administrator's key, and sealed for the new administrator
too where they hold `full`.

In a project without a plane, the person the recovery key admits is a
second beside the one who is gone (the owner, D-20261229-2152-17: "so
that the project is never lost"). `atomos validate` refuses the project
until it names one administrator, or sets up a plane. Without an
admission register, the new administrator, who holds `full`, removes the
one gone with `atomos admin remove <name>`, and the project is one
administrator's again. Where the project keeps a register, its rule
refuses that removal: it is signed by the key it removes, or by two who
hold `full`.

### Every use is said

Each use is recorded in the project file under `recovery.used`, signed by
the recovery key and naming the admission by its digest. `atomos
validate`, `atomos build` and `atomos test` say it, with their other
warnings at the end, as `recovery-key-used`, until an administrator who
holds `full` -- the one the use admitted too -- confirms it with `atomos
admin confirm <name> --because <why>`. That signs the use and the reason,
on one line, under the use's `confirmed`. Confirming ends the warning,
never the telling: the next of those commands on each computer still
says it, once, as the note `recovery-key-use-confirmed`, with who
confirmed it and why, so that every other administrator is told at their
next run, however long after.

The warning cannot be silenced like other warnings. An entry in the
`acknowledge` block would silence the next use too, before anyone read it,
and a line written by hand in the file is anyone's. A confirmation is its
administrator's word: when they are removed, it leaves with them, and the
use is said again.

A use, here, is an admission the key signs. A read is none: whoever sees
the words opens the vault with them, and with a device's disk or a copy of
its ESP that device's vault and pools, offline, and nothing records it or
says it. The paper's custody is the one wall against that, as
[Keep the recovery key's paper](../guides/users/manage-administrators.md#keep-the-recovery-keys-paper)
describes.

<!-- Said as the product does it today (attack-r61-1): where the answer to
attack-r61 D1 changes what the paper reaches, the block that builds it
rewrites this paragraph. -->

### Replacing it

`atomos key rotate recovery` replaces the recovery key, for example where
the old paper may have been seen:

- The new key is shown, or written to a file, with its emergency sheet first
  under `--blank-sheet-output`, and typed back from the paper, as when it
  was made.
- You vouch for the new key with yours.
- The old key is kept under `recovery.rotated`, with the day, your name,
  how many uses stood and your signature over the old key, the new key and
  those uses. What the old key signed counts only where the replacement
  covers it.
- The vault is sealed anew, under a new key, for the administrators and
  the new recovery key.
- The summary names every entry of the vault with how to make it anew,
  because whoever saw the old paper could open the vault.
- The summary says, under *Still opens*, what the replacement cannot
  close: every device installed from an image built while the old key was
  the project's keeps its unlock key escrowed to the old paper on its ESPs
  until that device's escrow is renewed, and an older copy of an ESP keeps
  it whatever is renewed, as [Replace the recovery
  key](../guides/users/manage-administrators.md#replace-the-recovery-key)
  describes.

<!-- What a replacement leaves on the devices is said as the product does
it today: whether a device gets a new key of its own after it is the
owner's question esc-1, and 04-escrowrotation renews the escrows; the block
that changes either rewrites this item. -->

## When the velocity brake raises an alarm

No act waits for a second administrator: each takes effect on the
signature of the one administrator who holds the right it uses, and
[the velocity brake](the-velocity-brake.md) counts it. Past a limit, an
act of an administrator who holds `full` is done, recorded and raises an
alarm; an act of anyone else is refused, and nobody releases it. If it is
to be done, an administrator who holds `full` does it, as an act of their
own, counted as theirs.

An alarm stays open until one administrator who holds `full` closes it,
with a signed word saying what was found and why; the administrator whose
act it was may be that one. Closing ends the reminder, never the telling:
every other administrator is told of the act, closed or not, with who
closed it and why. Whoever finds a burst they did not make suspends the
key at once, alone, as any administrator who holds `full` may.

## The admission register of a project without a plane

Whether one of the project's machines is admitted is decided by acts in
the project's admission register. `atomos device` makes them: `admit` a
machine by its public identity, `lock` and `unlock` it, `revoke` it and
`lift` the revocation, and `wipe`, which logs the order to wipe a locked
machine: the register holds it as to be wiped, and `atomos publish`
pushes nothing to it from then on. Each act is signed by your
administrator key, judged by the register's rule of who signs and by [the
velocity brake](the-velocity-brake.md), and appended to the register's
log, kept beside the project file as `atomos.project.register`. A project
with a Management Plane is refused: its register is the plane's, written
by the majority of its sites.

- **Founded by an owner.** The register's first act, logged by the first
  command that writes it, grants your key `full` until the day the
  project file says it expires, and it must be an owner's key the project
  file admits. Where the file names a recovery key, the second act names
  it, so that the register's history replays from its log alone.
- **One administrator.** A project without a plane has one (the owner,
  D-20261229-2152-16): `atomos admin add` refuses a second person before
  the register is asked. Where the administrator is gone, `atomos admin
  add --recovery` logs the successor's grant, signed by the recovery key
  and judged by the register's rule before anything is written, and an
  administrator is in force once one who may has signed (the owner,
  2026-12-28, D-20261228-0305-4). Owners the file admitted before the
  register was founded are nobody to it.
- **A machine is admitted by its identity.** That is the file of its TPM's
  endorsement key, or, for a foreign device, its WireGuard key; a virtual
  machine is a guest. A machine that serves others, such as a router or a
  server, is admitted as infrastructure, and one that serves a person as
  an endpoint. Its id is the SHA-256 of the project, its kind and its
  identity, and it is admitted once.
- **An infrastructure machine's lock is confirmed.** It first says what
  the register and the project file place at the machine's site, and is
  confirmed by typing the machine's name. An endpoint's lock asks for no
  name. A machine to be wiped is not unlocked: it is revoked, and then
  the revocation lifted.
- **Each act is judged before anything is written.** `-n`/`--dry-run`
  rehearses an act: it is made and judged against the register as it
  stands, as your key would sign it -- known by its public half beside it,
  `<key>.pub` -- and the standing it would leave is said with the
  administrator whose key would sign it. Nothing is asked and nothing
  signed: no passphrase, and no name typed to confirm a lock, whose name
  given as `--yes=<machine>` is checked as the act checks it. Nothing is
  written. `atomos admin set` and `atomos admin confirm` rehearse alike,
  saying who would sign by the same public half.
  An act past one of the brake's limits is still logged, as the one
  administrator holds `full`, and is said as an alert; one at half a limit
  is said as a note. `atomos publish` reads the register before every push
  and pushes nothing to a machine it holds as locked, to be wiped or
  revoked, and nothing to any machine while the register is lost (below).
- **The administrator list's changes are acts too.** `atomos admin set`,
  `atomos admin remove`, and the recovery key made by `atomos key create
  recovery` or replaced by `atomos key rotate recovery` or `atomos admin
  remove --rotate-recovery` are judged the same way before the project
  file is written. Each is kept as `atomos.project.register/pending` until
  the file is written, then logged. A run stopped between the two leaves
  it there, and the next command that writes the register finishes it:
  logged where the project file now says it, and discarded, with an alert,
  where it does not. `atomos key rotate administrator` logs the renewal as
  one act once the files are written, signed by the old key alone, and
  `atomos key retire administrator` keeps the old key until it is logged.

The log's checkpoint is signed by a key made from a seed the project's
vault keeps, `register_checkpoint`, made by the first write and never
printed. Its verifier is kept as `atomos.project.register/verifier` as
well; wherever the vault is opened, the register is read by the key the
seed makes.

The seed is the record that a register was begun (D-20261225-0413-3), and
the vault opened with your key says whether it keeps one. A vault keeps the
names of its entries in the clear, but one seal over every line: a name
taken out of the file by hand breaks the seal, and every command that
opens the vault refuses it, saying so, and reads nothing of the register
from it -- a project whose seed's name was taken out is never read as one
that keeps no register. Which commands open it follows one rule:

- **A command that signs asks the passphrase of your key once**, and reads
  the register from the vault it opens: `atomos publish` before every push,
  `atomos device` and its rehearsals, `atomos admin add`, `atomos admin
  set`, `atomos admin remove`, `atomos key create recovery`, `atomos key
  rotate recovery` and `atomos key rotate administrator` -- and `atomos key
  retire administrator`, which reads it from the vault the key it asked
  for opens, to tell whether the renewal is logged yet. What they can tell
  before the passphrase -- that the register is lost, or that its
  directory stands where there is no vault -- they refuse before it. A
  register directory beside a vault whose names keep no seed they refuse
  once the vault is open, saying what it says: begun with another vault,
  or the vault's seal broken.
- **A command that only reads never asks for it**: `atomos ledger list`
  judges the ledger's entries against the register as the names in the
  clear say it. Where those keep no `register_checkpoint`, it cannot tell a
  register never begun from a name taken out, says so, judges against the
  empty register, which names nobody -- no verdict, exit 3 -- and names
  `atomos journal verify`, which opens the vault and tells.
- **A key the vault is not encrypted to** -- an administrator without
  `full` -- never opens it, and never writes the register. Removing your
  own entry, or renewing your key, without `full` reads the register by
  its names: where it lists your key, it is refused before anything is
  written, as the act could not be logged and the key would stay listed --
  the refusal names the key and says that nothing was changed. No command
  logs such an act yet; an owner logging it is planned before 1.0. Where
  whether a register was begun cannot be told, that is said, naming
  `atomos vault verify`, which an owner runs.

Where the vault keeps `register_checkpoint` and the register's directory,
its verifier or its log is not there, the register is lost, never read as
none. Every push, to any machine, and every act of the register is refused
with exit 1 until it is put back, and the error names the directory, the
vault and the way back: put `atomos.project.register` back whole from the
newest copy the project keeps, its version control or another copy of its
directory. A machine the register holds as locked, to be wiped or revoked
stays so, and no command begins a new register in its place. Where the
vault keeps no seed and the register's directory is not there, the
project keeps no register yet, and a push says so: its first entry is
written by the project's first `atomos device admit`. A register directory there that the
vault keeps no seed for -- beside a vault put back from before it, or with
the name taken out -- is trusted by nothing: read by no command and
written by none until the vault that keeps its seed is back.

**An older copy is refused too.** Beside the seed, the vault keeps the
highest checkpoint of the register its writer logged,
`register_checkpoint_held`, written as the register is begun and after
every act. Wherever the vault is opened, the register must extend it: a
copy put back from before its newest acts -- before an administrator's
removal, say -- is refused, saying how many acts it holds and how many the
vault's checkpoint counts, and so is another register of the same key. A
vault that keeps the seed without it is refused as incomplete; a vault
written before atomos kept it is not read (decision 0082). No command ends
or resets a register, and no vault command deletes, renames or overwrites
`register_checkpoint`, `register_checkpoint_begun` or
`register_checkpoint_held`: without them the register would read as never
begun, or be refused. `atomos validate` never calls them, or the project
ledger's entries, an entry kept for nothing.

A register is begun only where the vault keeps no seed, under the vault's
lock, in an order a command cut short leaves for the next to finish: the
seed kept as `register_checkpoint_begun`, the directory and its first head
made and the verifier kept, then the seed named `register_checkpoint` with
that head beside it as `register_checkpoint_held`. Only then is any act
logged, so that a first write cut short is never taken for a loss.
Whoever can write the vault's file as well as the project's directory can
still put back an older vault and an older register together, which the
checkpoint held then does not tell apart, or take both away.

A later version of atomos may grant a right this one does not know, or
scope a right to a kind of place it does not know. An older machine or
command reads that grant in the register all the same: the unknown right
gives nothing there, the rest of the grant and every other act of the
register are read, and every command that reads the register says it once,
as `register-right-unknown`, naming the right, the key and the entry, as
long as a key on the list holds it. It never writes such a right: an act
that grants one, such as the renewal of a key that holds it, is refused
before anything is written, and a version that knows the right logs it.
`full` stands alone in every version: a grant of `full` beside any other
right, one a version knows or not, is refused by every version alike.
The project file is read as strictly as every configuration: a command
refuses a right its version does not know written there, so the command
line is updated before the project file names a new right.

## External administrators

A person of another organisation -- a contractor, a service provider's
helpdesk -- is admitted with `external: true`. atomos then raises
`external-administrator`,
a build error until the project acknowledges it with who the person works
for. The organisation reaches its own staff by their contracts and knows the
day they leave; it reaches an external person only through their employer
(ISO/IEC 27001:2022, controls 5.19 to 5.22). Give them only the rights their
contract needs, and let their key expire when the contract ends.

## Two commands at once

Two administrators in two terminals, or a person beside a timer such as a
nightly `atomos lock update`, can run atomos commands on one project at the
same moment. atomos keeps the change of each, or refuses one of them whole:

- A command that changes the vault -- `atomos vault set`, `rename`,
  `delete` and `init`, every `atomos admin` change, `atomos key rotate`, and
  a build that keeps a machine's passphrase or a key it derives -- reads the
  vault and writes it under the vault's lock, `vault.lock` in the keys
  directory beside the project. A second such command waits for the first,
  for two minutes at most, and then reads the vault as the first left it.
  Where both change the vault alone, both changes are kept.
- A command that changes the project's file -- `atomos ssh admit` and
  `revoke`, and every `atomos admin` change, which changes the vault as
  well -- writes it only where it still says what the command read. Where
  another command changed it in between, the second is refused, and says
  that nothing was written. Run it again: it reads the
  file as it is now.
- A build writes back the lock list as it is when the build ends, with
  what the build pinned put in, and only where it still says what the build
  read then. Where another build of the project wrote it in between --
  another machine of the same `atomos build`, or a build in another
  terminal -- the build reads it again and adds what it pinned, so both
  builds' pins are kept: each is true, and neither build was for nothing.
  Two things make it refuse: the nightly `atomos lock update` raised the
  archive's state, or the other build pinned an input this build pinned --
  a package, an account's ID, a download -- at another value. Then the
  build writes nothing to the lock list, does not put its image in place,
  and names both values. Run it again: it builds from the lock list as it
  is now.
  `atomos lock update` itself is refused where a build wrote the list
  while it ran.

A command that meets another one's write in the same directory waits for
it. A write takes a moment; where the wait lasts two seconds, the command
says which directory it waits for and which command holds it, by its
process number and name. That one was most likely stopped in the middle of
its write, by Ctrl-Z, and holds the directory until it goes on: `fg` in its
terminal, or `kill -CONT` with its process number, lets it finish. The
waiting command writes once the directory is let go, and never without it.

A refused command writes nothing to the file it was refused at, and says
so. A build refused at the lock list has already kept the keys it made,
which the next build takes as they are.

## What is not built yet

- Your SSH login key is in the agent, and no machine accepts it yet: the
  certificate a machine trusts it by comes with the administrators'
  SSH certificates, and the other keys of your seed take over signing and
  the vault from your Ed25519 key in the releases before 1.0.
- Closing an alarm of the velocity brake: no command closes one yet, and
  the device's updater still blocks an owner past a limit and asks the
  consents decision 0418 ended, until the work roadmap M4.56's note of
  2026-12-27 names lands.
- Root on a machine: the administrators who hold `full`, or `administer`
  there, act as root, through `run0` and under their own names, as *Who
  may do what here* says. No group and no `sudo` grant it, and no other
  right and nobody else does. `run0` asks atomos's own authority, which is
  not built yet (roadmap M4.125); until it is, no person's account on a
  machine reaches root.
- `administer` and `persons`, images as a scope, signing in by roles, a
  holder's report of a lost device and the two commands that say who may
  do what: each is decided, as *Who may do what here* says, and none is
  built yet.
- `rollout`, `enrol` and `lock` are signed into the list, and the velocity
  brake asks the list whether the actor holds the right used; the places
  that enforce them arrive with the Management Server's rollouts,
  enrolment and lock command.
- `diagnostics` admits an administrator to the machine's attested report,
  read from afar over atomos's own TLS; the report arrives with the
  Management Server's fleet view.
- The vault has one group of recipients. When a scoped right first needs a
  secret, each distinct scope gets a compartment of its own, sealed to its
  holders and the owners.
- Mail addresses are personal data, and Git keeps them in earlier commits
  after an administrator leaves. A functional address such as
  `helpdesk@example.org` keeps a person's own out of the history.

## Related

- [Trust and keys](trust-and-keys.md)
- [The velocity brake](the-velocity-brake.md)
- [Projects, machines and settings](projects-machines-and-settings.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
