---
type: explanation
area: projects
---

# Projects, machines and settings

Everything atomos builds belongs to a project: a directory that says what
its machines share and what each of them is. An image says what system a
machine runs; it cannot say which socket a network is plugged into or which
disks make a pool, because that is known only in front of the hardware.
This page explains how a project is laid out and how the commands read
it, what `atomos init` makes and what is decided when an image is built
rather than when a machine is installed. Last, it explains how atomos changes
the files of a project.

## A project is a directory

A directory is a project when it holds a project file,
`atomos.project.yaml`. The name is fixed, so a directory either is a
project or is not, and atomos never has to choose between several files.
Beside the project file are the files of its machines and what atomos keeps
for the project:

| File | What it is |
| --- | --- |
| `atomos.project.yaml` | The project file: what the machines share, such as the sites, the networks, the domain and the administrators. |
| `<machine>.atomos.yaml` | A machine file: what one machine is. |
| `atomos.project.vault` | The project's vault: every secret of every machine of the project. |
| `atomos.project.lock` | The lock list: every Debian package the machines install, pinned. atomos writes it. |
| `atomos.project.keys/` | The keys directory: a directory per machine, with the keys its images are signed with. |

There is no machine outside a project. A machine file with no project file
beside it is refused, and the refusal says that `atomos init` makes the
project. A single machine is a project of one: a second machine joins it
with an entry in the project file and a file of its own, and nothing of the
first is rewritten.

## One machine, one entry and one file

The project file's `machines` block lists every machine by name. A
machine's file is `<name>.atomos.yaml`, unless its entry names another with
`file:`. Two entries may name one file: two gateways built alike, at two
sites, are one description.

A machine file has no `name`. The machine's name is its entry's, and a name
written in both places would be one thing said twice. In the same way, what
belongs to the project is refused in a machine file: its domain, and a
machine's clock, which is its site's. A machine file says how the machine is
attached to each network; the network itself is declared once, in the
project file.

## How a command reads a project

`atomos validate`, `atomos build` and `atomos test` read a project machine
by machine. They read every machine of the project, one after another, or
only the machines you name: `atomos build gw` builds the machine `gw`. Each
machine's configuration is assembled from its entry, its own file and the
project's blocks it is on, and what a machine is told of the others -- the
names on its networks, the certificate authority it trusts -- is part of
it. A value taken from the project keeps the line it was written on, so an
error names the line in the file where it is written.

You name a project by its directory, its project file or one of its machine
files. Where a command takes a project, you can leave it out: the command
then reads the project in the working directory. In a directory that holds
no project, the command says so, and says what makes one. This holds for
`atomos validate`, `atomos build` and `atomos test`, and for every `atomos
vault` command, where the entry then comes first: `atomos vault set
pppoe-isp`.

`atomos test` is the one command that also takes a file that is no
machine's: an image that is already built.

## What a project keeps, and where

The **vault** lies beside the project file, one for the whole project. It is
committed to the project's Git repository with the configuration, not
ignored: it is encrypted, and whoever builds the project needs it. [Trust
and keys](trust-and-keys.md) explains how it is sealed and who opens it.

The **keys directory** holds what a build makes and keeps for each machine,
in `atomos.project.keys/<machine>/`: the keys its images are signed with,
the machine's own vault where it has one and the certificates issued for
it. Two machines are two identities, so each has a directory of its own.

A build writes each machine's image files into the current directory, named
after the machine, as [What a build delivers](what-a-build-delivers.md)
explains. `atomos build --output` gives them another name and place, so it
is refused where a build makes several machines.

The keys directory holds private keys unencrypted, so it is made for your
account alone and never committed: `atomos init` adds it to the project's
`.gitignore` where that file does not exclude it yet. To build a machine on
another computer, bring its directory along.

## What atomos init makes

`atomos init` makes a project in the working directory, or in the directory
you name. A directory that already holds a project, a machine file or a
vault is refused. It makes the following:

- **The project file**, named after the directory: its letters, digits and
  hyphens, in lower case, which is a name by the configuration's rules. The
  project has one site and one machine of the same name.
- **The machine file**, `<name>.atomos.yaml`, with every block written as a
  comment in the schema's own words, for you to fill in.
- **You, as the first administrator**, with your key, as `atomos admin
  init` lists one. Your name is the one `--administrator` gives, or your
  login's where that is a valid name. You hold `full`, and you vouch for
  the project's recovery key, whose 27 words are shown once, for you to
  write on paper by hand and type back before the key is derived into the
  project or its vault. `--blank-sheet-output <file>` writes their blank
  sheet to a file first, for any printer. [Administrators and their
  rights](administrators-and-rights.md) explains both.
- **The vault**, encrypted to your key and to the recovery key.
- **The keys directory**, with the project's Secure Boot db key and
  certificate in it, one for all its machines, and the machine's PCR policy
  key in a directory of its own below it, as [Trust and
  keys](trust-and-keys.md#the-keys-an-image-is-signed-with) describes.
- **`AGENTS.md`**, what a coding agent working on the project reads first:
  what the project is, the commands of its loop, where the manual says more
  and the limits it keeps. It is the same in every project. It is written
  where none is, and added after what you wrote where yours does not say it
  yet; one that is a symbolic link, no file or no text is left as it is, and
  the summary says that the loop and the limits are not in it.

Some facts in the project file are the project's to state, so `atomos init`
asks for them rather than assuming them:

- **The consent for what is proprietary**: processor microcode, non-free
  firmware and codecs under patent pools. `--proprietary true` or
  `--proprietary false` states it; without it, `atomos init` explains what
  each answer takes and asks you. An answer that is neither is refused.
  Under `--yes` the option is required, because nobody gives that consent
  for somebody else. [What is not free: one
  consent](what-is-not-free.md) explains the choice.
- **How many people work from the site**, `--people`. Only the project knows
  it, and atomos weighs what an outage costs by it. Without the option, the
  site is written with a comment in place of the line, `atomos validate`
  refuses the project until you write it, and the summary names it as the
  next thing to do.
- **The organisation the project is of, and its title**, `--organisation`
  and `--title`. Only the person knows them, and the document of every
  release begins with them. The configuration editor writes them, quoted
  where they must be. Without the options they are written as comments,
  which `atomos validate` asks for until you write them, and the summary
  names them as the next thing to do. The project's language, a BCP 47 tag,
  is written as atomos recommends it: `en`. A project that does not say
  whose it is has no release document: `atomos doc show`, which prints
  [the document's model](../reference/release-document.md), refuses it as
  `atomos validate` does.

If your administrator key cannot be made, `atomos init` leaves nothing
behind, so you can run it again.

## Decided when the image is built, and when the machine is installed

A machine's configuration describes a system. It is built into an image,
and the same image runs on every machine it is meant for. What binds that
image to one computer is hardware, and hardware is known only in front of
it. That is the job of the **settings file**:

| File | Answers | Decided |
| --- | --- | --- |
| The project and machine files | What is this system? | When the image is built, the same for every machine built from it |
| The settings file | Which computer does it run on? | When the machine is installed, for this one computer |

The settings file holds what the image cannot know:

- The machine's host name, where it is a single machine. A machine of a class
  is named at its start, from the class's name and its machine ID.
- For each network of the image, the socket it is on, named by its
  permanent hardware address or by a bond of several sockets, and whether
  the network is tagged with its VLAN there.
- For each pool, the disks it is made of, by their serial numbers.

The installer writes the settings file when it installs the machine. It
lives on the machine's disk, outside the image, and every update keeps it: a
new image replaces the system, never the machine's bindings. An installation
medium carries each machine's settings file, given to `atomos installer
write --settings <machine>=<file>`, and atomos Setup installs the machine
onto the disks that file names. A machine whose
wiring is known before it is built -- a test's machine -- can have its
settings written by hand and given to `atomos build --settings`; a single
virtual machine's are derived by its build, a card for each wired network
its file binds to no socket, and written beside its image. `atomos validate --settings` reads such a file and refuses one
that contradicts itself. It says what the file means rather than repeating what
it says: the host name, each bond with its mode and its sockets, each
network with the socket it is on, and each pool with its disks and whether
it is created there. A tagged network names the socket it sits on top of,
which is its VLAN's parent and usually the thing you are checking. Named
with the machine's file, it binds the machine as that build would and
refuses what the build refuses, as [How a configuration is
checked](how-a-configuration-is-checked.md#with-a-machines-settings)
explains.

## Each machine its own settings

A settings file describes exactly one machine, and names it: its `hostname`
is the machine's name in the project. So `--settings` is given once for
each machine to be bound, and `atomos build`, `atomos test` and `atomos
validate` give each file to the machine, of those they build, whose name it
is. They match the files once, before the first machine is built or bound
(roadmap M3.198). A project of a gateway, `gw01`, and a file server,
`files`, is built with both files, `atomos build office --settings
gw01.settings.yaml --settings files.settings.yaml`, and `atomos test
office/gw01.atomos.yaml` given the same two tests the gateway with the file
server booted beside it, each bound by its own file. A machine given no file is built as its own file is
written. A stateless one whose network nothing binds is refused, and the
message names the settings file, by its `hostname`, and the field,
`networks`, that would bind it. An installed one is built with its networks
left to its installer. A test boots a machine only with each network on
the card or radio that carries it, so `atomos test` refuses an installed
machine with a network on no socket before it is built, in the same words.

These are refused before anything is built, in a sentence that names the
files:

- a file whose `hostname` names a machine of the project that the command
  does not build: `atomos build gw01` takes the gateway's file alone, and
  the file server's is refused, naming the file server, since a file given
  for nothing is a file given by mistake;
- a file whose `hostname` names no machine of the project;
- two files for one machine;
- a file without a `hostname` where the command builds several machines. A
  class's machine's settings name no machine, as its image names it at boot
  (Q-273), so such a file goes to the one machine a command builds. Where
  several are built, a class's networks are bound by the `socket:` its own
  file names, the PCI slot every device of it has alike (Q-119);
- any file for an image built already, which its build's settings bound.

## How atomos changes the project's files

Several commands write the project file for you: `atomos admin`, `atomos
key`, `atomos ssh` and `atomos init` among them. They change it with the configuration
editor, which keeps the file's comments, its order and its indentation as
they were. Each change is read back and compared with what it was meant to
change, and the whole file is read as a project before it is written: atomos
writes nothing that does not read as one.

The project file and the vault are written together, or neither is. A
command that fails part of the way leaves both as they were; the vault is
written first. If the command is stopped between the two -- a crash, a signal that ends it,
a power cut -- it leaves a journal of the write beside them. The next atomos
command that reads the project finishes the write and says so with the
warning `write-finished`. Where a file of the write was changed by hand in
between, the command refuses to finish it and names the file and the
journal: restore the files from the repository, then remove the journal.

The journal is sealed with a key of your own, kept outside the project in
`${XDG_STATE_HOME:-~/.local/state}/atomos/journal.key`. A journal, or a file
under a name atomos writes, that a repository brought along or another user
left, is never acted on and never removed: atomos says it once, with the
warning `write-foreign`, and goes on reading.

## Related

- [The configuration language](the-configuration-language.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [Trust and keys](trust-and-keys.md)
- [Administrators and their rights](administrators-and-rights.md)
- [What is not free: one consent](what-is-not-free.md)
- [Your first image](../get-started/first-image.md)
