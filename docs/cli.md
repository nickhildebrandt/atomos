# The command line

```sh
atomos <command> [options]
```

Everything atomos does is a verb on this one binary. There is no daemon, no
state directory it manages behind your back, and no configuration for the tool
itself — the tool's only input is the file you hand it.

## `atomos validate <config>`

Reads a configuration, checks it, and says what it describes. Builds nothing.

It is **not** a pure text check. Three levels run in order — syntax, coherence,
then inputs — and the third resolves every path the configuration names and
looks at it. So `validate` answers "would this build run through, here and
now", which means it needs the files the configuration refers to. There is no
switch to skip that.

Before all three, the **resolution phase**: the `variables:` block is read, every
variable is filled once — a literal, a file, a command run on the build machine —
and the configuration is rendered with the values (§14b). So `validate` runs the
same commands a build would, and a configuration whose variables cannot be
resolved fails here rather than halfway through a build. Each one is printed with
the value and where it came from, because a command's output is an input and
somebody will ask where a version number came from:

```
$ atomos validate gateway.atomos.yaml
gateway.atomos.yaml: valid
  name:         gw
  description:  gateway 2.4.1 (1d17b9b)
  packages:     0
  users:        0
  expectations: 47
  variables:    2
    release              2.4.1                        from a literal
    revision             1d17b9b                      from /usr/bin/git rev-parse --short HEAD
  decided:
    resolver             whatever the network hands out   because it is on no network of its own making
    forwarding           off                              because it is on no network of its own making
    first boot           remembered                       because an installation, which is the default target, has a disk to remember it on
    output               uki                              because `output` is not written, and a machine is booted from that
  steps:        10
```

```
$ atomos validate examples/office-gateway.atomos.yaml
examples/office-gateway.atomos.yaml: valid
  name:         office_gateway
  description:  Gateway and app host for the Berlin office
  packages:     3
  users:        1
  expectations: 133
  note: the configuration names 1 secret(s), and there is no vault at examples/office-gateway.atomos.vault
        the names would be checked against it without a passphrase; `atomos vault init examples/office-gateway.atomos.yaml` makes one
  decided:
    resolver             this machine, on the loopback    because it serves private
    forwarding           on                               because it serves private
    first boot           remembered                       because `target: installation` has a disk to remember it on
  not built yet:
    storage              each subvolume is mounted from its pool, and no pool is made or encrypted yet, so each mount fails at boot and a service that keeps its state there does not start; making the pool is the installer phase
    networks             no declared network comes up: which socket each one is on is the machine's settings', written by the installer, which is not built -- `--settings` builds the image for one machine whose wiring is known
    vault: references    no secret reaches the image yet; the vault's runtime half is what delivers them
  steps:        21
```

The `decided:` lines are everything the configuration implies without saying
so — a machine that serves a network asks its own resolver and forwards packets,
an installation remembers its first boot — each with what it was derived from
(§6a). They are always printed, by `validate` and by `build` alike, because a
derived decision only somebody who asked for it can see is a silent one for
everybody else. `build` adds one more: which Debian release `stable` meant for
that build.

The `not built yet:` lines are the parts of the file that are settled in the
schema and that nothing builds yet — the machine will lack what they say, and
a file accepted and not acted on is a decision made silently unless it is said.
`build` says the same as a warning, and the manifest keeps it. A line goes when
the part it names is built.

The step count is the point. Every declaration in the file is a claim about the
finished system, and validating tells you how many claims you just made — before
anything is built, and without a VM.

| Option | |
| --- | --- |
| `--expectations` | List the claims, each with its level and the declaration it came from |
| `--plan` | List the steps a build would take, in order, with the beginning of the key each one's result is cached under — enough to find the whole key in a build's manifest |

The step count is always shown, because a configuration that plans no steps
builds nothing and that is worth seeing without asking for it. Working the plan
out needs no network: it is a function of the configuration, the modules and the
files the configuration ships, which are read because a step's key covers what
it reads ([the plan](build/plan.md)) — so `validate` can answer it on a machine
that could not run the build. What `validate` does ask of the network is said
as it does it: a variable's command runs, and the resolvers the configuration
names are tried, with what this machine noticed printed and never a reason to
fail.

```
$ atomos validate examples/office-gateway.atomos.yaml --expectations
  identity:image_id                  level One   from name:10
  identity:pretty_name               level One   from description:11
  system:hostname/file               level One   from system.hostname:17
  system:hostname/live               level Three from system.hostname:17
  system:fqdn                        level Three from domain:14
  ...
```

A claim marked `(default)` instead of a line number was derived from a default
the file does not contain. That distinction is deliberate: pointing at a line
the user never wrote is worse than saying there is no line.

## `atomos vault <verb> <config>`

The configuration never holds a secret — it holds `vault:<entry>` — so this is
where the secrets themselves are typed, into a file beside the configuration
and named after it. One vault per configuration, because that is what a
`vault:` reference means.

```
$ atomos vault init examples/office-gateway.atomos.yaml
a passphrase for the new vault:
the same passphrase again:
examples/office-gateway.atomos.vault: a vault with nothing in it

$ atomos vault set examples/office-gateway.atomos.yaml pppoe_isp
the vault's passphrase:
the secret for "pppoe_isp":
examples/office-gateway.atomos.vault: pppoe_isp is in the vault

$ atomos vault list examples/office-gateway.atomos.yaml
examples/office-gateway.atomos.vault: 1 entr(ies)
  pppoe_isp
```

| Verb | |
| --- | --- |
| `init` | Make a vault that does not exist yet. A second one where one exists is refused: it would take every secret in the old one with no way back |
| `set` | Put a secret in, or replace the one that is there |
| `remove` | Take an entry out |
| `list` | Show what is in it — **without a passphrase**, because the names are stored in the clear on purpose |

**There is no `get`**, and that is a decision rather than an omission: a command
that prints secrets is one that ends up in a shell history, a terminal
scrollback and somebody's screen recording. What needs a secret is the machine,
and the machine takes it from the vault directly.

**Nothing is typed on the command line.** An argument is visible in the process
list to every account on the machine, so a passphrase and a secret are read
from the terminal with the echo off — or, where there is no terminal, from
standard input, which is what a script should be using anyway.

### What the check step does with it

`validate` resolves every `vault:` reference against the vault, and needs no
passphrase to do it. A reference the vault does not hold is an **error**, with
the line it is written on. A vault that is not there at all is a **note**: a
configuration is often read on a machine that is not the one holding its
secrets, and refusing there would make `validate` useless. What needs the
secret is the machine, once the vault's runtime half delivers it; until then
no secret reaches an image, and both commands say so under "not built yet".

## `atomos settings check <file>`

Reads the file that says **which machine** an image runs on, refuses one that
contradicts itself, and says what it binds.

```
$ atomos settings check gw01.settings.yaml
gw01.settings.yaml: usable settings
  hostname:     gw01
  vault:        opened by the TPM, sealed to the boot measurements
  networks:     3
    - wan          a4:bb:6d:00:1f:01 (untagged, and the socket answers to this name)
    - private      a4:bb:6d:00:1f:02 (untagged, and the socket answers to this name)
    - guests       a4:bb:6d:00:1f:02 (tagged, on top of private)
  storage:      1
    - data         2 disk(s), created here: S3Z8NB0KA12345, S3Z8NB0KA67890
  layout:       0e5c1d2b9a7f4e63
```

What it prints is what the file *means* rather than what it says — the file is
right there to read. The line worth the whole command is the third network's: a
tagged network names the socket it sits on top of, which is what a VLAN's parent
is and the thing somebody is usually checking.

This exists before the installer does for one reason: a settings file written by
hand is how a PXE-booted machine gets its bindings, and a file nobody can check
is a machine that does not come up. What it refuses is in
[the settings file](settings.md).

## `atomos render <config>`

Prints the configuration as it reads once its variables are resolved — the text
that is actually checked, planned and built (§14b) — and nothing else, so it can
be piped. A configuration with a loop in it has lines its source does not, and
an error about line 40 after rendering is a line of this text: `validate` and
`build` say so when it happens.

## `atomos build <config>`

Builds the system the configuration describes and writes it as one file a
machine can be started from: a Unified Kernel Image.

```
$ atomos build examples/office-gateway.atomos.yaml --output gw.efi
examples/office-gateway.atomos.yaml: built gw.efi
  base:         sha256:d405c1e1d9eecbf30022d23766a0eea235e7f499aa33e357dfd29271a839f82a
  debian:       stable, which is trixie for this build
  archive:      Debian's archive: trixie, trixie-updates and trixie-security, for amd64, asked now
  note: the configuration names 1 secret(s), and there is no vault at examples/office-gateway.atomos.vault
        the names would be checked against it without a passphrase; `atomos vault init examples/office-gateway.atomos.yaml` makes one
  decided:
    resolver             this machine, on the loopback    because it serves private
    forwarding           on                               because it serves private
    first boot           remembered                       because `target: installation` has a disk to remember it on
  from base:    3270 paths
  steps:        21 ran, 0 from the cache
    - close everything but 6 opening(s) and 1 route(s)
    - install a kernel to boot
    - make the manual pages readable
    - keep the clock, and serve it on 192.168.10.0/24
    - lay the keyboard out as de
    - speak de_DE.UTF-8
    - let NetworkManager own the interfaces
    - ask 9.9.9.9 and 149.112.112.112 about the rest
    - install busybox, tcpdump, vim
    - install the ssh server
    - mount /var/lib/postgresql, /srv
    - harden the kernel, and route
    - call the machine gw01
    - say this image is office_gateway
    - serve the private network
    - run intranet
    - let nick in over ssh
    - keep time in Europe/Berlin
    - create the account nick
    - copy ./motd to /etc/motd
    - let nick log in with 2 keys
  root:         18804 paths, 248619008 bytes
  bootable:     285012992 bytes
  uki:          gw.efi, 285012992 bytes
  manifest:     gw.manifest.json
  sbom:         gw.spdx.json
warning: storage is not built yet: each subvolume is mounted from its pool, and no pool is made or encrypted yet, so each mount fails at boot and a service that keeps its state there does not start; making the pool is the installer phase
warning: networks is not built yet: no declared network comes up: which socket each one is on is the machine's settings', written by the installer, which is not built -- `--settings` builds the image for one machine whose wiring is known
warning: vault: references is not built yet: no secret reaches the image yet; the vault's runtime half is what delivers them
```

Two sizes, because there are two things: the **root filesystem**, packed as a
squashfs, and the **bootable file** that carries it — kernel, initramfs,
command line and the root filesystem inside it, in one `.efi` the firmware
loads directly ([the UKI](output/uki.md)). Copy it to an EFI System Partition
as `EFI/BOOT/BOOTX64.EFI` and the machine boots it. Then one line per file the
build wrote: the UKI here, and for a configuration whose `output` names disks,
each disk — written from the one system, at once ([the disks](output/disks.md)).

It checks the configuration first, exactly as `validate` does — a build that
checked less than the check step would be a build that succeeds on a
configuration the check refuses.

Beside the files, named like them, is **the record of the build**: which base
image and which release, the state of the archive, every step with its key and
whether it ran, and every package installed with the checksum of its `.deb` —
what makes an image that cannot be rebuilt bit for bit explainable afterwards
([the manifest](build/manifest.md), §13). Beside it is the **bill of
materials** made from it, SPDX 2.3 as JSON (§12).

When a step that installs packages comes from the cache without the archive
having been checked, or when the archive could not be asked, the build says so
**as its last line**, and the record says it too ([the
cache](build/cache.md)).

### A build delivers two things

For a configuration that asks for a key of its own — `ssh.users.keys: generate`
today, a certificate and a WireGuard key later — the build also writes the
material the operator has to keep, and says so:

```
  keys:         examples/office-gateway.atomos.keys
    - ssh-nick: made now -- this is the only copy of the private half
    + examples/office-gateway.atomos.keys/ssh-nick
    + examples/office-gateway.atomos.keys/ssh-nick.pub
```

The private half is at 0600 in that directory and nowhere else: not in the
image, not in the vault, not in this output. A **second** build of the same
configuration finds the key and uses it again — `kept from an earlier build` —
so an update does not make every client re-trust the machine. Nothing in that
directory is ever overwritten; a file that is there and is not a key stops the
build and names itself ([decision
0013](decisions/0013-generated-key-material.md)).

A key found there is trusted the way `ssh` trusts its own: it is a file, not a
link, it belongs to whoever is building and nobody else can read it, and nobody
else can write to the directory — its group only where that group is the
builder's own. Anything else stops the build before it starts, saying which and
how to fix it, because a key somebody else could have put there is a key the
image would let in. So does the public half of a key whose private half is gone,
and so does a key file that appears while a build is making that key: the
image would trust a key nobody has, and is not put in place.

`validate` makes no key, which is why it can be run on a machine that is not
allowed to hold one.

| Option | |
| --- | --- |
| `--output`, `-o` | What to name the files, before their endings: one per format the configuration's `output` names — `gw.efi`, `gw.qcow2`, `gw.vmdk`, `gw.vhd`, `gw.img` — and the record and bill of materials beside them, `gw.manifest.json` and `gw.spdx.json`. An ending of one of the formats is taken off, so `-o gw.efi` and `-o gw` are the same. Defaults to the configuration's `name` in the current directory. A directory where one of the files goes is refused before the build starts |
| `--init` | The program that becomes PID 1 inside the image. Defaults to `atomos-init` beside this one |
| `--cache` | Where results are kept between builds. Defaults to `$XDG_CACHE_HOME/atomos`, or `~/.cache/atomos`; an empty or relative value says nothing. With neither, the build asks for this rather than use a name in the temporary directory that another user could make first |
| `--keys` | Where the cryptographic material this build produces is kept, and read from again. Defaults to `<configuration>.keys` beside the configuration |
| `--settings <file>` | Build the image for the one machine this [settings file](settings.md) describes, whose wiring is known when it is built — a machine that boots over the network, a virtual machine: its networks are bound to its sockets as the installer would bind them, with the same function (Q-052). The two files have to agree: one name for the machine, every declared network bound and none other |
| `--fresh` | Do every step again and fetch everything again — the base image and every package. What the steps produce is kept, so the next build is warm; the packages are fetched past the shared package cache and not kept in it ([the sandbox](build/sandbox.md)) |
| `--test` | The same image with a serial console, the journal on it, and the [daemon](boot/testd.md) that answers this image's own claims |
| `--testd` | Where that daemon is. Defaults to `atomos-testd` beside this program |

**What it needs:** a network, once, for the base image and for the packages the
configuration asks for. The base image is Debian's own, `debian:stable-slim`,
and neither the distribution nor the release is configurable
([§12c](../CONTRIBUTING.md)). The digest it was served under is printed and
recorded in the manifest, because a tag can be moved under a build and a digest
cannot: it is what says, later, which image this one was built on.

**What it needs, the first time it installs packages:** a user namespace and a
range in `/etc/subuid`, which is what the [sandbox](build/sandbox.md) runs in.
A machine without one is told so by name.

**Where `atomos-init` comes from**, and `atomos-testd` with it. They are this
project's own programs, so they cannot come out of a Debian archive the way the
kernel and the EFI stub do. A release puts them beside the `atomos` binary and
that is where this looks; a working copy builds them the way they ship —
`cargo build -p atomos-init --release --target x86_64-unknown-linux-musl` — and
passes `--init` or `--testd`. Each is checked before it is used: there is no
loader and no library where they run, so a dynamically linked one would fail at
boot, on somebody else's machine, with no shell and a kernel message that says
only that `/init` could not be run. (§5 asks for them to be embedded in the
`atomos` binary instead, which is [Q-042](QUESTIONS.md).)

**What it does not need:** privilege. Ownership is carried as data rather than
applied to files ([decision 0010](decisions/0010-the-tree-is-data.md)), and where
a tree has to be a real filesystem — for apt — the sandbox gives the files their
owners inside a user namespace, so a build running as an ordinary user still
produces a root filesystem that belongs to `root`.

A step that has been done before is not done again: its result is put back from
the [cache](build/cache.md) and the module is never called. Such a step is
printed with `=` rather than `-`. A build from a full cache and a build from an
empty one produce the same image.

### While it runs

On a terminal, a build draws what it is doing on standard error: the part it is
in — working out the plan, fetching the base image, asking the archive, running
the steps, packing the image — and, once the plan is known, a bar with the step
that is running:

```
⠙ running the steps 0:14
██████████████░░░░░░░░░░░░░░░░  9/20 install busybox, tcpdump, vim
```

It goes away before the report is printed, and it is never drawn anywhere but on
a terminal: in a pipe or in CI the report alone is the output
([decision 0023](decisions/0023-the-command-line-shows-and-says.md)).

What the programs in the [sandbox](build/sandbox.md) print — apt's hundreds of
lines, standard output and standard error in the order they came — is read
rather than let through: line by line into the log at `-vv`, and the last thirty
lines into the error when one of them fails, which is where they are wanted.
What the sandbox says itself is apart from that: that it is waiting for another
build's package step, which is a warning, or why it failed, which is part of the
error.

## `atomos write-image <source> <destination>`

Puts a `raw` image — a boot stick from `output: [raw]` — onto a device, every
byte of it, as `dd` would, with the progress on the screen (Q-085). Building an
image and putting it on a stick are two acts, so this is a command and nothing
in a configuration.

```console
$ sudo atomos write-image gw.img /dev/sdb
wrote gw.img to /dev/sdb: 4362076160 bytes in 1m 52s; it may be removed now
```

Everything that would stop it is asked before the first byte is written, and the
answer says that nothing has been:

| Refused | Because |
| --- | --- |
| Not root, for a device | Writing to a disk needs it: the message gives the `sudo` line to run |
| A qcow2, a VMDK or a VHD | A hypervisor's disk, which a machine does not read: the raw one is the `.img` |
| No GUID partition table | Not a disk image atomos writes |
| A partition, `/dev/sdb1` | An image is a whole disk with its own table |
| A disk that is mounted, or one of its partitions is | The message names where |
| A disk something else holds — a swap, a RAID, a volume group | Opened for this program alone, which the kernel refuses then |
| A disk smaller than the image | It does not fit |

The device gets every byte: what the image holds, and zeroes where it holds
nothing — a stick holds whatever was on it before. A file as the destination is
a copy, holes and all. It finishes by making sure everything reached the device,
so a stick pulled out when it says so has the image on it.

## How much it says

Every command takes the same two options:

| | Standard error |
| --- | --- |
| `-q`, `--quiet` | Errors, and nothing drawn |
| no option | Warnings, and the progress on a terminal |
| `-v` | What each part took: the plan, the base image, each step and how long it ran, the packing, each variable |
| `-vv` | Every key, every command the sandbox runs, every request to a registry, every package apt installs |
| `-vvv` | Everything: what a request accepted, the sandbox's environment |

`ATOMOS_LOG` takes a filter of its own and wins over the options:
`ATOMOS_LOG=atomos_oci=trace` for the registry alone,
`ATOMOS_LOG=atomos_engine=debug,atomos_oci=info` for two parts at two levels. A
filter it cannot read is an error, not a quieter log; set to nothing, it is
not set. Log lines are written above the progress, never through it.

What a command answers is the same at every level: the report and the plan on
standard output, and after a build the `warning:` lines about what it made — a
step that was not kept, packages older than the archive. `-q` quiets the log
and the drawing, not the answer.

## Completion

`atomos completions <shell>` prints the script a shell needs to complete every
command, option and value, for `bash`, `zsh`, `fish`, `elvish`, `powershell` and
`nushell`. It is made from the parser itself, so it never offers what the parser
would refuse:

| Shell | Where the script goes |
| --- | --- |
| bash | `atomos completions bash > ~/.local/share/bash-completion/completions/atomos` |
| zsh | `atomos completions zsh > ~/.zfunc/_atomos`, with `fpath+=~/.zfunc` before `compinit` |
| fish | `atomos completions fish > ~/.config/fish/completions/atomos.fish` |
| elvish | `atomos completions elvish >> ~/.config/elvish/rc.elv` |
| PowerShell | `atomos completions powershell >> $PROFILE` |
| Nushell | `atomos completions nushell \| save -f ~/.config/nushell/atomos.nu`, then `use ~/.config/nushell/atomos.nu *` in `config.nu` |

## What it notices but does not refuse

Some questions cannot be answered from the machine that builds. Whether a
resolver answers depends on the network the *target* will be on, and the build
machine is somewhere else — a different uplink, a different firewall, a
different country. A build that failed over that would be a build that refuses
to produce an image for a network it was never on.

So `validate` asks, and says what it found, and carries on:

```
  note: 192.0.2.1 did not answer from this machine
        from dns.upstream:8; the machine that boots this image is on a different
        network than the one that built it, so this is worth knowing and not
        worth stopping for. The image claims it can reach this resolver, and
        that claim is checked on the machine itself
```

The exit code is unchanged. The same question is asked again as an expectation
on the machine that will use the resolver, where the answer means something.

### When it fails

```
$ atomos validate gw.yaml
error: gw.yaml:6:11: system.locale: missing the codeset
  expected: language_TERRITORY.UTF-8, such as de_DE.UTF-8, with an optional @modifier last, such as sr_RS.UTF-8@latin; or C.UTF-8
  found:    "de_DE"
  a codeset is required, and it must be UTF-8
```

File, line and column; the field by the name you wrote it under; what was
expected against what was found; and what to do. That shape is required of every
error in the project (CONTRIBUTING.md §6), and the exit code is non-zero.

A key misspelling is answered with the set of keys that would have worked:

```
error: gw.yaml:7:3: unknown field `keybord`, expected one of hostname, timezone, keyboard, locale, country
```

The lines around a mistake are not quoted. Any of them could be a secret written
where a `vault:` reference belongs — under a misspelled key, in a flow mapping,
as a block scalar — and an error goes to terminals and CI logs; the file, line
and column are where to look.

## Not yet implemented

`install` and the version management commands are named in the [master
prompt](planning/master-prompt.md) and arrive with their phases; a test image is
`build --test`.
