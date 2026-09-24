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

```
$ atomos validate examples/office-gateway.atomos.yaml
examples/office-gateway.atomos.yaml: valid
  name:         office_gateway
  description:  Gateway and app host for the Berlin office
  packages:     2
  users:        1
  expectations: 86
  steps:        14
```

The last line is the point. Every declaration in the file is a claim about the
finished system, and validating tells you how many claims you just made — before
anything is built, and without a VM.

| Option | |
| --- | --- |
| `--expectations` | List the claims, each with its level and the declaration it came from |
| `--plan` | List the steps a build would take, in order, with the key each one's result is cached under |

The step count is always shown, because a configuration that plans no steps
builds nothing and that is worth seeing without asking for it. Working the plan
out needs no filesystem and no network — it is a pure function of the
configuration and the modules ([the plan](build/plan.md)) — so `validate` can
answer it on a machine that could not run the build.

```
$ atomos validate examples/office-gateway.atomos.yaml --expectations
  identity:image_id                  level Two   from name:10
  identity:pretty_name               level Two   from description (default)
  system:hostname/file               level One   from system.hostname:17
  system:hostname/live               level Three from system.hostname:17
  system:fqdn                        level Three from domain:14
  ...
```

A claim marked `(default)` instead of a line number was derived from a default
the file does not contain. That distinction is deliberate: pointing at a line
the user never wrote is worse than saying there is no line.

## `atomos build <config>`

Builds the root filesystem the configuration describes, and writes it as a
squashfs image.

```
$ atomos build examples/office-gateway.atomos.yaml --output gw.squashfs
examples/office-gateway.atomos.yaml: built gw.squashfs
  base:         sha256:
  from base:    3268 paths
  steps:        14 ran, 0 from the cache
    - call the machine gw01
    - lay the keyboard out as de
    - speak de_DE.UTF-8
    - install tcpdump, vim
    - keep time in Europe/Berlin
    - create the account nick
    - copy ./motd to /etc/motd
    - close everything but 5 opening(s) and 1 route(s)
    - harden the kernel, and route
    - say this image is office_gateway
    - let nick in over ssh
    - ask 9.9.9.9 and 149.112.112.112 about the rest
    - serve the private network
    - keep the clock, and serve it on 192.168.10.0/24
  image:        7247 paths, 55144448 bytes
```

It checks the configuration first, exactly as `validate` does — a build that
checked less than the check step would be a build that succeeds on a
configuration the check refuses.

| Option | |
| --- | --- |
| `--output`, `-o` | Where to write the image. Defaults to `<name>.squashfs` in the current directory |
| `--cache` | Where results are kept between builds. Defaults to `~/.cache/atomos/steps` |
| `--fresh` | Do every step again, and keep what they produce |

**What it needs:** a network, once, for the base image. The base image is
`debian:trixie-slim` and is not configurable
([§11b](../CONTRIBUTING.md)). The digest it was served under is printed,
because that is what a lockfile pins to: a tag can be moved under a build and a
digest cannot.

**What it does not need:** privilege, or a sandbox. Nothing between the
registry and the image touches the disk, and ownership is carried as data
rather than applied to files
([decision 0010](decisions/0010-the-tree-is-data.md)) — so a build running as
an ordinary user still produces a root filesystem that belongs to `root`.

A step that has been done before is not done again: its result is put back from
the [cache](build/cache.md) and the module is never called. Such a step is
printed with `=` rather than `-`. A build from a full cache and a build from an
empty one produce the same image.

**What it needs, the first time it installs packages:** a user namespace and a
range in `/etc/subuid`, which is what the [sandbox](build/sandbox.md) runs in.
A machine without one is told so by name.

**What it does not do yet:** the UKI. The image is the root filesystem; making
it bootable is the next piece.

### What it notices but does not refuse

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
  expected: language_TERRITORY.UTF-8, such as de_DE.UTF-8, or C.UTF-8
  found:    "de_DE"
  a codeset is required, and it must be UTF-8
```

File, line and column; the field by the name you wrote it under; what was
expected against what was found; and what to do. That shape is required of every
error in the project (CONTRIBUTING.md §6), and the exit code is non-zero.

A key misspelling is answered with the set of keys that would have worked:

```
error: gw.yaml:7:3: unknown field `keybord`, expected one of hostname, timezone, keyboard, locale
 --> <input>:7:3
  |
7 |   keybord: de
  |   ^ unknown field `keybord`
```

## Not yet implemented

`build`, `test`, `install` and the version management commands are named in the
[master prompt](planning/master-prompt.md) and arrive with their phases. The
binary reports them as unimplemented rather than pretending.
