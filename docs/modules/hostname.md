# hostname

## Summary

What the machine calls itself, and what it answers to. The module writes two
files: `/etc/hostname`, which is the name, and `/etc/hosts`, which is what lets
the machine *resolve* that name. Every image gets one `hostname` step, whether
or not the configuration says anything about it.

The second file is the one that is easy to forget. `hostname` reads the first;
`hostname -f` resolves through the second. A machine with only `/etc/hostname`
has a name and no fully qualified name as far as anything on it can tell, which
breaks a certificate request, a mail header and half of what a service logs
about itself.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `name` of the machine's entry, in `atomos.project.yaml` | string | — | yes | The machine's name, and so its host name: lowercase letters, digits and hyphens, as [every name](../schema/rules.md) |
| `domain`, in `atomos.project.yaml` | string | none | no | The one domain the whole instance answers to ([the schema](../schema/README.md)). With it, the machine's fully qualified name is `<name>.<domain>`. At least two labels of lowercase letters, digits and hyphens |

Both are the project's ([projects](../planning/projects.md#the-files)): a
machine's file writes neither, nor `hostname`, which would be its
entry's name said twice. `domain` is shared: the networks take their
subdomains below it, and this module uses it for one line of `/etc/hosts`.

What a configuration with both produces:

| File | Contents |
| --- | --- |
| `/etc/hostname` | `gw01`, and nothing else |
| `/etc/hosts` | `127.0.0.1 localhost` and `127.0.1.1 gw01.office.example.com gw01`, tab-separated, below the header every system file carries |

`/etc/hostname` has **no header**. It is written through the
[system-file](system-file.md) entry point for a file that *is* a value, because
a comment inside the machine's name is a comment inside the machine's name: a
shell script that reads the file gets both. `/etc/hosts` goes through the
ordinary entry point and starts with the two lines saying atomos wrote it.

Without a `domain`, the second line of `/etc/hosts` names the host alone —
`127.0.1.1 gw01` — and no domain is invented for it.

**A class's devices** ([Q-273](../QUESTIONS.md)): a machine of a project
entered `instances: many` is any number of devices of one image, and each
needs a name of its own. The build writes the class's name with a `?` for
each digit the device adds -- `kiosk-????????` in `/etc/hostname`, and
`127.0.1.1 kiosk-????????.office.example.com kiosk-????????` -- and
[`atomos-init`](../boot/atomos-init.md#a-classs-devices-name) fills them with
the first eight digits of the device's machine ID before systemd starts. The
ID is kept on the ESP, so a device has its name at every boot, whoever
installed it. A class's name is 54 characters at most, so that its devices'
are host names; nobody writes a class's host name, which is its entry's.

## Prerequisites

[`system-file`](system-file.md), because both files are written through it and
the conventions it carries — mode `0644`, owned by `root` — apply here without
this module repeating them ([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).
Nothing has to be installed first.

## Declared ports

None. A name opens nothing; what may reach the machine is the
[firewall](firewall.md)'s to decide.

## Hardening

No directive. What is deliberately *left out* of `/etc/hosts` is the part worth
knowing:

- **No address of the machine's own on a network.** Where this machine is on a
  network belongs to that network's configuration, and a line here would be a
  second place saying it ([§11c](../../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing)).
- **No `::1` line.** IPv6 is off on every image ([hardening](hardening.md)), and
  a line for it would describe a machine this is not.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `system:hostname/file` | L1 | `/etc/hostname` equals the name — on a class's device, the class's name and its eight digits, broken by writing over the file and mended with what it said | That the file says it — never proof on its own ([§7](../../CONTRIBUTING.md#the-level-hierarchy)) |
| `system:hostname/live` | L3 | The running kernel's name, `/proc/sys/kernel/hostname` (what `hostname` prints), is the name, compared whole — `host` is in `localhost` | The running kernel took the name the image carries |
| `system:fqdn` | L3 | The kernel's name resolves on the machine to the canonical name `<hostname>.<domain>` -- what `hostname -f` prints, asked by the daemon through `getent ahosts` (`fully-named`) -- compared whole | The name resolves on the machine itself, which is what `/etc/hosts` is for. Derived only when `domain` is written |

The three are said of the machine's entry in the project file — its
`machines.name` line — which is where the name is written.

On a class's device the three are asked of the name it has: the class's name
and the first eight digits of `/etc/machine-id`, in the file, as the kernel
has it, and with the domain -- all three at L3, as the file is the device's
own. Broken as a single machine's are, and mended to the name its file says.

The module's own tests (`crates/atomos-modules/tests/settings.rs`,
`crates/atomos-modules/tests/build.rs`) are L1: the hostname defaults to the
build name, `/etc/hosts` carries the fully qualified name first with a domain
and the bare name without one, nothing in it says where the machine is on a
network, and a tree that refuses the write is reported with `/etc/hostname`
named.

## Pitfalls

**A host name in the machine's file.** The name is the entry's, and the
domain the project's; a machine's file that writes one is refused at it:

```yaml refused syntax
# gw01.atomos.yaml
hostname: gw01.other.test
```

Name the machine in the project, and let `domain` say the rest.

**Copying `/etc/hostname` or `/etc/hosts` in with `files`.** Refused: two
writers for one file, and which one survives would depend on the order of the
steps.

## Example

A project without a domain. The machine is called `gw01`, and `/etc/hosts`
maps `127.0.1.1` to `gw01` alone:

```yaml
# atomos.project.yaml
name: lab
sites:
  - name: rack
    timezone: UTC
    people: 8
machines:
  - name: gw01
    instances: one
```

Under the instance's domain. `hostname` says `gw01`, `hostname -f` says
`gw01.office.example.com`:

```yaml
# atomos.project.yaml
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
machines:
  - name: gw01
    instances: one
```

## See also

- [identity](identity.md) — the other thing an image says about itself, from its name
- [timezone](timezone.md), [keyboard](keyboard.md), [locale](locale.md) — the rest of the machine's identity fields
- [networks](networks.md) — where `domain`'s subdomains go, and where the machine's own addresses are
- [system-file](system-file.md) — how the two files are written
