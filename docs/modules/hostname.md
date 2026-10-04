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
| `system.hostname` | string | the build's `name` | no | The machine's name. Dot-separated labels of letters, digits and hyphens (RFC 1123): no label empty, longer than 63 characters, or starting or ending with a hyphen; 253 characters at most |
| `domain` | string | none | no | The one domain the whole instance answers to ([the schema](../schema/README.md)). With it, the machine's fully qualified name is `<hostname>.<domain>`. At least two labels of lowercase letters, digits and hyphens |

`name` is read only when `system.hostname` is absent, and then as the
hostname's default. `domain` is shared: the networks take their subdomains
below it, and this module uses it for one line of `/etc/hosts`.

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
`127.0.1.1 gw` — and no domain is invented for it.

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
| `system:hostname/file` | L1 | `/etc/hostname` equals the name | That the file says it — never proof on its own ([§7](../../CONTRIBUTING.md#the-level-hierarchy)) |
| `system:hostname/live` | L3 | `hostname` prints the name | The running kernel took the name the image carries |
| `system:fqdn` | L3 | `hostname -f` prints `<hostname>.<domain>` | The name resolves on the machine itself, which is what `/etc/hosts` is for. Derived only when `domain` is written |

A hostname that was defaulted from `name` is reported with `(default)` instead of
a line number, because there is no line to point at.

The module's own tests (`crates/atomos-modules/tests/settings.rs`,
`crates/atomos-modules/tests/build.rs`) are L1: the hostname defaults to the
build name, `/etc/hosts` carries the fully qualified name first with a domain
and the bare name without one, nothing in it says where the machine is on a
network, and a tree that refuses the write is reported with `/etc/hostname`
named.

## Pitfalls

**A hostname with a domain of its own beside `domain`.** Either field alone is
fine — a machine outside any atomos-managed domain may well carry its full name
in `system.hostname`. Together they are two answers to one question, and the
check step refuses the pair, naming both lines:

```yaml refused
schema: 2
name: office_gateway
domain: office.example.com
system:
  hostname: gw01.other.test
```

Write `hostname: gw01` and let `domain` say the rest.

**The default is not checked the way the field is.** `system.hostname` refuses
an underscore, because RFC 1123 does. The build `name` allows one — it is
restricted to `a-z`, `0-9` and `_` — and when no hostname is written, `name` is
what reaches `/etc/hostname`, with nothing checking it against RFC 1123. A
build called `office_gateway` with no `system.hostname` is a machine whose name
has an underscore in it. Write the hostname whenever the build name has one.

```yaml refused
schema: 2
name: office_gateway
system:
  hostname: gw_01
```

**Copying `/etc/hostname` in with `files`.** Refused: two writers for one file,
and which one survives would depend on the order of the steps. `/etc/hosts` is
not on the check step's list of generated paths, so a copy to it is not
refused — and it is still a second writer for a file this module writes.

## Example

The minimum. The machine is called `gw`, and `/etc/hosts` maps `127.0.1.1` to
`gw` alone:

```yaml
schema: 2
name: gw
```

A machine with a name of its own under the instance's domain. `hostname` says
`gw01`, `hostname -f` says `gw01.office.example.com`:

```yaml
schema: 2
name: office_gateway
domain: office.example.com
system:
  hostname: gw01
  timezone: Europe/Berlin
```

## See also

- [identity](identity.md) — the other thing an image says about itself, from `name`
- [timezone](timezone.md), [keyboard](keyboard.md), [locale](locale.md) — the rest of the `system` block
- [networks](networks.md) — where `domain`'s subdomains go, and where the machine's own addresses are
- [system-file](system-file.md) — how the two files are written
